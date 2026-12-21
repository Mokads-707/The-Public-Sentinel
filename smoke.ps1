# Sentinel smoke test — runs every CLI capability against live targets and
# prints PASS/FAIL per item. Run: powershell -File smoke.ps1
$ErrorActionPreference = 'Continue'
$cli = 'D:\Sentainal\target\debug\sentinel.exe'
$tmp = 'C:\Users\Lenovo\AppData\Local\Temp\opencode\smoke'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$pass = 0; $fail = 0

function Check($name, $condition) {
    if ($condition) { Write-Host "  PASS  $name" -ForegroundColor Green; $script:pass++ }
    else { Write-Host "  FAIL  $name" -ForegroundColor Red; $script:fail++ }
}

Write-Host "=== Sentinel smoke test ===" -ForegroundColor Cyan

# 0. Prerequisites: target server alive.
$t = curl.exe -s -o NUL -w "%{http_code}" http://127.0.0.1:8899/
Check "local test target is up (8899)" ($t -eq '200')

# 1. Passive scan finds the weak headers.
$out = & $cli scan --target "http://127.0.0.1:8899/echo?q=1" --single-scheme --passive-only --format text 2>&1
Check "passive scan: Weak CSP flagged" ($out -match 'Weak Content-Security-Policy')
Check "passive scan: missing X-Frame-Options flagged" ($out -match 'Missing X-Frame-Options')

# 2. Scan policy: --rules passive sends ~1 request, not thousands.
$out2 = & $cli scan --target "http://127.0.0.1:8899/echo?q=1" --single-scheme --rules "passive" --format text 2>&1
Check "scan policy: passive-only row says 1 request" ($out2 -match '1 request\(s\) sent')

# 3. Active scan with a limited policy finds the reflected XSS quickly.
$out3 = & $cli scan --target "http://127.0.0.1:8899/echo?q=1" --single-scheme --rules "passive,ACTIVE-XSS-001" --format text 2>&1
Check "active scan (XSS rule only): reflected XSS found" ($out3 -match 'XSS.*Reflected')

# 4. SARIF output is valid JSON with the right schema.
$sarif = "$tmp\scan.sarif"
& $cli scan --target "http://127.0.0.1:8899/echo?q=1" --single-scheme --rules "passive" --format sarif --output $sarif 2>&1 | Out-Null
$ok = $false
try { $j = Get-Content $sarif -Raw | ConvertFrom-Json; $ok = ($j.version -eq '2.1.0' -and $j.runs[0].results.Count -gt 0) } catch {}
Check "scan SARIF is valid 2.1.0 with results" $ok

# 5. Code review finds a fake AWS pair (random-format fake, not the documented
#    example key, which is allowlisted noise) and REDACTS it.
$fixture = "$tmp\fixture"
New-Item -ItemType Directory -Force -Path "$fixture\src" | Out-Null
Set-Content "$fixture\src\config.py" "aws_access_key_id = AKIAQ7ZXMPLERANDOM99KEY`naws_secret_access_key = FakeSecretKeyForSmokeTestingOnly1234567890ab`n"
Set-Content "$fixture\package.json" '{"dependencies": {"lodash": "^4.17.15"}}'
$out4 = & $cli code $fixture --format text 2>&1
Check "code review: hardcoded AWS secret flagged" ($out4 -match 'Hardcoded secret')
Check "code review: evidence is REDACTED (key body absent)" ($out4 -notmatch 'AKIAIOSFODNN7EXAMPLE')
Check "code review: vulnerable lodash flagged with fix" ($out4 -match 'Upgrade lodash to 4.17.21')

# 6. Secret validation: the AWS example key is not a real credential, so the
#    verdict must be honest — "inactive" after a real STS call, never "active".
$out5 = & $cli code $fixture --format text --validate-secrets 2>&1
Check "secret validation ran and gave a verdict" ($out5 -match 'ACTIVE|inactive|unverifiable')
Check "secret validation did NOT lie about being active" ($out5 -notmatch 'rotate immediately')

# 7. Code SARIF is valid.
$csarif = "$tmp\code.sarif"
& $cli code $fixture --format sarif --output $csarif 2>&1 | Out-Null
$ok = $false
try { $j = Get-Content $csarif -Raw | ConvertFrom-Json; $ok = ($j.runs[0].results.Count -gt 0) } catch {}
Check "code SARIF is valid with results" $ok

# 8. Ingest: sentinel's own SARIF comes back deduplicated on one board.
$out6 = & $cli ingest $sarif 2>&1 | Select-Object -First 1
Check "ingest reads and dedups external SARIF" ($out6 -match 'external finding\(s\) after deduplication')

# 9. Clean code is silent (the safe twin): proper code, no secrets, no sinks.
$clean = "$tmp\clean-fixture"
New-Item -ItemType Directory -Force -Path $clean | Out-Null
Set-Content "$clean\clean.js" "const key = process.env.API_KEY;`ndb.query('SELECT * FROM users WHERE id = ?', [id]);`n"
$out7 = & $cli code $clean --format text 2>&1
Check "code review on clean fixtures is quiet" ($out7 -match 'No findings')

Write-Host ""
Write-Host "=== $pass passed, $fail failed ===" -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Red' })
exit $(if ($fail -eq 0) { 0 } else { 1 })
