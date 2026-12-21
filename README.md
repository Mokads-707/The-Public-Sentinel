<div align="center">

<img src="assets/hero.svg" alt="Sentinel: findings you can defend" width="100%"/>

**A web application security testing platform with a Rust engine.**
Proxy, Repeater, Intruder, Scanner, Crawler, Decoder, Comparer, Sequencer, Verification and Reporting in one workbench.

[![CI](https://github.com/Mokads-707/The-Public-Sentinel/actions/workflows/ci.yml/badge.svg?style=flat-square&labelColor=0B0B12)](https://github.com/Mokads-707/The-Public-Sentinel/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-8B5CF6?style=flat-square&logo=rust&logoColor=white&labelColor=0B0B12)](https://www.rust-lang.org)
[![Tauri](https://img.shields.io/badge/desktop-Tauri%20v2-8B5CF6?style=flat-square&labelColor=0B0B12)](#quick-start)
[![Tests](https://img.shields.io/badge/engine%20tests-602%20passing-8B5CF6?style=flat-square&labelColor=0B0B12)](#proof-not-promises)
[![License](https://img.shields.io/badge/license-Apache--2.0-8B5CF6?style=flat-square&labelColor=0B0B12)](#license)

[Quick start](#quick-start) · [Why Sentinel](#why-sentinel) · [The Verification Gate](#the-verification-gate) · [Coverage](#coverage) · [Architecture](#architecture) · [Proof, not promises](#proof-not-promises) · [Contributing](#contributing)

</div>

---

Sentinel covers the whole assessment: scope, discovery, interception, manual testing, fuzzing,
automated scanning, verification, evidence, findings and reports. Each stage writes real, traceable
data that the next stage reads.

It is built around one rule: **no fake results.** A vulnerability is reported only when there is
deterministic technical evidence for it. Anything weaker is recorded as `Detected`, `Potential`,
`Informational` or `Needs Manual Verification`, and is never promoted to make the tool look stronger.

> Sentinel is for **authorized testing only**. Test systems you own or have written permission to assess.

---

## Quick start

```bash
# Engine: build and run the tests
cargo build
cargo test

# Desktop app (Tauri v2 + React/Vite), from the repository root
npm install
(cd ui && npm install)
npm run dev

# Headless scan for CI (text, JSON or SARIF). Reads both http:// and https:// by default;
# add --single-scheme to read only the scheme you gave.
cargo run -- scan --target https://staging.example.com --format sarif --output sentinel.sarif
```

The repository has two front ends over the same engine:

| Path | What it is |
|---|---|
| `src/` | The engine and every tool: proxy, scanner, crawler, verification, reporting |
| `src-tauri/` + `ui/` | The desktop app: a Tauri shell with a React UI |
| `site/` | The landing page, deployed as a static site (see [Website](#website)) |
| `ui/src/styles/` | The design system and its tokens |

---

## Why Sentinel

**Precision over count.** A scanner that reports 500 mostly-false findings has failed. Sentinel
optimizes for evidence, reproducibility and confidence.

**Verification, not keyword matching.** Every finding carries a baseline, the observed change, why that
change is a security problem, a confidence level, evidence and a reproduction.

**One connected workbench.** A request captured in the Proxy can go to Repeater, Intruder, the
Scanner, the Comparer, the Decoder or a finding. They all share one HTTP message model.

**Scope is enforced, not suggested.** Every engine resolves the target against scope before any
network I/O. Out-of-scope requests are skipped and counted, never silently sent.

**Secrets stay out of evidence.** Cookies, `Authorization` headers, API keys and CSRF tokens are
redacted before anything is stored, and stored history is encrypted at rest.

---

## The Verification Gate

A scanner result is not automatically a vulnerability. Before a finding exists, the engine answers:

1. What is the baseline?
2. What exactly changed?
3. Why does that change indicate a vulnerability?
4. Can it be reproduced?
5. Can it be verified independently?
6. Is there a plausible benign explanation?
7. What evidence supports the conclusion?
8. What is the confidence?
9. Can another tester reproduce it?

If the answers are not strong enough the finding is **not confirmed**. It is kept with its evidence so a
human can decide. Five statuses exist, and they are never merged or renamed:

| Status | Meaning |
|---|---|
| `Confirmed` | Passed the full gate |
| `Detected` | Signal observed and reproduced, not independently verified |
| `Potential` | Signal observed, a benign explanation is not excluded |
| `Needs Manual Verification` | The engine stopped, a person decides |
| `Informational` | Not a vulnerability |

Out-of-band bugs (blind SSRF, XXE, command injection) are confirmed through OAST: Sentinel mints a
unique address per injection, over HTTP and DNS, and only a callback to that exact address counts.

---

## Coverage

**Active checks** (each one ships a vulnerable fixture and a safe twin that must produce zero findings):
SQL injection, NoSQL injection, LDAP injection, XPath injection, command injection, SSTI, SSI, XSS,
DOM XSS (real headless browser), XXE, SSRF (including cloud metadata), open redirect, CRLF injection,
path traversal, host header attacks, CORS misconfiguration, insecure deserialization, GraphQL
(introspection and batching), IDOR, request smuggling (CL.TE and TE.CL), exposed files, content
discovery with soft-404 calibration, and information disclosure.

Injection checks run at every insertion point: query parameters, form bodies, JSON bodies, cookies and
a set of injectable headers.

**AWS-aware checks.** S3 buckets are probed only at the bucket the target already points at
(anonymous listing and ACL), AWS endpoints are signed with SigV4 so authorized API testing works, and
the WAF behavior engine measures whether the edge reacts to attack-shaped probes. CloudFront, API
Gateway, S3 and ELB fingerprints are recorded as observations, never as findings.

**Local source review (`sentinel code`).** Static analysis of a checkout: hardcoded secrets
(redacted in evidence, with optional liveness validation against the owning service), dangerous
calls, SQL built by strings, weak crypto, disabled protections, and dependency advisories enriched
with reachability (is the vulnerable package actually imported?). The SARIF reports from gitleaks,
Trivy and Snyk can be ingested into one deduplicated board, and `sentinel correlate` joins code
findings with runtime findings on the same parameter. The desktop app has a Correlate tab that links
a project's stored findings into attack chains, shared root causes and combinations that make each
other worse, each with its evidence and fix-first advice.

**Adaptive offensive validation engine.** Sentinel builds an attack-surface graph from observed
responses, raises vulnerability hypotheses with explicit rationale and required evidence, and
executes them under a three-class safety model: Class A (safe autonomous checks, in scope only),
Class B (operator-enabled active testing) and Class C (destructive or exfiltrating operations,
never autonomous). The autonomous IDOR loop establishes a baseline with the resource owner,
re-requests with a second account, reproduces the differential, and confirms only on that
evidence — a 403 for the second account is treated as working access control. The JWT probe tests
`alg:none`, tampered claims and genuinely expired tokens non-destructively; the GraphQL probe
reads an owner's object with another account's credentials and counts only a real `data` payload
as proof. An end-to-end run against a live OWASP Juice Shop exercises the whole pipeline.

**Reasoning advisor (`sentinel advise`).** An optional LLM proposer with zero execution authority.
`sentinel advise --target <url> --emit-prompt` observes the target, builds the attack-surface graph,
raises the deterministic hypotheses, and prints a prompt you can hand to any model. The model's JSON
reply goes back through `sentinel advise --target <url> --proposals reply.json`, where every proposal
is validated: unknown kinds, unknown or restricted operations, endpoints outside the scanned surface
and duplicates of deterministic hypotheses are rejected; accepted proposals still pass the same
Class A/B/C gate before anything could run. The advisor can only suggest — it never executes.

**Passive checks (24):** security headers, cookie attributes, mixed content, directory listing, weak CSP,
cacheable sensitive responses, card numbers (Luhn-checked and redacted), sensitive comments, server
error leaks, private IP disclosure, missing CSRF tokens, plus JWT, OAuth, gRPC and WebSocket analysis.

**Both schemes.** A scan reads the other scheme of the same site as well (HTTP for an HTTPS target and
the reverse), so HSTS and the other header checks run on HTTPS even when the target was given as HTTP.
Two transport checks compare what each scheme returns, without following redirects:
`TRANSPORT-001` (plain HTTP serves content instead of redirecting to HTTPS) and `TRANSPORT-002` (the site
answers on HTTP but nothing answers on HTTPS). Targets with an explicit port are skipped, because the other
scheme's port is unknown. Turn it off with `--single-scheme`, or `"both_schemes": false` in the API.

**Tools**

| Tool | What it does |
|---|---|
| **Proxy / Intercept** | HTTP and HTTPS interception, request and body editing, history, match and replace, WebSocket |
| **Repeater** | Manual request testing with history, timing and response inspection |
| **Intruder** | Payload positions, Sniper, Pitchfork and Cluster Bomb, rate limits and a hard request cap |
| **Scanner** | Passive and active engine with scope enforcement and live progress |
| **Crawler** | Links, forms, API routes, sitemaps, and an optional JS-rendered crawl for single-page apps |
| **Decoder / Comparer** | Encodings, JWT inspection, hash identification, line, header and JSON diffs |
| **Sequencer** | Token entropy and randomness analysis with methodology and confidence |
| **Attack graph** | Links related findings into attack chains |
| **Plugins** | Process-isolated plugins with explicit capabilities and a signed marketplace |
| **Reports** | HTML, JSON, Markdown, PDF and SARIF |

---

## Architecture

```
Scope → Discovery → Proxy → Manual testing → Fuzzing → Scanning
      → Verification → Evidence → Findings → Reporting → Regression
```

The engine is split into focused modules under `src/`, each with its own models, errors and tests:
`proxy`, `scanner`, `crawler`, `intruder`, `repeater`, `scope`, `findings`, `evidence`, `reporting`,
`oast`, `plugins`, `jwt`, `oauth`, `graphql`, `grpc`, `websocket`, `http2`, `http3`, `aws`,
`codereview`, `offensive`, `intelligence` and more. A persistent execution registry (`task_state`)
keeps every long-running operation's status, phase, progress and findings readable from any screen —
a task never depends on a mounted view.

---

## Proof, not promises

Detection and false-positive behaviour are measured together. Vulnerable fixtures must be detected, and
their safe twins must produce **zero** findings. That rule is a CI gate.

| Suite | What it enforces |
|---|---|
| Engine tests | 602 unit tests across the engine, including the HTTP/HTTPS transport checks |
| `bench_security_headers` | Header findings only on served HTML 2xx documents; HSTS only over HTTPS |
| `bench_xss` | Only verbatim, unescaped reflections count |
| `bench_sqli`, `bench_sqli_e2e` | New errors against a baseline; absolute and relative timing; material directional change |
| `headless_e2e`, `oast_ssrf_e2e` | The whole pipeline against local vulnerable and safe servers |
| `juice_shop_e2e` | The offensive validation engine against a live OWASP Juice Shop (opt-in, authorized target) |
| `intercept_e2e`, `proxy_https_e2e` | Intercept decisions, tunnel handling and HTTP/2 relay |

CI also runs the clippy correctness gate (`-D clippy::correctness -D clippy::suspicious`), the Tauri
compile check and the UI build.

---

## Website

`site/` is a static landing page with no build step. `vercel.json` at the repository root makes Vercel serve
`site/` directly, so a default import of this repository deploys the page without changing any dashboard
setting.

The page is hardened by default: a strict Content-Security-Policy with no `unsafe-inline` (scripts and styles
are external files), HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a locked-down
Permissions-Policy, and COOP, CORP and COEP. Fonts are self-hosted, so a visit makes no request to any third
party. `site/.well-known/security.txt` says where to report a vulnerability. Renew its `Expires` date within a
year.

---

## Design

The app and the site share one design system: a night-sky canvas, the lavender Vigil mark, hairline
rules and IBM Plex type with Sora for display. Color is structural. Lavender marks focus, selection
and live state, and severity colors appear only on severity marks. Verification status is shown by
shape, so it reads in grayscale. Tokens are in [`ui/src/styles/tokens.css`](ui/src/styles/tokens.css).

---

## Contributing

New scanner rules, protocol support, transforms, plugin capabilities and fixtures are welcome. Every
detection rule must come with tests that prove it finds the vulnerable case **and** stays silent on
the safe case.

## Ethical use

You are responsible for complying with the law and for getting explicit permission before testing any
system. Do not use Sentinel against systems you do not own or have written authorization to test.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

<div align="center">

<img src="assets/logo.svg" alt="Sentinel" width="56"/>

**Sentinel**, findings you can defend.

</div>
