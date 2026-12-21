/* A deliberately vulnerable local target for testing Sentinel end to end.
   NOT for production: it echoes query parameters unescaped and sends weak
   security headers on purpose, so the scanner has real findings to catch. */
const http = require('http')

const PORT = 8899

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`)
  const q = url.searchParams.get('q') ?? ''

  // Deliberately weak security headers (the passive rules should flag these).
  res.setHeader('Server', 'testtarget/1.0')
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.setHeader('Content-Security-Policy', "default-src * 'unsafe-inline'") // weak CSP
  // No X-Frame-Options, no HSTS, no X-Content-Type-Options — all flaggable.

  if (url.pathname === '/echo') {
    // Reflected, unescaped: the XSS rule should catch `<script>` in q.
    res.end(`<!doctype html><html><body><h1>Search</h1><p>Results for: ${q}</p></body></html>`)
    return
  }

  res.end(`<!doctype html><html><body><h1>Test target</h1><p>Try /echo?q=1</p></body></html>`)
})

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[test-target] listening on http://127.0.0.1:${PORT} (vulnerable on purpose)`)
})
