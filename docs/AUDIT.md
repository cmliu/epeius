# Modernization audit

## Source of truth

`明文源码.js` is the only reviewed deployment source. The legacy `_worker.js` is a
552 KB obfuscated artifact produced by an old workflow. Its behavior cannot be reliably
reviewed or reproduced from a pinned dependency graph, so the workflow is disabled and
Wrangler deploys the readable source directly.

## Changes in this branch

- Added strict, bounded Trojan and SOCKS5 parsing with unit tests.
- Snapshotted authentication and outbound-proxy settings per WebSocket connection to avoid
  cross-request mutation of security-sensitive state.
- Awaited initial outbound setup so failures propagate to the WebSocket lifecycle.
- Escaped wildcard rules before creating regular expressions.
- Made Upgrade header matching case-insensitive.
- Moved Telegram notification work to `ctx.waitUntil` and removed the plaintext third-party
  IP geolocation request.
- Replaced raw exception responses with a request ID and structured server-side error log.
- Added a pinned runtime baseline, CI, a Wrangler dry run, observability configuration and
  least-privilege workflow permissions.

## Compatibility

The password path, SHA-224 Trojan authentication, WebSocket transport, SOCKS5/PROXYIP
fallbacks, KV editor and subscription response formats remain available. The generated
obfuscated file is intentionally no longer refreshed; consumers that copied `_worker.js`
must switch to Wrangler or the readable module.

## Known limits

- HTTP subscription-generation settings still originate in legacy module-level variables.
  Cloudflare isolates may process overlapping requests, so a later phase should move the
  remaining subscription builder into a request-scoped configuration object.
- End-to-end TCP, SOCKS and client compatibility require a Cloudflare preview deployment and
  real clients; local tests cannot emulate `cloudflare:sockets` or production routing.
- External subscription converters and address feeds remain optional legacy integrations.
  Availability and privacy of user-configured endpoints are outside this repository's control.
- The current password-in-path interface is retained for compatibility. Treat subscription
  URLs as secrets and plan a token-based administrative interface before exposing the editor.
