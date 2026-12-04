# Security policy

This development branch deploys the readable source directly. `_worker.js` is a legacy,
obfuscated artifact and is not a reviewed or supported deployment input.

- Store `PASSWORD`, proxy credentials, API tokens and Telegram credentials as Worker secrets.
- Do not pass proxy credentials in URLs; URLs are commonly retained in logs and browser history.
- Restrict the KV editor and subscription URL as sensitive administrative endpoints.
- Keep Cloudflare observability sampling appropriate for the traffic volume and never log secrets.

Report vulnerabilities privately to the repository owner. Do not include live credentials or
production traffic captures in a report.
