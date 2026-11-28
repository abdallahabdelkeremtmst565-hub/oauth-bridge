# Security notes

oauth-bridge is pre-release. It has not had an independent security review.

What it does to limit risk (each is covered by a test in `tests/`):
- Only loopback sign-in URLs are accepted and only loopback callbacks are forwarded.
- The `state` value in a pasted callback must match the login attempt (override is explicit and warns).
- The `--web` link uses a random secret path, is one-time by default, expires (`--link-ttl`), and disables itself after `--max-attempts` bad pastes.
- Web pages are sent with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` and a restrictive Content-Security-Policy.
- No dependencies are required to run it, and it sends no telemetry.

What it does not do: authenticate the person using the link beyond the secret URL, protect a link you post in public, or work as a hardened multi-user service. Do not expose `--web-host 0.0.0.0` on an untrusted network.

Report problems privately through GitHub's "Report a vulnerability" on this repository, or open an issue without secrets or tokens.
