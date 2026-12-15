# Security

## Reporting a problem

Please do **not** open a public issue for security problems. Use GitHub's
private reporting instead: **Security → Report a vulnerability** on
https://github.com/Homiiix/meshgate. Include the version (`meshgate version`),
what you did and what happened.

## How MeshGate protects a setup

- **Dashboard ↔ servers:** every server keeps one TLS connection to the
  dashboard, pinned to the dashboard's own certificate (not to any CA), and
  signs in with its own Ed25519 key. Join tokens expire.
- **One-line install:** the `curl` line pins the dashboard's public key, the
  install code is single-purpose and expires after an hour, and every file is
  checked against SHA-256 sums before anything is installed.
- **Dashboard login:** username and password (salted hash, constant-time
  check), 5 failed attempts per address per 5 minutes, session cookies are
  HttpOnly, SameSite=Strict and expire after 12 hours; state-changing requests
  need a CSRF token.
- **Public certificate:** the optional Let's Encrypt certificate uses the
  dashboard's existing key; port 80 is only opened while a certificate is
  being validated.
- **Add-ons** (rathole, frp, xray, …) are downloaded at pinned versions and
  checked against pinned SHA-256 hashes.

## Supported versions

Only the latest release gets fixes.
