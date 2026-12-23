# Security policy

## Reporting

Report a vulnerability in this repository to the operator privately at contact@phrourios.com. Do
not open a public issue with a working exploit, a credential or a description of a live system.

## Deployment model

Watchpost binds to `127.0.0.1` on purpose. It has no TLS, no rate limiting and no account system
of its own; a mesh VPN, WireGuard or an SSH tunnel supplies the perimeter. Do not expose it
directly to the internet. Keep basic auth on even behind a VPN.

## Data handling

- No secrets in the repository. Credentials live in the file named by `WATCHPOST_CREDS`, with mode
  600.
- Feed and collector content is untrusted input. Render it with `textContent`; never evaluate or
  inject it as markup.
- Wall mode strips items marked `priv` before sending the payload to the client.
- Collector snapshots are evidence: keep provenance and do not rewrite raw data.

## Scope

Host observation, vulnerability reachability, code and infrastructure graphing, and endpoint
response belong to separate companion products. Report issues in those repositories there.
