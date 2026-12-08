# Security probe report

Target: http://127.0.0.1:4599
Date: 2026-12-08

## Findings: 1

### Missing security headers: content-security-policy, strict-transport-security, x-content-type-options, x-frame-options, referrer-policy
CONFIRMED | severity medium

`content-security-policy` — controls which scripts may run — absent means XSS has no second line of defence
`strict-transport-security` — forces HTTPS — absent allows an SSL-strip downgrade
`x-content-type-options` — stops MIME sniffing
`x-frame-options` — stops clickjacking via framing (or use CSP frame-ancestors)
`referrer-policy` — stops full URLs leaking to third parties

- Expected: Response carries content-security-policy, strict-transport-security, x-content-type-options, x-frame-options, referrer-policy
- Actual: Those headers are absent. Status 200.
- Impact: Weakens defence-in-depth; raises the impact of any XSS or MITM.
- Fix: Set the headers at the edge (CDN or reverse proxy) so every route inherits them.

## Not run

- jwt_structure: no token supplied (pass --jwt)
