# Safe Security Probes

Read-only checks for common web misconfigurations: security headers, CORS, open redirect, cookie flags, and JWT structure.

## Run it
```bash
npm install
npm test
npm run demo
npx tsx cli.ts https://staging.my-app.example --authorised
```

## Authorised use only
Run this only against systems you own or have written permission to test.

## Output and limits
See [`sample-output/`](sample-output/), generated from the bundled demo app.
This is a configuration check, not a penetration test: it does not find business logic flaws.
