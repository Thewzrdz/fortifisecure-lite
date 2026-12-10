# FortifiSecure

[![CI](https://github.com/Thewzrdz/fortifisecure-lite/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Thewzrdz/fortifisecure-lite/actions/workflows/ci.yml)

FortifiSecure is a console that checks an IP address, domain, URL or file hash against VirusTotal, urlscan.io and AbuseIPDB. It needs no account. It runs live at https://fortifisecure.com.

This repository previously held a reduced version of the app. It now holds the full source.

## Run it yourself

You need Node.js 20 and your own API keys from VirusTotal, urlscan.io and AbuseIPDB. A provider without a key reports an inconclusive result and the others still work.

```sh
cp .env.example .env     # then put your own keys in .env
npm ci
set -a; . ./.env; set +a  # the dev server does not read .env by itself
npm run dev               # http://localhost:5000
```

## Not built yet

* No accounts, and no history shared between devices. Finished results stay in the browser's local storage.
* One target per lookup. There is no bulk lookup and no file upload: files are checked by hash.
* No database. Scans are kept in server memory and are lost when the server restarts.
* The deployment setup of fortifisecure.com is not in this repository.

The security self-assessment of this repository is in [SECURITY-AUDIT.md](SECURITY-AUDIT.md).

## How it works

1. The browser talks only to this server, through `POST /api/scans` and `GET /api/scans/:id`.
2. The server checks the target, starts the provider lookups in the background and returns a scan ID.
3. The server holds the API keys and makes every call to the providers. The browser never sees a key.
4. The page polls until the providers have finished, then shows each provider's result and a combined verdict with a confidence value.

Scan results are kept in server memory for 30 minutes (at most 500 scans). The browser keeps finished results in local storage.

Other commands:

```sh
npm run check             # TypeScript type check
npm test                  # Vitest
npm run build             # client and server into dist/
```

After `npm run build`, run it with `NODE_ENV=production node --env-file=.env dist/index.js` (Node 20.6 or later). `npm run start` does the same without loading `.env`.

All settings are listed in `.env.example`. None is required.

## Security design

* API keys are read from the environment on the server only. They are not sent to the browser.
* Targets are checked before any lookup. Private, loopback, link-local, carrier-grade NAT, documentation, multicast and other reserved addresses are refused (`server/ip-policy.ts`). Domains are resolved on the server and only public addresses are kept (`server/resolve.ts`). The server does not fetch the submitted URL itself.
* Rate limits apply per visitor and to the whole server, with `Retry-After` on refusals (`server/rate-limit.ts`, `server/routes.ts`).
* Client addresses are taken from the proxy chain by a measured trust policy. Anything a client puts at the left of `X-Forwarded-For` is ignored (`server/proxy-trust.ts`). `TRUST_PROXY` overrides the policy.
* Optional origin authentication: when `ORIGIN_AUTH_SECRET` is set, requests must carry the secret in the `X-Origin-Auth` header or are refused (`server/origin-auth.ts`).
* Helmet sets security headers. In production its default Content-Security-Policy is on (`server/app.ts`).
* The app sends `Strict-Transport-Security: max-age=63072000; includeSubDomains`, without `preload`. If your host adds its own header, set `HSTS_MODE=platform` and the app sends none, so a response never carries two policies. Any other value means `app`.
* Cross-origin browser calls are allowed only from `ALLOWED_ORIGINS`, without credentials.
* No accounts, no database and no cookies.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Tests

293 tests in 14 files, run with Vitest (`npm test`). They need no network and no keys.

## License

MIT. See [LICENSE](LICENSE).

## Author

Eugenio Sebastian Perez, https://eugeniosebastianperez.com
