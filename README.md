# FortifiSecure Lite

[![CI](https://github.com/Thewzrdz/fortifisecure-lite/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Thewzrdz/fortifisecure-lite/actions/workflows/ci.yml)

A small lookup console for threat indicators. Paste an IP address, domain, URL or file hash. The server queries VirusTotal, urlscan.io and AbuseIPDB in parallel and the page shows what each one reports, side by side.

This is the open version of the lookup console that runs at [fortifisecure.com](https://fortifisecure.com).

There are no accounts and no database. Results live in server memory for 30 minutes so the page can poll for them. The browser keeps finished results in local storage so they stay available after that.

## What the lite version leaves out

The live site at fortifisecure.com also gives a combined verdict and a confidence score for each lookup. The scoring rules and the way results are combined are held back from this lite version.

## How it works

1. The browser sends `POST /api/scans` with one target string.
2. The server classifies the target as IPv4, IPv6, domain, URL, MD5, SHA-1 or SHA-256 and rejects anything else, including private and reserved addresses and internal host names.
3. The server answers `202` with a scan ID and starts the provider lookups in the background:
   * VirusTotal: the existing report for a hash or IP. For a URL or domain, the existing URL report if there is one, then a fresh URL analysis.
   * urlscan.io: a fresh unlisted scan for URLs and domains. Not used for IPs and hashes.
   * AbuseIPDB: the IP itself, or the public addresses a domain or URL host resolves to (up to 10).
4. The browser polls `GET /api/scans/:id` until every provider has settled.
5. The page shows each provider's own fields and its status. Nothing is combined or re-scored.

### What each provider panel shows

| Provider | Fields shown, as the provider reports them |
| --- | --- |
| VirusTotal | Engine counts by category, the engines that reported malicious or suspicious with their result names, provider categories, analysis date, link to the report |
| urlscan.io | urlscan's own overall verdict fields (score, malicious flag, categories, brands, tags), page screenshot, contacted IPs, domains and countries, link to the report |
| AbuseIPDB | Abuse confidence score, total reports, distinct reporters, ISP, usage type, country, whitelist flag, report categories, the 20 newest reports |

Each provider has a status:

| Status | Meaning |
| --- | --- |
| `pending` | Still running |
| `complete` | The provider answered and its data is shown |
| `inconclusive` | No key configured, no record, or the provider timed out |
| `error` | The provider returned an error or could not be reached |
| `not_applicable` | The provider does not support this target type |

## Architecture

```
client/            React + Vite + Tailwind single page app
  src/pages/       Home (form and local history), ScanResult (provider panels)
  src/lib/         local history storage, plain-text summary for copy
server/
  index.ts         entry point: static files in production, Vite middleware in development
  app.ts           Express app: helmet, CSP, CORS allowlist, body limit, JSON errors
  routes.ts        API routes and background provider runs
  indicator.ts     pure target detection and normalization
  ip-policy.ts     private and reserved address ranges
  resolve.ts       DNS resolution that keeps only public addresses
  rate-limit.ts    per-client and global limits with bounded memory
  scan-store.ts    in-memory scan cache with expiry and a size cap
  screenshot.ts    allowlisted urlscan screenshot fetch
  http.ts          size-capped response reading for provider calls
  virustotal.ts    provider clients
  urlscan.ts
  abuseipdb.ts
shared/            types and the request schema used by both sides
tests/             Vitest suites
```

## API

### `POST /api/scans`

Request body, JSON, at most 16 KB, no other fields allowed:

```json
{ "target": "example.com" }
```

Responses:

| Status | When |
| --- | --- |
| `202` | Scan created. Body is the scan object below with `status: "pending"`. |
| `400` | Body is not valid JSON, has extra fields, or the target is not a supported public indicator. Body is `{ "error": "..." }`. |
| `413` | Body is larger than 16 KB. |
| `429` | The client went over its per-minute limit. Has a `Retry-After` header. |
| `503` | The server-wide per-minute limit was reached. Has a `Retry-After` header. |

### `GET /api/scans/:id`

Returns `200` with the scan object, or `404` when the ID is unknown or older than 30 minutes. Sent with `Cache-Control: no-store`.

```json
{
  "id": "random 32 character ID",
  "target": "example.com",
  "targetType": "domain",
  "createdAt": "2026-06-01T00:00:00.000Z",
  "expiresAt": "2026-06-01T00:30:00.000Z",
  "status": "pending",
  "providers": {
    "virusTotal": { "status": "pending", "reason": "VirusTotal lookup is queued." },
    "urlscan":    { "status": "pending", "reason": "urlscan analysis is queued." },
    "abuseIPDB":  { "status": "pending", "reason": "AbuseIPDB lookup is queued." }
  }
}
```

`status` is `pending` while any provider is pending and `complete` after all of them have settled. When a provider completes, its entry gets a `data` object with the fields listed above. The exact shapes are in `shared/types.ts`.

### `GET /api/scans/:id/urlscan-screenshot`

Returns the urlscan screenshot for that scan as an image. The server only fetches `https://urlscan.io/screenshots/<uuid>.png`, does not follow redirects, and accepts PNG, JPEG or WebP up to 5 MB.

## Run it locally

You need Node.js 22.12 or later. Free accounts with VirusTotal, urlscan.io and AbuseIPDB give you API keys. The free tiers have daily quotas. Any provider without a key reports `inconclusive` and the rest still work.

```sh
npm ci
cp .env.example .env    # then put your own keys in .env
npm run build
node --env-file=.env dist/index.js
```

Open http://127.0.0.1:5000.

For development with hot reload:

```sh
npx tsx --env-file=.env server/index.ts
```

Other scripts:

```sh
npm run check   # TypeScript
npm test        # Vitest
```

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | empty | VirusTotal API key |
| `URLSCAN_API_KEY` | empty | urlscan.io API key |
| `ABUSEIPDB_API_KEY` | empty | AbuseIPDB API key |
| `PORT` | `5000` | Listen port |
| `HOST` | `127.0.0.1` | Listen address. Set `0.0.0.0` in a container. |
| `TRUST_PROXY` | off | Number of reverse proxy hops in front of the app (for example `1`), or the proxy addresses. Leave empty when clients connect directly. `true` is refused. |
| `ALLOWED_ORIGINS` | empty | Comma-separated origins allowed to call the API from another site. Same-origin use needs nothing. |
| `SCAN_RATE_LIMIT_PER_MINUTE` | `10` | New scans per client per minute |
| `SCAN_GLOBAL_LIMIT_PER_MINUTE` | `60` | New scans per minute for the whole server |

## Security design

* Input is validated twice: a strict schema for the request body, then the indicator parser. Private, loopback, link-local, CGNAT, documentation, multicast and other reserved addresses are refused, whether given directly or as a URL host. So are names like `localhost`, `*.internal` and `*.local`, numeric host forms like `0x7f.1`, and URLs with credentials.
* The server never fetches the user's URL itself. Only the providers do. The one server-side fetch of a provider asset is the urlscan screenshot, which is limited to an exact URL pattern built from a validated scan ID.
* Domains are resolved with the DNS resolver (not the hosts file) with a 3 second timeout. Only public addresses are kept, so internal DNS answers never reach AbuseIPDB or the response.
* Rate limiting is per client and server-wide. The client address only comes from `X-Forwarded-For` when `TRUST_PROXY` is set. IPv6 clients are grouped by /64. Memory for the limiter and the scan cache is capped.
* Every outbound call has a timeout. Provider responses are size-capped and type-checked before they reach the browser.
* Helmet sets the usual headers. The production CSP allows scripts from the same origin only and fonts from Google Fonts. Framing is denied.
* API keys are read from the environment, sent only to their own provider, and never logged or returned. Error messages carry the HTTP status at most, not provider bodies or stack traces.
* The form tells users that URLs and domains are submitted to urlscan.io (unlisted) and VirusTotal, and that neither submission is private.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Limitations

* State is in memory. A restart drops pending scans, and running more than one instance needs a shared store and a shared rate limiter.
* URL and domain lookups wait up to about 45 seconds for VirusTotal and urlscan.io. Free API tiers can run out during heavy use.
* VirusTotal URL submissions and unlisted urlscan.io scans are visible to those services and their research communities.
* The AbuseIPDB lookup covers the addresses the host resolved to from this server at lookup time. A site behind a CDN shows the CDN's addresses.
* Local history lives in the browser's local storage on one device.
* There is no user-level access control. Anyone with a scan ID can read that scan until it expires. IDs are 192-bit random values.

## License

MIT. See [LICENSE](LICENSE).
