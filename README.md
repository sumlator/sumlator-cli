# Sumlator CLI (`sumlator`)

Zero-dependency Node.js CLI (Node 18+) for querying [Sumlator](https://sumlator.com) domain rankings, running bulk lookups, and enforcing HTTP security header / SSL / SPF / DMARC policies in CI/CD pipelines.

## Installation

```bash
# Run directly via GitHub npx (zero dependencies)
npx -y github:tqpqpqp/sumlator-cli google.com
npx -y github:tqpqpqp/sumlator-cli search 'html:"js.stripe.com"'
npx -y github:tqpqpqp/sumlator-cli evidence cloudflare.com
```

Requirements: **Node.js 18+** (uses built-in `fetch`, zero runtime dependencies).

## Commands

### 1. Raw Web Stack Search (`search`)

Query raw HTML/script tags (`html:`), HTTP headers (`header:`), body text (`body:`), multi-level paths (`path:`), 9,200+ technologies (`tech:`), keywords (`kw:`), DNS/email (`spf:`, `has:bimi`, `has:ipv6`), AppSec (`eol:`, `missing:`, `ip:`, `issuer:`, `server:`, `sec:`), and JSON-LD schemas (`schema:`) across 6.5M+ crawled sites:

```bash
sumlator search 'html:"js.stripe.com"'
sumlator search 'header:"content-security-policy" country:US'
sumlator search 'tech:cloudflare path:/pricing' --json
```

### 2. Reverse Script, Header & Stack Lookup (`reverse`)

Extract rare `<script src>`, HTTP headers, and `/paths` from any domain — or find every website sharing a snippet, header, or path:

```bash
sumlator reverse stripe.com
sumlator reverse 'js.stripe.com' --limit 15
sumlator reverse 'x-vercel-id' --json
sumlator reverse '/llms.txt' --no-live
```

### 3. Raw ZSTD Crawl Evidence & Tech Detection Proof (`evidence`)

```bash
sumlator evidence cloudflare.com
sumlator evidence stripe.com --json
```

### 4. Domain Profile Lookup

Fetches Global Rank, Chrome CrUX traffic bucket, Open PageRank, DNS/Email/Hosting providers, Security Grade, and Domain Age from `GET /api/v1/domain/{domain}`.

```bash
sumlator google.com
sumlator github.com --json
sumlator example.com --api https://sumlator.com
```

### 5. Live Security Audit (CI/CD Gate)

Calls `GET /api/v1/live/inspect?domain={domain}` to inspect HTTP security headers (`A+` to `F`), SSL/TLS certificate status, SPF, and DMARC. Exits with code **`0`** on pass and **`1`** on fail.

```bash
# Require at least grade B (default)
sumlator audit example.com

# Enforce grade A and require DMARC + SPF
sumlator audit example.com --min-grade A --require-dmarc --require-spf

# Machine-readable JSON output
sumlator audit example.com --min-grade B --require-dmarc --json
```

Grade scale: `A+ > A > B > C > D > F`.

### 6. Bulk Domain Lookup

Reads domains from a text file (one per line, whitespace, or comma-separated; `#` comments ignored) or stdin (`-`), automatically batches up to 500 domains per `POST /api/v1/bulk` request, and renders a ranked ASCII table.

```bash
sumlator bulk domains.txt
sumlator bulk domains.txt --json
cat domains.txt | sumlator bulk -
```

## Options & Environment Variables

| Option | Env Variable | Default | Description |
| --- | --- | --- | --- |
| `--api <url>` | `SUMLATOR_API_URL` | `https://sumlator.com` | Sumlator API base URL |
| `--api-key <key>` | `SUMLATOR_API_KEY` | *(empty)* | Optional API key sent as `X-API-Key` |
| `--limit <n>` | — | `20` | Max results for `reverse` (`1`–`50`) |
| `--no-live` | — | `false` | Disable live fetch fallback in `reverse` domain lookup |
| `--min-grade <grade>` | — | `B` | Minimum security grade for `audit` (`A+`, `A`, `B`, `C`, `D`, `F`) |
| `--require-dmarc` | — | `false` | Fail `audit` if DMARC record is missing |
| `--require-spf` | — | `false` | Fail `audit` if SPF record is missing |
| `--json` | — | `false` | Print raw JSON output |
| `--timeout <ms>` | — | `20000` | HTTP request timeout (`1000`–`120000`) |

## Links

- **Live Web Search Engine (6.5M+ Crawled Sites + 126.1M Backlink Graph):** https://sumlator.com/explorer
- **Reverse Script, Header & Stack Lookup:** https://sumlator.com/tools/reverse-stack
- **Expired / Dropped Domain Hunter:** https://sumlator.com/tools/expired-domains
- **80 Stack-vs-Stack Comparisons:** https://sumlator.com/tech-compare
- **125 Curated Website Cohorts:** https://sumlator.com/lists
- **15 SQL-Verified Studies (SHA-256):** https://sumlator.com/reports
- **Open Datasets (Parquet / CSV):** https://sumlator.com/datasets
- **Open Datasets GitHub Repo (CC BY 4.0):** https://github.com/tqpqpqp/sumlator-open-datasets
- **README Profile Card Studio:** https://sumlator.com/badge
- **Official Zero-Auth MCP Server (20 tools):** https://github.com/tqpqpqp/sumlator-mcp

## License

MIT
