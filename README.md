# Sumlator CLI (`sumlator-cli` v2.0)

[![npm version](https://img.shields.io/npm/v/sumlator-cli?style=flat&color=09090b)](https://www.npmjs.com/package/sumlator-cli)
[![GHCR Container](https://img.shields.io/badge/GHCR-ghcr.io%2Ftqpqpqp%2Fsumlator--cli_v2.0.0-09090b?style=flat)](https://github.com/tqpqpqp/sumlator-cli/pkgs/container/sumlator-cli)
[![Homebrew Tap](https://img.shields.io/badge/Homebrew-brew_install_tqpqpqp%2Ftap%2Fsumlator-09090b?style=flat)](https://github.com/tqpqpqp/homebrew-tap)
[![Scoop Bucket](https://img.shields.io/badge/Scoop-scoop_install_sumlator-09090b?style=flat)](https://github.com/tqpqpqp/scoop-bucket)

> Live docs & interactive recipes: https://tqpqpqp.github.io/sumlator-cli/
> Install via **npm** (`npx -y sumlator-cli`), **Homebrew** (`brew install tqpqpqp/tap/sumlator`), **Windows Scoop** (`scoop bucket add sumlator https://github.com/tqpqpqp/scoop-bucket && scoop install sumlator`), or **Docker/GHCR** (`docker run --rm ghcr.io/tqpqpqp/sumlator-cli:latest`).

> Live docs & setup portal: https://tqpqpqp.github.io/sumlator-cli/

Zero-dependency Node.js CLI (Node 18+) for querying [Sumlator](https://sumlator.com) — 19.5M+ domain rankings, 7.2M+ deep-crawled websites, 126.1M Common Crawl backlinks, 1,487 tracked web CVEs, reverse brand ownership, technology migrations, bulk lookups (up to 1,000/batch), and CI/CD security audits.

Supports `--table` (default), `--json`, and formula-safe `--csv` (neutralizes spreadsheet formula injection `=`, `+`, `-`, `@`).

## Installation

```bash
# Run directly via GitHub npx (zero dependencies)
npx -y sumlator-cli google.com
npx -y sumlator-cli backlinks stripe.com --tld org
npx -y sumlator-cli cve CVE-2024-3094
npx -y sumlator-cli ownership stripe.com
npx -y sumlator-cli migrations --from wordpress --to shopify
npx -y sumlator-cli bulk domains.txt --csv
```

Requirements: **Node.js 18+** (uses built-in `fetch`, zero runtime dependencies).

## Commands

### 1. Backlinks Lookup (`backlinks`)

Query Common Crawl 126.1M inbound referring domains or outbound linked domains ordered by PageRank (`GET /api/v1/backlinks/{domain}`):

```bash
sumlator backlinks stripe.com
sumlator backlinks stripe.com --direction outbound --limit 25
sumlator backlinks stripe.com --tld org --q docs --csv
```

### 2. Web CVE Telemetry & Domain Advisories (`cve`)

Inspect a single CVE (`/api/v1/cve/{id}`), check passive CVE advisories for a domain (`/api/v1/domain/{domain}`), or filter the 1,487 tracked web CVEs (`/api/v1/cve`):

```bash
sumlator cve CVE-2024-3094
sumlator cve example.com --json
sumlator cve --tech wordpress --kev --severity critical --csv
```

### 3. Reverse Brand Ownership (`ownership`)

Uncover sibling websites sharing public identifiers (AdSense `pub-`, GTM, GA, Meta Pixel, `ads.txt`, `sameAs`, favicon hash) via `GET /api/v1/tools/ownership`:

```bash
sumlator ownership stripe.com --limit 20
sumlator ownership GTM-XXXXXXX --csv
```

### 4. Technology Migrations (`migrations`)

Inspect verified technology switches (`GET /api/v1/migrations`) with `--from`, `--to`, `--tech`, `--category`, `--direction` (`gainers`, `losers`, `flows`), and `--window` (`30d`, `90d`, `all`):

```bash
sumlator migrations --from wordpress --to shopify
sumlator migrations --category cdn --direction gainers --window 90d
sumlator migrations --tech cloudflare --csv
```

### 5. Bulk Domain Lookup (`bulk`)

Reads domains from a file, stdin (`-`), or inline CLI arguments, batches up to **1,000 domains** per `POST /api/v1/bulk` request, and outputs `--table`, `--json`, or formula-safe `--csv`:

```bash
sumlator bulk domains.txt
sumlator bulk domains.txt --csv > enriched.csv
sumlator bulk stripe.com github.com vercel.com --json
cat domains.txt | sumlator bulk -
```

### 6. Raw Web Stack Search (`search`)

```bash
sumlator search 'html:"js.stripe.com"'
sumlator search 'header:"content-security-policy" country:US'
sumlator search 'tech:cloudflare path:/pricing' --json
```

### 7. Reverse Script, Header & Stack Lookup (`reverse`)

```bash
sumlator reverse stripe.com
sumlator reverse 'js.stripe.com' --limit 15
sumlator reverse 'x-vercel-id' --json
sumlator reverse '/llms.txt' --no-live
```

### 8. Raw ZSTD Crawl Evidence (`evidence`)

```bash
sumlator evidence cloudflare.com
sumlator evidence stripe.com --json
```

### 9. Domain Profile Lookup (`<domain>`)

```bash
sumlator google.com
sumlator github.com --json
```

### 10. Live Security Audit (`audit`)

Calls `GET /api/v1/live/inspect?domain={domain}` to inspect HTTP security headers (`A+` to `F`), SSL/TLS, SPF, and DMARC. Exits `0` on pass and `1` on fail.

```bash
sumlator audit example.com --min-grade B --require-dmarc --require-spf
```

## Options & Environment Variables

| Option | Env Variable | Default | Description |
| --- | --- | --- | --- |
| `--api <url>` | `SUMLATOR_API_URL` | `https://sumlator.com` | Sumlator API base URL |
| `--api-key <key>` | `SUMLATOR_API_KEY` | *(empty)* | Optional API key sent as `X-API-Key` |
| `--limit <n>` | — | `20` | Max results (`1`–`50`) |
| `--offset <n>` | — | `0` | Pagination offset (`backlinks`) |
| `--direction <val>` | — | — | `backlinks`: `inbound`/`outbound`; `migrations`: `gainers`/`losers`/`flows` |
| `--tld <tld>` | — | — | TLD filter for `backlinks` |
| `--q <str>` | — | — | Substring filter (`backlinks`, `cve`) |
| `--tech <slug>` | — | — | Technology slug (`cve`, `migrations`) |
| `--from <slug>` / `--to <slug>` | — | — | Filter migration flows by source/target tech |
| `--category <cat>` | — | — | Category filter (`migrations`) |
| `--window <win>` | — | `all` | Time window (`30d`, `90d`, `all`) for `migrations` |
| `--kev` | — | `false` | Filter `cve` list to CISA KEV only |
| `--severity <sev>` | — | — | Filter `cve` list (`critical`, `high`, `medium`, `low`) |
| `--no-live` | — | `false` | Disable live fetch fallback in `reverse` |
| `--min-grade <grade>` | — | `B` | Minimum security grade for `audit` (`A+`..`F`) |
| `--require-dmarc` / `--require-spf` | — | `false` | Fail `audit` if DMARC or SPF is missing |
| `--json` / `--csv` / `--table` | — | `--table` | Output format (`--csv` is formula-injection safe) |
| `--timeout <ms>` | — | `20000` | HTTP request timeout (`1000`–`120000`) |

## Links

- **Live Web Search Engine (7.2M+ Crawled + 126.1M Archive):** https://sumlator.com/explorer
- **Web CVE Exposure Catalog (1,487 CVEs):** https://sumlator.com/cve
- **Reverse Brand Ownership:** https://sumlator.com/tools/reverse-ownership
- **Technology Migrations:** https://sumlator.com/migrations
- **Official Zero-Auth MCP Server (20 tools):** https://github.com/tqpqpqp/sumlator-mcp
- **GitHub Action Security Audit (SARIF 2.1.0 + CVE Gate):** https://github.com/tqpqpqp/sumlator-security-audit
- **Google Sheets Formulas (`=SUMLATOR_BULK`):** https://github.com/tqpqpqp/sumlator-sheets

## License

MIT
