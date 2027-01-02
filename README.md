# Sumlator CLI (`sumlator-cli` v2.1)

[![npm](https://img.shields.io/npm/v/sumlator-cli?color=09090b)](https://www.npmjs.com/package/sumlator-cli) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25889302.svg)](https://doi.org/10.5281/zenodo.25889302) · [Chrome Web Store](https://chromewebstore.google.com/detail/sumlator-%E2%80%94-web-stack-seo/ebmliplkmomomfbgbibhpoockalhnknl) · [Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/sumlator-%E2%80%94-web-stack-seo/pccalmcbdefodgbcmngbmkabijlokago) · [Live Portal](https://sumlator.github.io/sumlator-cli/)

**Zero-dependency Node.js 18+ CLI (`16` commands · zero API key)** for **[Sumlator](https://sumlator.com)**: **(1) Multi-Source Website Rankings** (`19.5M+` domains · `9` independent sources · `238` countries), **(2) Raw Web Stack Search** (`8.9M+` crawled sites · `126.1M` archive & `1.53B` backlinks), **(3) Tech Stack & Infrastructure** (`9,200+` / `49K` signatures), and **(4) Live Security, OSINT & AI-Readiness** (`SSL` · `Headers A+..F` · `SPF/DMARC` · `Web CVEs` · `/llms.txt`).

```bash
# Run in 5 seconds (zero install, zero API key)
npx -y sumlator-cli cloudflare.com --json
```

```json
// Live output from `npx -y sumlator-cli cloudflare.com --json`:
{
  "domain": "cloudflare.com",
  "global_rank": 34,
  "pagerank": 9.78,
  "total_countries": 211,
  "sources": { "tranco_rank": 2, "opr_rank": 11, "umbrella_rank": 84, "majestic_rank": 145, "cf_radar_rank": 200, "crux_rank": 5000 },
  "tech": { "security_grade": "A+", "dns_provider": "Cloudflare", "email_provider": "Cloudflare Email Security", "has_spf": true, "has_dmarc": true }
}
```

![Sumlator CLI live terminal output](docs/screenshot-cli.png)

Supports `--table` (default), `--json`, formula-safe `--csv` (CWE-1236 neutralized), bulk enrichment (up to `2,000` domains), live CI/CD security audits, and `36` CC BY 4.0 open datasets.

## Installation

```bash
# Run directly via npx (zero dependencies)
npx -y sumlator-cli google.com
npx -y sumlator-cli backlinks stripe.com --tld org
npx -y sumlator-cli cve CVE-2024-3094
npx -y sumlator-cli ownership stripe.com
npx -y sumlator-cli migrations --from wordpress --to shopify
npx -y sumlator-cli compare stripe.com adyen.com paypal.com
npx -y sumlator-cli datasets --list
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

### 11. Side-by-Side Domain Comparison (`compare`)

Compare **2 to 5 domains** in a single `POST /api/v1/bulk` request (Global Rank, CrUX, Open PageRank, Security Grade, Referring Subnets, Hosting/CDN, SPF/DMARC, and Top Tech Stack):

```bash
sumlator compare stripe.com adyen.com paypal.com
sumlator compare github.com gitlab.com --csv
sumlator compare vercel.com netlify.com cloudflare.com --json
```

### 12. Competitor Link Intersect (`intersect`)

Find referring domains linking to **2 to 4 competitors** (`POST /api/v1/tools/link-intersect`), optionally excluding your own `--target` domain:

```bash
sumlator intersect stripe.com adyen.com --target squareup.com --limit 20
sumlator intersect github.com gitlab.com bitbucket.org --csv
```

### 13. Subdomain Discovery (`subdomains`)

Discover subdomains via the live Active DNS + CT + DB pipeline (`GET /api/v1/live/subdomains`), or pass `--no-ct` to query the indexed **7.8M ranked subdomains** store directly (`GET /api/v1/explore?scope=subdomains`):

```bash
sumlator subdomains github.com --limit 20
sumlator subdomains stripe.com --no-ct --csv
sumlator subdomains cloudflare.com --json
```

### 14. Live DNSBL Safety & Reputation (`safety`)

Run live DNS blocklist checks (`GET /api/v1/live/safety`) merged fail-open with catalog reputation (`GET /api/v1/domain/{domain}` — Global Rank, Security Grade, SPF/DMARC, Domain Age):

```bash
sumlator safety example.com
sumlator safety stripe.com --json
sumlator safety github.com --csv
```

### 15. Expired & Expiring Domains (`expired`)

Search **612K dropped archive candidates** (`--mode dropped`, default) or upcoming RDAP expirations (`--mode expiring`) via `GET /api/v1/tools/expired-domains`:

```bash
sumlator expired --tld io --q cloud --limit 20
sumlator expired --mode expiring --tld com --csv
sumlator expired --tld dev --json
```

### 16. Live Open Datasets (`datasets`)

List all **8 live `<1ms` open datasets** (`--list`, offline) or fetch records from a specific dataset (`GET /api/v1/datasets/{name}?format=json`):

```bash
sumlator datasets --list
sumlator datasets --list --json
sumlator datasets top-1000-global --limit 10
sumlator datasets tech-market-share --limit 25 --csv
```

## Options & Environment Variables

| Option | Env Variable | Default | Description |
| --- | --- | --- | --- |
| `--api <url>` | `SUMLATOR_API_URL` | `https://sumlator.com` | Sumlator API base URL |
| `--api-key <key>` | `SUMLATOR_API_KEY` | *(empty)* | Optional API key sent as `X-API-Key` |
| `--limit <n>` | — | `20` | Max results (`1`–`50`) |
| `--offset <n>` | — | `0` | Pagination offset (`backlinks`) |
| `--direction <val>` | — | — | `backlinks`: `inbound`/`outbound`; `migrations`: `gainers`/`losers`/`flows` |
| `--tld <tld>` | — | — | TLD filter (`backlinks`, `expired`) |
| `--q <str>` | — | — | Substring filter (`backlinks`, `cve`, `expired`) |
| `--tech <slug>` | — | — | Technology slug (`cve`, `migrations`) |
| `--from <slug>` / `--to <slug>` | — | — | Filter migration flows by source/target tech |
| `--category <cat>` | — | — | Category filter (`migrations`) |
| `--window <win>` | — | `all` | Time window (`30d`, `90d`, `all`) for `migrations` |
| `--kev` | — | `false` | Filter `cve` list to CISA KEV only |
| `--severity <sev>` | — | — | Filter `cve` list (`critical`, `high`, `medium`, `low`) |
| `--target <domain>` | — | — | Target domain to exclude (`intersect`) |
| `--no-live` | — | `false` | Disable live fetch fallback in `reverse` |
| `--no-ct` | — | `false` | Query indexed 7.8M subdomains only (`subdomains`) |
| `--mode <mode>` | — | `dropped` | Expired domains mode (`dropped` or `expiring`) |
| `--list` | — | `false` | List all 8 live open datasets (`datasets`) |
| `--min-grade <grade>` | — | `B` | Minimum security grade for `audit` (`A+`..`F`) |
| `--require-dmarc` / `--require-spf` | — | `false` | Fail `audit` if DMARC or SPF is missing |
| `--json` / `--csv` / `--table` | — | `--table` | Output format (`--csv` is formula-injection safe) |
| `--timeout <ms>` | — | `20000` | HTTP request timeout (`1000`–`120000`) |

## Links

- **Live Web Search Engine (7.2M+ Crawled + 126.1M Archive):** https://sumlator.com/explorer
- **Web CVE Exposure Catalog (1,487 CVEs):** https://sumlator.com/cve
- **Reverse Brand Ownership:** https://sumlator.com/tools/reverse-ownership
- **Technology Migrations:** https://sumlator.com/migrations
- **Official Zero-Auth MCP Server (28 tools + Resources + Prompts):** https://github.com/sumlator/sumlator-mcp
- **GitHub Action Security Audit (SARIF 2.1.0 + CVE Gate):** https://github.com/sumlator/sumlator-security-audit
- **Google Sheets Formulas (`=SUMLATOR_BULK`):** https://github.com/sumlator/sumlator-sheets

## License

MIT
---

## Sumlator 4-Pillar Open Ecosystem (`sumlator.com` — 100% Free, Zero Auth)

Sumlator unites **Multi-Source Website Rankings (`19.5M+` domains · `9` independent sources · `238` countries)**, **Raw Web Stack Search (`8.9M+` deep-crawled sites & `126.1M` backlinks)**, **Tech Stack & Infrastructure Intelligence (`9,200+` signatures)**, and **Live Security / OSINT / AI-Readiness (`SSL`, `Headers`, `SPF/DMARC`, `Web CVEs`, `/llms.txt`)**:

| Channel | Official Link / Quick Install |
|---|---|
| **Multi-Source Website Rankings & Explorer** | [Top Websites (19.5M+ / 9 Sources)](https://sumlator.com/top) · [Raw Stack Explorer](https://sumlator.com/explorer) · [OpenAPI 3.1 Docs](https://sumlator.com/developers) |
| **Browser Extensions (Official Stores)** | [Chrome Web Store](https://chromewebstore.google.com/detail/sumlator-%E2%80%94-web-stack-seo/ebmliplkmomomfbgbibhpoockalhnknl) · [Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/sumlator-%E2%80%94-web-stack-seo/pccalmcbdefodgbcmngbmkabijlokago) |
| **Official SDKs & Packages** | **PyPI:** [`pip install sumlator`](https://pypi.org/project/sumlator/) · **Go:** [`pkg.go.dev/github.com/sumlator/sumlator-go`](https://pkg.go.dev/github.com/sumlator/sumlator-go@v1.0.0) · **TS/Edge:** [`npm sumlator-sdk`](https://www.npmjs.com/package/sumlator-sdk) · **n8n:** [`npm n8n-nodes-sumlator`](https://www.npmjs.com/package/n8n-nodes-sumlator) · **CLI:** [`npx sumlator-cli`](https://www.npmjs.com/package/sumlator-cli) · **MCP:** [`sumlator-mcp`](https://www.npmjs.com/package/sumlator-mcp) |
| **IDE & Agent Tooling** | [VS Code / Cursor Extension](https://github.com/sumlator/sumlator-vscode) · [Raycast Extension](https://github.com/sumlator/sumlator-raycast) · [Agent Skills (`skills.sh`)](https://github.com/sumlator/sumlator-agent-skills) · [AI Agent Starters](https://github.com/sumlator/sumlator-ai-agent-examples) |
| **4 Public Kaggle Notebooks (CC BY 4.0)** | [AI Economy & `/llms.txt`](https://www.kaggle.com/code/sumlator/ai-economy-llms-txt-adoption-3m) · [Email & DNS Centralization](https://www.kaggle.com/code/sumlator/email-dns-infrastructure-centralization-7m) · [Web CVE & Hosting ASN](https://www.kaggle.com/code/sumlator/web-cve-hosting-asn-security-posture) · [B2B SaaS DNS TXT](https://www.kaggle.com/code/sumlator/b2b-saas-dns-txt-verification-share-7m) |
