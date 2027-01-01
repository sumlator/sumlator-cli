#!/usr/bin/env node

import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';

const VERSION = '2.1.0';
const DEFAULT_API_URL = 'https://sumlator.com';
const DEFAULT_TIMEOUT_MS = 20_000;
const MAX_BULK_BATCH = 1000;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;
const CSV_FORMULA_PREFIX_RE = /^[\s\x00-\x1f]*[=+\-@\t\r]/;

const GRADE_ORDER = ['F', 'D', 'C', 'B', 'A', 'A+'];
const GRADE_SCORE = {
  F: 1,
  D: 2,
  C: 3,
  B: 4,
  A: 5,
  'A+': 6,
};

const SECURITY_HEADER_LABELS = [
  ['strict-transport-security', 'Strict-Transport-Security (HSTS)'],
  ['content-security-policy', 'Content-Security-Policy (CSP)'],
  ['x-frame-options', 'X-Frame-Options'],
  ['x-content-type-options', 'X-Content-Type-Options'],
  ['referrer-policy', 'Referrer-Policy'],
  ['permissions-policy', 'Permissions-Policy'],
];

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function printHelp() {
  const text = `
Sumlator CLI v${VERSION} — Domain Intelligence, Backlinks, CVE, Subdomains & Datasets (0 dependencies)

USAGE
  sumlator <domain> [options]
  sumlator search "<query>" [options]
  sumlator reverse <domain|snippet> [options]
  sumlator backlinks <domain> [options]
  sumlator cve [<CVE-ID>|<domain>] [options]
  sumlator ownership <domain|identifier> [options]
  sumlator migrations [options]
  sumlator evidence <domain> [options]
  sumlator audit <domain> [options]
  sumlator bulk <file|-|domains...> [options]
  sumlator compare <d1> <d2> [d3..d5] [options]
  sumlator intersect <c1> <c2> [c3..c4] [--target <domain>] [options]
  sumlator subdomains <domain> [--no-ct] [options]
  sumlator safety <domain> [options]
  sumlator expired [--tld <tld>] [--q <kw>] [--mode dropped|expiring] [options]
  sumlator datasets [name] [--list] [options]

COMMANDS
  <domain>              Fetch ranking profile (Global Rank, CrUX, Open PageRank,
                        DNS/Email/Hosting, Security Grade, Domain Age).
  search "<query>"      Run raw web stack search (html:, header:, body:,
                        tech:, kw:, path:, schema:, server:, eol:, missing:,
                        ip:, issuer:, spf:, has:bimi, has:ipv6, lang:, country:, tld:).
  reverse <input>       Reverse-lookup shared <script src>, HTTP headers,
                        /paths, or extract rare fingerprints from a domain.
  backlinks <domain>    Look up Common Crawl 126.1M inbound or outbound links
                        ordered by PageRank (--direction inbound|outbound, --tld, --q).
  cve [id|domain]       Look up a CVE ID (/api/v1/cve/:id), inspect passive CVE
                        advisories for a domain, or list web CVEs (--tech, --kev, --severity).
  ownership <input>     Reverse brand ownership via shared AdSense, GTM, GA,
                        Meta Pixel, ads.txt, or favicon hash (/api/v1/tools/ownership).
  migrations            Technology switching flows & net gainers/losers
                        (--from, --to, --tech, --category, --direction, --window).
  evidence <domain>     Inspect raw ZSTD HTTP headers, tech detection proof,
                        script tags, and data provenance for a crawled domain.
  audit <domain>        Run live security inspection (HTTP Headers, SSL/TLS,
                        SPF, DMARC) and exit 0 on pass or 1 on fail for CI/CD.
  bulk <source...>      Bulk lookup up to ${MAX_BULK_BATCH} domains per batch from a file,
                        stdin ("-"), or inline domain arguments.
  compare <d1..d5>      Side-by-side comparison of 2..5 domains in one bulk call
                        (Rank, CrUX, OPR, Grade, Subnets, Hosting/CDN, SPF/DMARC, Tech).
  intersect <c1..c4>    Find referring domains linking to 2..4 competitors
                        (--target <domain> to exclude your own domain, --limit).
  subdomains <domain>   Live subdomain discovery (Active DNS + CT + DB) or fast
                        indexed-only lookup across 7.8M ranked subdomains (--no-ct).
  safety <domain>       Live DNSBL / blocklist safety check merged with catalog
                        reputation (Global Rank, Security Grade, SPF/DMARC, Age).
  expired               Search 612K dropped archive candidates or expiring RDAP
                        domains (--tld, --q, --mode dropped|expiring, --limit).
  datasets [name]       List all 8 live <1ms open datasets (--list) or fetch
                        records from a named dataset (--limit, --table/--json/--csv).

OPTIONS
  --api <url>           API base URL (default: $SUMLATOR_API_URL or ${DEFAULT_API_URL})
  --api-key <key>       Optional API key sent via X-API-Key header
                        (default: $SUMLATOR_API_KEY)
  --limit <n>           Max results (1..50, default: 20)
  --offset <n>          Pagination offset for backlinks (default: 0)
  --direction <val>     backlinks: inbound|outbound; migrations: gainers|losers|flows
  --tld <tld>           Filter backlinks or expired domains by TLD (e.g. org, gov)
  --q <str>             Substring filter (backlinks, cve, expired)
  --tech <slug>         Technology slug filter (cve, migrations)
  --from <slug>         Source technology filter for migrations flows
  --to <slug>           Target technology filter for migrations flows
  --category <cat>      Category filter for migrations (cms, cdn, ecommerce, ...)
  --window <win>        Time window for migrations: 30d, 90d, all (default: all)
  --kev                 Filter CVE list to CISA KEV only
  --severity <sev>      Filter CVE list by severity: critical, high, medium, low
  --target <domain>     Target domain to exclude in intersect
  --no-live             Disable live fetch fallback in reverse domain lookup
  --no-ct               Use indexed 7.8M subdomains only (skip live CT logs)
  --mode <mode>         Expired domains mode: dropped (default) or expiring
  --list                List all 8 available open datasets
  --min-grade <grade>   Minimum security grade for audit: A+, A, B, C, D, F
                        (default: B)
  --require-dmarc       Fail audit if DMARC record is missing
  --require-spf         Fail audit if SPF record is missing
  --json                Output raw JSON
  --csv                 Output formula-safe RFC 4180 CSV
  --table               Output ASCII table (default)
  --timeout <ms>        HTTP request timeout in ms (default: ${DEFAULT_TIMEOUT_MS})
  -h, --help            Show this help message
  -v, --version         Show CLI version

ENVIRONMENT
  SUMLATOR_API_URL      Default API base URL (default: ${DEFAULT_API_URL})
  SUMLATOR_API_KEY      Optional API key sent via X-API-Key header

EXAMPLES
  sumlator google.com
  sumlator search 'html:"js.stripe.com" tech:cloudflare'
  sumlator backlinks stripe.com --direction inbound --tld org --csv
  sumlator cve CVE-2024-3094
  sumlator ownership stripe.com --limit 20
  sumlator migrations --from wordpress --to shopify
  sumlator bulk domains.txt --csv
  sumlator compare stripe.com adyen.com paypal.com
  sumlator intersect stripe.com adyen.com --target squareup.com --limit 20
  sumlator subdomains github.com --no-ct --limit 20
  sumlator safety example.com
  sumlator expired --tld io --q cloud --mode dropped
  sumlator datasets --list
  sumlator datasets top-1000-global --limit 10 --csv
  sumlator audit example.com --min-grade B --require-dmarc
`.trim();
  console.log(text);
}

function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  let value = raw.trim().toLowerCase();
  if (!value) return null;

  // Strip protocol if user passed a full URL
  value = value.replace(/^https?:\/\//i, '');
  // Strip path, query, fragment
  value = value.split(/[/?#]/, 1)[0];
  // Strip credentials if present
  if (value.includes('@')) {
    value = value.slice(value.lastIndexOf('@') + 1);
  }
  // Strip port
  value = value.replace(/:\d+$/, '');
  // Strip trailing dots and leading www.
  value = value.replace(/\.+$/, '');
  while (value.startsWith('www.')) {
    value = value.slice(4);
  }

  if (!value || value.length > 253 || !HOSTNAME_RE.test(value)) {
    return null;
  }
  return value;
}

function normalizeApiUrl(raw) {
  const candidate = (raw || DEFAULT_API_URL).trim();
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid API URL: ${candidate}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`API URL must use http:// or https:// (got ${parsed.protocol})`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

function normalizeGrade(raw) {
  if (typeof raw !== 'string') return null;
  const g = raw.trim().toUpperCase();
  return Object.prototype.hasOwnProperty.call(GRADE_SCORE, g) ? g : null;
}

function formatNumber(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}

function formatRank(n) {
  if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0) return '—';
  return `#${formatNumber(Math.round(n))}`;
}

function formatDelta(delta) {
  if (typeof delta !== 'number' || !Number.isFinite(delta) || delta === 0) return '';
  if (delta > 0) return `(+${formatNumber(delta)})`;
  return `(${formatNumber(delta)})`;
}

function formatCruxRank(cruxRank) {
  if (typeof cruxRank !== 'number' || !Number.isFinite(cruxRank) || cruxRank <= 0) return '—';
  return `Top ${formatNumber(Math.round(cruxRank))}`;
}

function formatPageRank(pr, oprRank) {
  const hasPr = typeof pr === 'number' && Number.isFinite(pr) && pr > 0;
  const hasOpr = typeof oprRank === 'number' && Number.isFinite(oprRank) && oprRank > 0;
  if (!hasPr && !hasOpr) return '—';
  const parts = [];
  if (hasPr) parts.push(`${pr.toFixed(2)} / 10`);
  if (hasOpr) parts.push(`OPR ${formatRank(oprRank)}`);
  return parts.join(' · ');
}

function formatDomainAge(registeredAt) {
  if (!registeredAt || typeof registeredAt !== 'string') return '—';
  const parsed = Date.parse(registeredAt);
  if (!Number.isFinite(parsed)) return '—';
  const diffMs = Date.now() - parsed;
  if (diffMs < 0) return registeredAt.slice(0, 10);
  const years = diffMs / (365.2425 * 24 * 60 * 60 * 1000);
  const dateStr = new Date(parsed).toISOString().slice(0, 10);
  if (years >= 1) {
    return `${years.toFixed(1)} yrs (since ${dateStr})`;
  }
  const days = Math.floor(diffMs / (24 * 60 * 60 * 1000));
  return `${days} days (since ${dateStr})`;
}

// null = the DNS lookup got no answer, which is not the same as a missing record.
function missingOrUnchecked(present) {
  return present === false ? 'Missing' : 'Not checked (no DNS answer)';
}

function formatBool(val, trueLabel = 'Yes', falseLabel = 'No') {
  if (val === true) return trueLabel;
  if (val === false) return falseLabel;
  return '—';
}

function truncateCell(str, maxLen) {
  const s = String(str ?? '—');
  if (s.length <= maxLen) return s;
  if (maxLen <= 1) return s.slice(0, maxLen);
  return `${s.slice(0, maxLen - 1)}…`;
}

function renderKeyValueTable(title, rows) {
  const normalizedRows = rows.map(([k, v]) => [String(k), String(v ?? '—')]);
  const keyWidth = Math.max(10, ...normalizedRows.map(([k]) => k.length));
  const maxValWidth = 64;
  let actualValWidth = 18;
  for (const [, v] of normalizedRows) {
    actualValWidth = Math.max(actualValWidth, Math.min(maxValWidth, v.length));
  }
  const innerWidth = Math.max(title.length + 2, keyWidth + actualValWidth + 5);
  const adjustedValWidth = innerWidth - keyWidth - 5;

  const top = `+${'-'.repeat(innerWidth)}+`;
  const sep = `+${'-'.repeat(keyWidth + 2)}+${'-'.repeat(adjustedValWidth + 2)}+`;
  const titleLine = `| ${title.padEnd(innerWidth - 2)} |`;

  const lines = [top, titleLine, sep];
  for (const [k, v] of normalizedRows) {
    const val = truncateCell(v, adjustedValWidth);
    lines.push(`| ${k.padEnd(keyWidth)} | ${val.padEnd(adjustedValWidth)} |`);
  }
  lines.push(sep);
  return lines.join('\n');
}

function renderGridTable(headers, rows, rightAlignCols = new Set()) {
  const colWidths = headers.map((h, i) => {
    let w = String(h).length;
    for (const row of rows) {
      w = Math.max(w, String(row[i] ?? '').length);
    }
    return w;
  });

  const border = `+${colWidths.map((w) => '-'.repeat(w + 2)).join('+')}+`;
  const formatRow = (cols) =>
    `|${cols
      .map((cell, i) => {
        const text = String(cell ?? '');
        const padded = rightAlignCols.has(i)
          ? text.padStart(colWidths[i])
          : text.padEnd(colWidths[i]);
        return ` ${padded} `;
      })
      .join('|')}|`;

  const lines = [border, formatRow(headers), border];
  for (const row of rows) {
    lines.push(formatRow(row));
  }
  lines.push(border);
  return lines.join('\n');
}

async function apiRequest(apiUrl, path, { method = 'GET', body, apiKey, timeoutMs } = {}) {
  const url = `${apiUrl}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs ?? DEFAULT_TIMEOUT_MS);

  const headers = {
    Accept: 'application/json',
    'User-Agent': `sumlator-cli/${VERSION} (Node ${process.version})`,
  };
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  try {
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    const rawText = await res.text();
    let json = null;
    if (rawText) {
      try {
        json = JSON.parse(rawText);
      } catch {
        json = null;
      }
    }

    if (!res.ok) {
      const apiMsg =
        (json && typeof json.message === 'string' && json.message) ||
        (json && typeof json.error === 'string' && json.error) ||
        res.statusText ||
        `HTTP ${res.status}`;
      let retrySec = null;
      if (json && typeof json.retry_after_seconds === 'number' && Number.isFinite(json.retry_after_seconds)) {
        retrySec = Math.max(0, Math.ceil(json.retry_after_seconds));
      } else {
        const headerRetry = res.headers.get('retry-after');
        if (headerRetry) {
          const parsedRetry = Number.parseInt(headerRetry, 10);
          if (Number.isFinite(parsedRetry) && parsedRetry >= 0) {
            retrySec = parsedRetry;
          }
        }
      }
      const retryHint = res.status === 429 && retrySec !== null ? ` (retry after ${retrySec}s)` : '';
      const rateLimitGuidance =
        res.status === 429
          ? '. Get a free API key at https://sumlator.com/developers#api-keys (set SUMLATOR_API_KEY) or download open datasets at https://sumlator.com/datasets'
          : '';
      const err = new Error(`API ${res.status}: ${apiMsg}${retryHint}${rateLimitGuidance}`);
      err.status = res.status;
      err.payload = json;
      err.retryAfterSeconds = retrySec;
      throw err;
    }

    if (json === null) {
      throw new Error(`API returned non-JSON response (${res.status}) from ${path}`);
    }
    return json;
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error(`Request timed out after ${timeoutMs ?? DEFAULT_TIMEOUT_MS}ms (${path})`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function csvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  str = str.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (str && CSV_FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function renderCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return lines.join('\n');
}

function parseArgs(argv) {
  const positional = [];
  const opts = {
    api: process.env.SUMLATOR_API_URL || DEFAULT_API_URL,
    apiKey: process.env.SUMLATOR_API_KEY || '',
    json: false,
    csv: false,
    table: false,
    help: false,
    version: false,
    minGrade: 'B',
    requireDmarc: false,
    requireSpf: false,
    limit: 20,
    offset: 0,
    direction: '',
    tld: '',
    q: '',
    tech: '',
    from: '',
    to: '',
    category: '',
    window: '',
    kev: false,
    severity: '',
    noLive: false,
    target: '',
    noCt: false,
    list: false,
    mode: '',
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--csv') {
      opts.csv = true;
    } else if (arg === '--table') {
      opts.table = true;
    } else if (arg === '--kev') {
      opts.kev = true;
    } else if (arg === '--no-live') {
      opts.noLive = true;
    } else if (arg === '--no-ct') {
      opts.noCt = true;
    } else if (arg === '--list') {
      opts.list = true;
    } else if (arg === '--require-dmarc') {
      opts.requireDmarc = true;
    } else if (arg === '--require-spf') {
      opts.requireSpf = true;
    } else if (arg === '--api' || arg.startsWith('--api=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --api');
      opts.api = val;
    } else if (arg === '--api-key' || arg.startsWith('--api-key=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --api-key');
      opts.apiKey = val;
    } else if (arg === '--limit' || arg.startsWith('--limit=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const parsed = Number.parseInt(val, 10);
      if (!Number.isFinite(parsed) || parsed < 1 || parsed > 50) {
        throw new Error('Invalid --limit value (expected 1..50)');
      }
      opts.limit = parsed;
    } else if (arg === '--offset' || arg.startsWith('--offset=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const parsed = Number.parseInt(val, 10);
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > 100_000) {
        throw new Error('Invalid --offset value (expected 0..100000)');
      }
      opts.offset = parsed;
    } else if (arg === '--direction' || arg.startsWith('--direction=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --direction');
      opts.direction = val.trim().toLowerCase();
    } else if (arg === '--tld' || arg.startsWith('--tld=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --tld');
      opts.tld = val.trim().toLowerCase().replace(/^\.+/, '');
    } else if (arg === '--q' || arg.startsWith('--q=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --q');
      opts.q = val.trim();
    } else if (arg === '--tech' || arg.startsWith('--tech=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --tech');
      opts.tech = val.trim().toLowerCase();
    } else if (arg === '--from' || arg.startsWith('--from=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --from');
      opts.from = val.trim().toLowerCase();
    } else if (arg === '--to' || arg.startsWith('--to=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --to');
      opts.to = val.trim().toLowerCase();
    } else if (arg === '--category' || arg.startsWith('--category=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --category');
      opts.category = val.trim().toLowerCase();
    } else if (arg === '--window' || arg.startsWith('--window=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --window');
      opts.window = val.trim().toLowerCase();
    } else if (arg === '--severity' || arg.startsWith('--severity=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --severity');
      const sev = val.trim().toLowerCase();
      if (!['critical', 'high', 'medium', 'low'].includes(sev)) {
        throw new Error('Invalid --severity value (expected critical, high, medium, or low)');
      }
      opts.severity = sev;
    } else if (arg === '--target' || arg.startsWith('--target=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --target');
      opts.target = val.trim();
    } else if (arg === '--mode' || arg.startsWith('--mode=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --mode');
      const modeVal = val.trim().toLowerCase();
      if (!['dropped', 'expiring'].includes(modeVal)) {
        throw new Error('Invalid --mode value (expected dropped or expiring)');
      }
      opts.mode = modeVal;
    } else if (arg === '--min-grade' || arg.startsWith('--min-grade=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!val) throw new Error('Missing value for --min-grade');
      opts.minGrade = val;
    } else if (arg === '--timeout' || arg.startsWith('--timeout=')) {
      const val = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const parsed = Number.parseInt(val, 10);
      if (!Number.isFinite(parsed) || parsed < 1000 || parsed > 120_000) {
        throw new Error('Invalid --timeout value (expected 1000..120000 ms)');
      }
      opts.timeoutMs = parsed;
    } else if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positional.push(arg);
    }
  }

  return { positional, opts };
}

async function runDomainLookup(rawDomain, opts) {
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid domain: "${rawDomain}"`);
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(apiUrl, `/api/v1/domain/${encodeURIComponent(domain)}`, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const sources = data.sources && typeof data.sources === 'object' ? data.sources : {};
  const tech = data.tech && typeof data.tech === 'object' ? data.tech : null;

  const rankParts = [formatRank(data.global_rank)];
  const deltaStr = formatDelta(data.rank_delta);
  if (deltaStr) rankParts.push(deltaStr);
  if (typeof data.composite_score === 'number' && Number.isFinite(data.composite_score)) {
    rankParts.push(`Score ${data.composite_score.toFixed(1)}`);
  }

  const cruxParts = [formatCruxRank(sources.crux_rank)];
  const extraSources = [];
  if (sources.tranco_rank) extraSources.push(`Tranco ${formatRank(sources.tranco_rank)}`);
  if (sources.majestic_rank) extraSources.push(`Majestic ${formatRank(sources.majestic_rank)}`);
  if (sources.umbrella_rank) extraSources.push(`Umbrella ${formatRank(sources.umbrella_rank)}`);
  if (extraSources.length > 0) {
    cruxParts.push(extraSources.join(', '));
  }

  const dnsLabel = tech?.dns_provider || '—';
  const emailLabel = tech?.email_provider || '—';
  const hostLabel = tech?.hosting_provider || tech?.cdn_provider || '—';
  const infraLine = `${dnsLabel} / ${emailLabel} / ${hostLabel}`;

  const secParts = [];
  if (tech && (tech.has_spf !== null || tech.has_dmarc !== null)) {
    secParts.push(
      `SPF: ${formatBool(tech.has_spf)} · DMARC: ${formatBool(tech.has_dmarc)}`,
    );
  }
  const securityLine = secParts.length > 0 ? secParts.join(' · ') : 'Not scanned yet';

  const ageStr = formatDomainAge(tech?.registered_at);
  const ageLine = tech?.registrar && ageStr !== '—' ? `${ageStr} (${tech.registrar})` : ageStr;

  const rows = [
    ['Domain', data.primary_country ? `${data.domain} (${data.primary_country})` : data.domain],
    ['Global Rank', rankParts.join(' ')],
    ['CrUX / Sources', cruxParts.join(' · ')],
    ['Open PageRank', formatPageRank(data.pagerank, sources.opr_rank)],
    ['DNS / Email / Host', infraLine],
    ['Security Grade', securityLine],
    ['Domain Age', ageLine],
  ];

  console.log(renderKeyValueTable(`SUMLATOR PROFILE · ${data.domain}`, rows));
  console.log(`Profile: ${apiUrl}/site/${data.domain}`);
  return 0;
}

function extractInspectSummary(data) {
  const root = data && typeof data === 'object' ? data : {};
  const headersObj = root.headers || root.http || null;
  const dnsEmail = root.dns_email || root.dns || null;
  const sslObj = root.ssl || root.tls || null;
  const patch = root.tech_cache_patch || {};

  const rawGrade =
    headersObj?.security_grade ??
    headersObj?.grade ??
    patch.security_grade ??
    root.security_grade ??
    null;
  const securityGrade = normalizeGrade(rawGrade);

  const securityHeaders =
    headersObj?.security_headers || patch.security_headers || null;

  const spfPresent =
    typeof dnsEmail?.spf?.present === 'boolean'
      ? dnsEmail.spf.present
      : typeof patch.has_spf === 'boolean'
        ? patch.has_spf
        : null;
  const spfPolicy = dnsEmail?.spf?.policy ?? null;

  const dmarcPresent =
    typeof dnsEmail?.dmarc?.present === 'boolean'
      ? dnsEmail.dmarc.present
      : typeof patch.has_dmarc === 'boolean'
        ? patch.has_dmarc
        : null;
  const dmarcPolicy = dnsEmail?.dmarc?.policy ?? null;

  const sslAuthorized =
    typeof sslObj?.authorized === 'boolean'
      ? sslObj.authorized
      : typeof sslObj?.valid === 'boolean'
        ? sslObj.valid
        : null;

  return {
    domain: root.domain ?? null,
    checkedAt: root.checked_at ?? null,
    elapsedMs: typeof root.elapsed_ms === 'number' ? root.elapsed_ms : null,
    httpStatus: headersObj?.status ?? patch.http_status ?? null,
    finalUrl: headersObj?.final_url ?? null,
    ttfbMs: headersObj?.total_ttfb_ms ?? patch.ttfb_ms ?? null,
    securityGrade,
    securityHeaders,
    cdnProvider: headersObj?.cdn_provider ?? patch.cdn_provider ?? null,
    dnsProvider: dnsEmail?.dns_provider ?? patch.dns_provider ?? null,
    emailProvider: dnsEmail?.email_provider ?? patch.email_provider ?? null,
    spfPresent,
    spfPolicy,
    dmarcPresent,
    dmarcPolicy,
    emailGrade: dnsEmail?.email_grade ?? null,
    hasDnssec: dnsEmail?.has_dnssec ?? patch.has_dnssec ?? null,
    hasIpv6: dnsEmail?.has_ipv6 ?? patch.has_ipv6 ?? null,
    hasCaa: dnsEmail?.has_caa ?? patch.has_caa ?? null,
    sslAuthorized,
    httpsMissing: /^No working HTTPS/.test(root.errors?.ssl ?? ''),
    sslIssuer: sslObj?.issuer ?? sslObj?.issuer_cn ?? patch.tls_issuer ?? null,
    sslProtocol: sslObj?.protocol ?? null,
    sslValidTo: sslObj?.valid_to ?? patch.tls_expires_at ?? null,
    sslDaysRemaining:
      typeof sslObj?.days_remaining === 'number' ? sslObj.days_remaining : null,
    sslError: sslObj?.authorization_error ?? sslObj?.error ?? null,
    registrar: root.rdap?.registrar ?? patch.registrar ?? null,
    registeredAt: root.rdap?.registered_at ?? patch.registered_at ?? null,
    errors: root.errors && typeof root.errors === 'object' ? root.errors : {},
  };
}

async function runAudit(rawDomain, opts) {
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid domain: "${rawDomain}"`);
  }

  const minGrade = normalizeGrade(opts.minGrade);
  if (!minGrade) {
    throw new Error(
      `Invalid --min-grade "${opts.minGrade}". Expected one of: ${GRADE_ORDER.join(', ')}`,
    );
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(
    apiUrl,
    `/api/v1/live/inspect?domain=${encodeURIComponent(domain)}`,
    {
      apiKey: opts.apiKey,
      timeoutMs: opts.timeoutMs,
    },
  );

  const summary = extractInspectSummary(data);
  const actualScore = summary.securityGrade ? GRADE_SCORE[summary.securityGrade] : 0;
  const requiredScore = GRADE_SCORE[minGrade];

  const checks = [];
  const gradePassed = actualScore >= requiredScore;
  checks.push({
    name: 'security_grade',
    label: `Security Grade (>= ${minGrade})`,
    passed: gradePassed,
    actual: summary.securityGrade || 'N/A',
    expected: `>= ${minGrade}`,
  });

  if (opts.requireSpf) {
    checks.push({
      name: 'spf',
      label: 'SPF Record Required',
      passed: summary.spfPresent === true,
      actual: summary.spfPresent === true ? `Present (${summary.spfPolicy || 'set'})` : missingOrUnchecked(summary.spfPresent),
      expected: 'Present',
    });
  }

  if (opts.requireDmarc) {
    checks.push({
      name: 'dmarc',
      label: 'DMARC Record Required',
      passed: summary.dmarcPresent === true,
      actual:
        summary.dmarcPresent === true
          ? `Present (p=${summary.dmarcPolicy || 'set'})`
          : missingOrUnchecked(summary.dmarcPresent),
      expected: 'Present',
    });
  }

  const failures = checks.filter((c) => !c.passed);
  const passed = failures.length === 0;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          domain,
          passed,
          policy: {
            min_grade: minGrade,
            require_spf: opts.requireSpf,
            require_dmarc: opts.requireDmarc,
          },
          summary: {
            security_grade: summary.securityGrade,
            http_status: summary.httpStatus,
            spf_present: summary.spfPresent,
            spf_policy: summary.spfPolicy,
            dmarc_present: summary.dmarcPresent,
            dmarc_policy: summary.dmarcPolicy,
            email_grade: summary.emailGrade,
            ssl_authorized: summary.sslAuthorized,
            ssl_days_remaining: summary.sslDaysRemaining,
            ssl_protocol: summary.sslProtocol,
            ssl_issuer: summary.sslIssuer,
            dnssec: summary.hasDnssec,
          },
          checks,
          failures,
          inspect: data,
        },
        null,
        2,
      ),
    );
    return passed ? 0 : 1;
  }

  const sslStatus =
    summary.sslAuthorized === true
      ? `Valid${summary.sslDaysRemaining !== null ? ` (${summary.sslDaysRemaining}d left)` : ''}${summary.sslProtocol ? ` · ${summary.sslProtocol}` : ''}`
      : summary.sslAuthorized === false
        ? `Invalid${summary.sslError ? ` (${summary.sslError})` : ''}`
        : summary.httpsMissing
          ? 'No working HTTPS'
          : 'Not checked (no TLS answer)';

  const spfStatus =
    summary.spfPresent === true
      ? `Present${summary.spfPolicy ? ` (${summary.spfPolicy})` : ''}`
      : missingOrUnchecked(summary.spfPresent);

  const dmarcStatus =
    summary.dmarcPresent === true
      ? `Present${summary.dmarcPolicy ? ` (p=${summary.dmarcPolicy})` : ''}`
      : missingOrUnchecked(summary.dmarcPresent);

  const headersPresentCount = summary.securityHeaders
    ? SECURITY_HEADER_LABELS.filter(([k]) => summary.securityHeaders[k] === true).length
    : null;

  const gradeLine = summary.securityGrade
    ? `${summary.securityGrade}${headersPresentCount !== null ? ` (${headersPresentCount}/${SECURITY_HEADER_LABELS.length} headers)` : ''} [min ${minGrade}]`
    : `N/A [min ${minGrade}]`;

  const rows = [
    ['Status', passed ? 'PASS' : 'FAIL'],
    ['Domain', domain],
    ['Security Grade', gradeLine],
    ['HTTP / TTFB', summary.httpStatus ? `${summary.httpStatus}${summary.ttfbMs !== null ? ` · ${summary.ttfbMs} ms` : ''}` : '—'],
    ['SSL / TLS', sslStatus],
    ['TLS Issuer', summary.sslIssuer || '—'],
    ['SPF', spfStatus],
    ['DMARC', dmarcStatus],
    ['DNSSEC / IPv6', `DNSSEC: ${formatBool(summary.hasDnssec)} · IPv6: ${formatBool(summary.hasIpv6)}`],
    ['DNS / Email / CDN', `${summary.dnsProvider || '—'} / ${summary.emailProvider || '—'} / ${summary.cdnProvider || '—'}`],
  ];

  console.log(renderKeyValueTable(`SUMLATOR SECURITY AUDIT · ${domain}`, rows));

  if (summary.securityHeaders) {
    const headerRows = SECURITY_HEADER_LABELS.map(([key, label]) => [
      label,
      summary.securityHeaders[key] === true ? 'PRESENT' : 'MISSING',
    ]);
    console.log('');
    console.log(renderGridTable(['Security Header', 'Status'], headerRows));
  }

  console.log('');
  for (const check of checks) {
    const badge = check.passed ? '[PASS]' : '[FAIL]';
    console.log(`${badge} ${check.label}: ${check.actual}`);
  }
  console.log(`Report: ${apiUrl}/site/${domain}`);

  return passed ? 0 : 1;
}

function parseDomainTokens(content) {
  const rawTokens = [];
  for (const rawLine of String(content).split(/\r?\n/)) {
    const noComment = rawLine.split('#', 1)[0].trim();
    if (!noComment) continue;
    for (const token of noComment.split(/[\s,;]+/)) {
      const cleaned = token.trim();
      if (cleaned) rawTokens.push(cleaned);
    }
  }
  return rawTokens;
}

function readDomainsFromSource(sourceArgs) {
  const args = Array.isArray(sourceArgs) ? sourceArgs.filter(Boolean) : [sourceArgs].filter(Boolean);
  if (args.length === 0) return [];
  if (args.length === 1 && args[0] === '-') {
    return parseDomainTokens(readFileSync(0, 'utf8'));
  }
  if (args.length === 1) {
    const fullPath = resolve(process.cwd(), args[0]);
    if (existsSync(fullPath)) {
      return parseDomainTokens(readFileSync(fullPath, 'utf8'));
    }
    // If not a file on disk, treat as inline domain(s) if it looks like a domain or comma-separated list
    const inlineTokens = parseDomainTokens(args[0]);
    if (inlineTokens.some((tok) => normalizeDomain(tok))) {
      return inlineTokens;
    }
    // Fall through to readFileSync so missing file path throws ENOENT clearly
    return parseDomainTokens(readFileSync(fullPath, 'utf8'));
  }
  return parseDomainTokens(args.join(' '));
}

async function runBulk(sourceArgs, opts) {
  const args = Array.isArray(sourceArgs) ? sourceArgs.filter(Boolean) : [sourceArgs].filter(Boolean);
  if (args.length === 0) {
    throw new Error('Missing file path or domains. Usage: sumlator bulk <file.txt|-|domain1 domain2>');
  }

  const label = args.length === 1 ? args[0] : `${args.length} inline arguments`;
  const rawTokens = readDomainsFromSource(args);
  if (rawTokens.length === 0) {
    throw new Error(`No domains found in ${label}`);
  }

  const validSet = new Set();
  const localInvalid = [];
  for (const token of rawTokens) {
    const normalized = normalizeDomain(token);
    if (normalized) validSet.add(normalized);
    else localInvalid.push(token);
  }

  const uniqueValid = Array.from(validSet);
  if (uniqueValid.length === 0) {
    throw new Error(`No valid domains found in ${label} (${localInvalid.length} invalid entries)`);
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const allResults = [];
  const allMissing = [];
  const allInvalid = [...localInvalid];

  for (let i = 0; i < uniqueValid.length; i += MAX_BULK_BATCH) {
    const batch = uniqueValid.slice(i, i + MAX_BULK_BATCH);
    const res = await apiRequest(apiUrl, '/api/v1/bulk', {
      method: 'POST',
      body: { domains: batch },
      apiKey: opts.apiKey,
      timeoutMs: opts.timeoutMs,
    });
    if (Array.isArray(res.results)) allResults.push(...res.results);
    if (Array.isArray(res.missing)) allMissing.push(...res.missing);
    if (Array.isArray(res.invalid)) allInvalid.push(...res.invalid);
  }

  allResults.sort((a, b) => (a.global_rank ?? Infinity) - (b.global_rank ?? Infinity));

  const aggregated = {
    total_requested: rawTokens.length,
    unique_valid: uniqueValid.length,
    found_count: allResults.length,
    missing_count: allMissing.length,
    invalid_count: allInvalid.length,
    results: allResults,
    missing: allMissing,
    invalid: allInvalid,
  };

  if (opts.json) {
    console.log(JSON.stringify(aggregated, null, 2));
    return 0;
  }

  if (opts.csv) {
    const csvRows = allResults.map((item) => [
      item.domain ?? '',
      item.global_rank ?? '',
      item.rank_delta ?? '',
      item.crux_rank ?? '',
      typeof item.pagerank === 'number' && item.pagerank > 0 ? item.pagerank.toFixed(2) : '',
      item.primary_country ?? '',
      item.tld ?? '',
      item.security_grade ?? '',
      item.has_spf === true ? 'yes' : item.has_spf === false ? 'no' : '',
      item.has_dmarc === true ? 'yes' : item.has_dmarc === false ? 'no' : '',
      item.cdn_provider ?? '',
      Array.isArray(item.tech_stack) ? item.tech_stack.join('; ') : '',
    ]);
    console.log(
      renderCsv(
        ['domain', 'global_rank', 'rank_delta', 'crux_rank', 'pagerank', 'country', 'tld', 'security_grade', 'has_spf', 'has_dmarc', 'cdn_provider', 'tech_stack'],
        csvRows,
      ),
    );
    return 0;
  }

  if (allResults.length > 0) {
    const tableRows = allResults.map((item) => [
      item.domain,
      formatRank(item.global_rank),
      formatDelta(item.rank_delta) || '—',
      formatCruxRank(item.crux_rank),
      typeof item.pagerank === 'number' && item.pagerank > 0
        ? item.pagerank.toFixed(2)
        : '—',
      item.primary_country || '—',
      item.security_grade || '—',
      item.tld ? `.${item.tld}` : '—',
    ]);
    console.log(
      renderGridTable(
        ['Domain', 'Global Rank', 'Delta', 'CrUX', 'PR', 'CC', 'Grade', 'TLD'],
        tableRows,
        new Set([1, 2, 3, 4]),
      ),
    );
  } else {
    console.log('No matching domains found in the Sumlator index.');
  }

  console.log(
    `Summary: ${allResults.length} found / ${uniqueValid.length} unique valid · ${allMissing.length} missing · ${allInvalid.length} invalid`,
  );
  if (allMissing.length > 0 && allMissing.length <= 20) {
    console.log(`Missing: ${allMissing.join(', ')}`);
  }
  return 0;
}

function buildBacklinksApiPath(domain, opts = {}) {
  const params = new URLSearchParams();
  const direction = opts.direction === 'outbound' ? 'outbound' : 'inbound';
  params.set('direction', direction);
  if (opts.limit) params.set('limit', String(opts.limit));
  if (opts.offset > 0) params.set('offset', String(opts.offset));
  if (opts.tld) params.set('tld', opts.tld);
  if (opts.q) params.set('q', opts.q);
  return `/api/v1/backlinks/${encodeURIComponent(domain)}?${params.toString()}`;
}

async function runBacklinks(rawDomain, opts) {
  if (!rawDomain) {
    throw new Error('Missing domain. Usage: sumlator backlinks <domain> [--direction inbound|outbound] [--tld org] [--limit 20]');
  }
  const domain = normalizeDomain(rawDomain);
  if (!domain) throw new Error(`Invalid domain: "${rawDomain}"`);
  if (opts.direction && opts.direction !== 'inbound' && opts.direction !== 'outbound') {
    throw new Error(`Invalid --direction "${opts.direction}" for backlinks (expected inbound or outbound)`);
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(apiUrl, buildBacklinksApiPath(domain, opts), {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  if (data.available === false) {
    console.log(data.message || `Backlink graph is currently unavailable for ${domain}.`);
    return 0;
  }

  const items = Array.isArray(data.items) ? data.items : [];
  if (opts.csv) {
    const csvRows = items.map((item) => [
      item.domain ?? '',
      item.global_rank ?? '',
      item.pr_rank ?? '',
      item.hc_rank ?? '',
      item.in_degree ?? '',
      item.out_degree ?? '',
      item.tld ?? '',
    ]);
    console.log(renderCsv(['domain', 'global_rank', 'cc_pr_rank', 'cc_hc_rank', 'in_degree', 'out_degree', 'tld'], csvRows));
    return 0;
  }

  if (items.length === 0) {
    console.log(`No ${data.direction || opts.direction || 'inbound'} backlinks found for ${domain}.`);
    return 0;
  }

  const rows = items.map((item) => [
    item.domain || '—',
    formatRank(item.global_rank),
    item.pr_rank ? `#${formatNumber(item.pr_rank)}` : '—',
    item.hc_rank ? `#${formatNumber(item.hc_rank)}` : '—',
    formatNumber(item.in_degree),
    item.tld ? `.${item.tld}` : '—',
  ]);
  console.log(renderGridTable(['Domain', 'Global Rank', 'CC PR Rank', 'HC Rank', 'In-Degree', 'TLD'], rows, new Set([1, 2, 3, 4])));
  const totalLabel =
    typeof data.total === 'number'
      ? `${formatNumber(data.total)}${data.total_is_exact === false ? '+' : ''}`
      : String(items.length);
  const partialNote = data.total_is_exact === false ? ' (partial scan)' : '';
  console.log(
    `Backlinks (${data.direction || 'inbound'}) for ${domain}: ${formatNumber(data.in_degree ?? 0)} inbound · ${formatNumber(data.out_degree ?? 0)} outbound · matched ${totalLabel}${partialNote} · showing ${items.length} · ${apiUrl}/site/${domain}`,
  );
  return 0;
}

function buildCveListApiPath(opts = {}) {
  const params = new URLSearchParams();
  if (opts.tech) params.set('tech', opts.tech);
  if (opts.kev) params.set('kev', '1');
  if (opts.severity) params.set('severity', opts.severity);
  if (opts.q) params.set('q', opts.q);
  if (opts.limit) params.set('limit', String(opts.limit));
  const qs = params.toString();
  return qs ? `/api/v1/cve?${qs}` : '/api/v1/cve';
}

async function runCve(target, opts) {
  const apiUrl = normalizeApiUrl(opts.api);

  // Mode 1: Single CVE ID lookup (e.g. CVE-2024-3094)
  if (target && CVE_ID_RE.test(target.trim())) {
    const cveId = target.trim().toUpperCase();
    const data = await apiRequest(apiUrl, `/api/v1/cve/${encodeURIComponent(cveId)}`, {
      apiKey: opts.apiKey,
      timeoutMs: opts.timeoutMs,
    });
    if (opts.json) {
      console.log(JSON.stringify(data, null, 2));
      return 0;
    }
    const techSlugs = Array.isArray(data.rules)
      ? Array.from(new Set(data.rules.map((r) => r && r.tech_slug).filter(Boolean))).join(', ')
      : '';
    const affectedSites = data.telemetry?.affected_sites ?? null;
    const confidenceTier = data.telemetry?.primary_confidence_tier ?? '';
    if (opts.csv) {
      console.log(
        renderCsv(
          ['cve_id', 'tech_slugs', 'cvss_score', 'cvss_severity', 'epss_score', 'is_kev', 'affected_sites', 'confidence_tier', 'title'],
          [[
            data.cve_id ?? cveId,
            techSlugs,
            data.cvss_score ?? '',
            data.cvss_severity ?? '',
            data.epss_score ?? '',
            data.is_kev ? 'yes' : 'no',
            affectedSites ?? '',
            confidenceTier,
            data.title ?? '',
          ]],
        ),
      );
      return 0;
    }
    const rows = [
      ['CVE ID', data.cve_id || cveId],
      ['Title', truncateCell(data.title || '—', 72)],
      ['Technologies', techSlugs || '—'],
      ['CVSS', data.cvss_score != null ? `${data.cvss_score} (${data.cvss_severity || 'N/A'})` : '—'],
      ['EPSS', typeof data.epss_score === 'number' ? `${(data.epss_score * 100).toFixed(2)}%` : '—'],
      ['CISA KEV', formatBool(Boolean(data.is_kev), 'YES (Known Exploited)', 'No')],
      ['Affected Sites', formatNumber(affectedSites)],
      ['Confidence', confidenceTier || '—'],
      ['Published', data.published_at ? String(data.published_at).slice(0, 10) : '—'],
      ['Catalog URL', data.detail_url || `${apiUrl}/cve/${cveId}`],
    ];
    console.log(renderKeyValueTable(`SUMLATOR CVE TELEMETRY · ${cveId}`, rows));
    return 0;
  }

  // Mode 2: Domain passive CVE check (e.g. sumlator cve example.com)
  if (target) {
    const domain = normalizeDomain(target);
    if (!domain) {
      throw new Error(`Invalid CVE ID or domain: "${target}". Expected CVE-YYYY-NNNN or a domain name.`);
    }
    const profile = await apiRequest(apiUrl, `/api/v1/domain/${encodeURIComponent(domain)}`, {
      apiKey: opts.apiKey,
      timeoutMs: opts.timeoutMs,
    });
    const adv = profile.security_advisories || {
      summary: { total: 0, high_confidence_count: 0, advisory_count: 0, kev_count: 0, eol_count: 0 },
      high_confidence: [],
      advisory_os_backport: [],
      eol_versions: [],
      disclaimer: '',
    };
    const allMatches = [
      ...(Array.isArray(adv.high_confidence) ? adv.high_confidence : []),
      ...(Array.isArray(adv.advisory_os_backport) ? adv.advisory_os_backport : []),
    ];

    if (opts.json) {
      console.log(JSON.stringify({ domain, security_advisories: adv }, null, 2));
      return 0;
    }

    if (opts.csv) {
      const csvRows = allMatches.map((m) => [
        domain,
        m.cve_id ?? '',
        m.tech_slug ?? '',
        m.detected_version ?? '',
        m.confidence_tier ?? '',
        m.cvss_score ?? '',
        m.cvss_severity ?? '',
        m.epss_score ?? '',
        m.is_kev ? 'yes' : 'no',
        m.title ?? '',
      ]);
      console.log(
        renderCsv(
          ['domain', 'cve_id', 'tech_slug', 'detected_version', 'confidence_tier', 'cvss_score', 'cvss_severity', 'epss_score', 'is_kev', 'title'],
          csvRows,
        ),
      );
      return 0;
    }

    if (allMatches.length === 0) {
      console.log(`No passive CVE advisories detected for ${domain}.`);
    } else {
      const rows = allMatches.map((m) => [
        m.cve_id || '—',
        m.tech_slug || '—',
        m.detected_version || '—',
        m.confidence_tier || '—',
        m.cvss_score != null ? String(m.cvss_score) : '—',
        m.is_kev ? 'KEV' : '—',
        truncateCell(m.title || '—', 36),
      ]);
      console.log(
        renderGridTable(['CVE ID', 'Tech', 'Version', 'Tier', 'CVSS', 'KEV', 'Title'], rows, new Set([4])),
      );
    }
    const summary = adv.summary || {};
    console.log(
      `Passive CVE Summary (${domain}): ${summary.high_confidence_count ?? 0} high-confidence · ${summary.advisory_count ?? 0} advisory · ${summary.kev_count ?? 0} KEV · ${summary.eol_count ?? 0} EOL`,
    );
    return 0;
  }

  // Mode 3: List web CVEs (/api/v1/cve)
  const data = await apiRequest(apiUrl, buildCveListApiPath(opts), {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });
  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }
  const items = Array.isArray(data.items) ? data.items : [];
  const totalCount = data.meta?.total ?? items.length;
  const techForItem = (c) =>
    c.primary_tech_slug || (Array.isArray(c.tech_slugs) && c.tech_slugs.length > 0 ? c.tech_slugs.join(', ') : '');
  if (opts.csv) {
    const csvRows = items.map((c) => [
      c.cve_id ?? '',
      techForItem(c),
      c.cvss_score ?? '',
      c.cvss_severity ?? '',
      c.epss_score ?? '',
      c.is_kev ? 'yes' : 'no',
      c.affected_sites ?? '',
      c.confidence_tier ?? '',
      c.title ?? '',
    ]);
    console.log(
      renderCsv(
        ['cve_id', 'primary_tech_slug', 'cvss_score', 'cvss_severity', 'epss_score', 'is_kev', 'affected_sites', 'confidence_tier', 'title'],
        csvRows,
      ),
    );
    return 0;
  }
  if (items.length === 0) {
    console.log('No CVEs matched the given filters.');
    return 0;
  }
  const rows = items.map((c) => [
    c.cve_id || '—',
    techForItem(c) || '—',
    c.cvss_score != null ? String(c.cvss_score) : '—',
    c.is_kev ? 'KEV' : '—',
    formatNumber(c.affected_sites),
    truncateCell(c.title || '—', 38),
  ]);
  console.log(renderGridTable(['CVE ID', 'Tech', 'CVSS', 'KEV', 'Sites', 'Title'], rows, new Set([2, 4])));
  console.log(`Showing ${items.length} of ${formatNumber(totalCount)} tracked web CVEs · ${apiUrl}/cve`);
  return 0;
}

async function runOwnership(targetTokens, opts) {
  const query = Array.isArray(targetTokens) ? targetTokens.join(' ').trim() : String(targetTokens || '').trim();
  if (!query) {
    throw new Error('Missing domain or identifier. Usage: sumlator ownership <domain|pub-...|GTM-...> [--limit 20]');
  }
  const apiUrl = normalizeApiUrl(opts.api);
  const path = `/api/v1/tools/ownership?q=${encodeURIComponent(query)}&limit=${encodeURIComponent(String(opts.limit || 20))}`;
  const data = await apiRequest(apiUrl, path, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const sites = Array.isArray(data.sites) ? data.sites : [];
  if (opts.csv) {
    const csvRows = sites.map((s) => [
      s.domain ?? '',
      s.score ?? '',
      s.global_rank ?? '',
      s.country ?? '',
      Array.isArray(s.shared) ? s.shared.map((x) => `${x.type}:${x.value}`).join('; ') : '',
      Array.isArray(s.tech_stack) ? s.tech_stack.join('; ') : '',
    ]);
    console.log(renderCsv(['domain', 'score', 'global_rank', 'country', 'shared_signals', 'tech_stack'], csvRows));
    return 0;
  }

  const signals = Array.isArray(data.signals) ? data.signals : [];
  if (signals.length > 0) {
    const sigRows = signals.slice(0, 15).map((sig) => [
      sig.label || sig.type || '—',
      truncateCell(sig.value || '—', 38),
      formatNumber(sig.sites),
      sig.confidence != null ? `${sig.confidence}%` : '—',
    ]);
    console.log(renderGridTable(['Signal', 'Value', 'Sites', 'Confidence'], sigRows, new Set([2, 3])));
  }

  if (sites.length === 0) {
    console.log(`No sibling domains found for ownership query "${query}".`);
  } else {
    const siteRows = sites.map((s) => [
      s.domain || '—',
      String(s.score ?? '—'),
      formatRank(s.global_rank),
      s.country || '—',
      truncateCell(Array.isArray(s.shared) ? s.shared.map((x) => x.value).join(', ') : '—', 38),
    ]);
    console.log(renderGridTable(['Sibling Domain', 'Score', 'Global Rank', 'CC', 'Shared IDs'], siteRows, new Set([1, 2])));
  }

  const truncNote = data.truncated ? ' (truncated)' : '';
  console.log(
    `Ownership (${data.mode || 'domain'}): ${formatNumber(data.total ?? sites.length)} sibling sites${truncNote} · ${signals.length}/${data.signals_total ?? signals.length} signals · ${apiUrl}/tools/reverse-ownership?q=${encodeURIComponent(query)}`,
  );
  return 0;
}

function buildMigrationsApiPath(opts = {}) {
  const params = new URLSearchParams();
  if (opts.window) params.set('window', opts.window);
  if (opts.category) params.set('category', opts.category);
  if (opts.direction) params.set('direction', opts.direction);
  if (opts.tech) {
    params.set('tech', opts.tech);
  } else if (opts.from) {
    params.set('tech', opts.from);
  } else if (opts.to) {
    params.set('tech', opts.to);
  }
  // When both --from and --to are set, fetch up to 100 flows for the source tech so rare pairs are not dropped by default limit=20.
  const effectiveLimit = opts.from && opts.to ? 100 : opts.limit;
  if (effectiveLimit) params.set('limit', String(effectiveLimit));
  const qs = params.toString();
  return qs ? `/api/v1/migrations?${qs}` : '/api/v1/migrations';
}

function matchesMigrationSide(slug, name, filter) {
  if (!filter) return true;
  const f = filter.toLowerCase();
  return String(slug || '').toLowerCase() === f || String(name || '').toLowerCase() === f;
}

async function runMigrations(opts) {
  if (opts.direction && !['gainers', 'losers', 'flows'].includes(opts.direction)) {
    throw new Error(`Invalid --direction "${opts.direction}" for migrations (expected gainers, losers, or flows)`);
  }
  if (opts.window && !['30d', '90d', 'all'].includes(opts.window)) {
    throw new Error(`Invalid --window "${opts.window}" (expected 30d, 90d, or all)`);
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(apiUrl, buildMigrationsApiPath(opts), {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  let flows = Array.isArray(data.flows) ? data.flows : [];
  if (opts.from || opts.to) {
    flows = flows.filter(
      (f) => matchesMigrationSide(f.from_slug, f.from, opts.from) && matchesMigrationSide(f.to_slug, f.to, opts.to),
    );
  }

  const outData = opts.from || opts.to ? { ...data, flows } : data;
  if (opts.json) {
    console.log(JSON.stringify(outData, null, 2));
    return 0;
  }

  if (opts.csv) {
    if (opts.direction === 'gainers' || opts.direction === 'losers') {
      const list = Array.isArray(data[opts.direction]) ? data[opts.direction] : [];
      console.log(
        renderCsv(
          ['group', 'slug', 'name', 'joined', 'left', 'net', 'retention_pct'],
          list.map((t) => [t.group ?? '', t.slug ?? '', t.name ?? '', t.joined ?? '', t.left ?? '', t.net ?? '', t.retention_pct ?? '']),
        ),
      );
      return 0;
    }
    console.log(
      renderCsv(
        ['group', 'from', 'from_slug', 'to', 'to_slug', 'count', 'top_count', 'pct_of_left'],
        flows.map((f) => [f.group ?? '', f.from ?? '', f.from_slug ?? '', f.to ?? '', f.to_slug ?? '', f.count ?? '', f.top_count ?? '', f.pct_of_left ?? '']),
      ),
    );
    return 0;
  }

  if (opts.direction === 'gainers' || opts.direction === 'losers') {
    const list = Array.isArray(data[opts.direction]) ? data[opts.direction] : [];
    if (list.length === 0) {
      console.log(`No migration ${opts.direction} matched.`);
      return 0;
    }
    const rows = list.map((t) => [
      t.group || '—',
      t.name || t.slug || '—',
      `+${formatNumber(t.joined)}`,
      `-${formatNumber(t.left)}`,
      t.net > 0 ? `+${formatNumber(t.net)}` : formatNumber(t.net),
      t.retention_pct != null ? `${t.retention_pct}%` : '—',
    ]);
    console.log(renderGridTable(['Group', 'Technology', 'Joined', 'Left', 'Net', 'Retention'], rows, new Set([2, 3, 4, 5])));
    return 0;
  }

  if (flows.length === 0) {
    console.log('No technology migration flows matched the given filters.');
    return 0;
  }
  const rows = flows.map((f) => [
    f.group || '—',
    f.from || f.from_slug || '—',
    f.to || f.to_slug || '—',
    formatNumber(f.count),
    formatNumber(f.top_count),
    f.pct_of_left != null ? `${f.pct_of_left}%` : '—',
  ]);
  console.log(renderGridTable(['Group', 'From', 'To', 'Switches', 'Top Sites', '% of Left'], rows, new Set([3, 4, 5])));
  console.log(`Migrations (${opts.window || 'all'}): ${flows.length} flows · ${apiUrl}/migrations`);
  return 0;
}

function buildReverseApiPath(queryStr, opts = {}) {
  const params = new URLSearchParams();
  params.set('q', queryStr);
  const limit = Number.isFinite(opts.limit) ? Math.max(1, Math.min(50, Math.floor(opts.limit))) : 20;
  params.set('limit', String(limit));
  if (opts.noLive) {
    params.set('live', '0');
  }
  return `/api/v1/tools/reverse-stack?${params.toString()}`;
}

async function runReverse(queryTokens, opts) {
  const queryStr = Array.isArray(queryTokens) ? queryTokens.join(' ').trim() : String(queryTokens ?? '').trim();
  if (!queryStr) {
    throw new Error('Missing domain or snippet. Example: sumlator reverse stripe.com');
  }
  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(apiUrl, buildReverseApiPath(queryStr, opts), {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  if (data.mode === 'domain') {
    const fps = Array.isArray(data.fingerprints) ? data.fingerprints : [];
    const target = data.normalizedTarget || queryStr;
    if (fps.length === 0) {
      console.log(`No selective fingerprints found for: ${target}`);
    } else {
      const rows = fps.map((fp) => [
        String(fp.kind || 'signal'),
        truncateCell(fp.label || fp.explorerQuery || '—', 38),
        formatNumber(fp.matchCount),
        fp.rarity?.label || fp.rarity?.tier || '—',
        truncateCell(fp.explorerQuery || '—', 34),
      ]);
      console.log(renderGridTable(['Type', 'Signal', 'Matches', 'Rarity', 'Query'], rows, new Set([2])));
    }
    if (data.warning) {
      console.log(`Note: ${data.warning}`);
    }
    console.log(
      `Source: ${data.dataSource || 'index'} · ${formatNumber(data.totalIndexed)} indexed · ${data.queryMs ?? '?'}ms · ${apiUrl}/tools/reverse-stack?domain=${encodeURIComponent(target)}`,
    );
    return 0;
  }

  const hits = Array.isArray(data.hits) ? data.hits : [];
  if (hits.length === 0) {
    console.log(`No domains matched reverse lookup: ${queryStr}`);
  } else {
    const rows = hits.map((it) => [
      formatRank(it.global_rank),
      it.domain,
      it.primary_country || '—',
      it.security_grade ? String(it.security_grade).toUpperCase() : '—',
      truncateCell(it.server_header || '—', 18),
      truncateCell(Array.isArray(it.tech_stack) && it.tech_stack.length ? it.tech_stack.slice(0, 4).join(', ') : '—', 34),
    ]);
    console.log(renderGridTable(['Rank', 'Domain', 'CC', 'Grade', 'Server', 'Tech Stack'], rows, new Set([0])));
  }
  const shareQ = data.explorerQuery || queryStr;
  console.log(
    `Matched: ${formatNumber(data.totalMatched ?? hits.length)} sites · Query: ${shareQ} · ${data.queryMs ?? '?'}ms · ${apiUrl}/tools/reverse-stack?q=${encodeURIComponent(shareQ)}`,
  );
  return 0;
}

const LIVE_DATASETS = [
  {
    name: 'top-1000-global',
    description: 'Top 1,000 global websites with composite rank, CrUX, OPR, security grade & stack',
    paged: false,
  },
  {
    name: 'countries-238-summary',
    description: '238 countries & territories summary (domain counts, top tech & security rates)',
    paged: false,
  },
  {
    name: 'tech-market-share',
    description: 'Web technology market share across crawled domains',
    paged: true,
  },
  {
    name: 'ai-crawler-index',
    description: 'AI crawler robots.txt allow/disallow index across top domains',
    paged: false,
  },
  {
    name: 'ai-economy-index',
    description: 'AI adoption & llms.txt economy index across crawled domains',
    paged: false,
  },
  {
    name: 'dns-tech-share',
    description: 'DNS provider market share by rank tier',
    paged: true,
  },
  {
    name: 'spf-senders-share',
    description: 'Email / SPF sender adoption share by rank tier',
    paged: true,
  },
  {
    name: 'txt-saas-share',
    description: 'DNS TXT SaaS verification market share by rank tier',
    paged: true,
  },
];

function formatDatasetCell(val, forCsv = false) {
  if (val === null || val === undefined) return forCsv ? '' : '—';
  if (Array.isArray(val)) return val.map((v) => String(v)).join('; ');
  if (typeof val === 'object') return JSON.stringify(val);
  return String(val);
}

async function runCompare(rawDomains, opts) {
  const seen = new Set();
  const domains = [];
  const invalid = [];

  for (const token of rawDomains || []) {
    const norm = normalizeDomain(token);
    if (!norm) {
      invalid.push(token);
      continue;
    }
    if (!seen.has(norm)) {
      seen.add(norm);
      domains.push(norm);
    }
  }

  if (invalid.length > 0) {
    throw new Error(`Invalid domain(s) for compare: ${invalid.join(', ')}`);
  }
  if (domains.length < 2 || domains.length > 5) {
    throw new Error(
      `compare requires 2..5 unique valid domains (got ${domains.length}). Usage: sumlator compare <d1> <d2> [d3..d5]`,
    );
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(apiUrl, '/api/v1/bulk', {
    method: 'POST',
    body: { domains },
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const byDomain = new Map();
  for (const item of Array.isArray(data.results) ? data.results : []) {
    if (item && typeof item.domain === 'string') {
      byDomain.set(item.domain.toLowerCase(), item);
    }
  }

  const headers = ['Domain', 'Rank', 'CrUX', 'OPR', 'Grade', 'Subnets', 'Hosting/CDN', 'SPF/DMARC', 'Top Tech'];
  const rows = domains.map((d) => {
    const it = byDomain.get(d);
    if (!it) {
      return [d, 'Not indexed', '—', '—', '—', '—', '—', '—', '—'];
    }
    const infraParts = [it.hosting_provider, it.cdn_provider].filter(Boolean);
    const infra = infraParts.length > 0 ? Array.from(new Set(infraParts)).join(' / ') : '—';
    const spfLabel = it.has_spf === true ? 'SPF' : it.has_spf === false ? 'No SPF' : '?';
    const dmarcLabel = it.has_dmarc === true ? 'DMARC' : it.has_dmarc === false ? 'No DMARC' : '?';
    const techList = Array.isArray(it.tech_stack) && it.tech_stack.length > 0
      ? it.tech_stack.slice(0, 4).join(', ')
      : '—';
    return [
      it.domain,
      formatRank(it.global_rank),
      formatCruxRank(it.crux_rank),
      formatPageRank(it.pagerank, it.opr_rank),
      it.security_grade || '—',
      it.ref_subnets !== null && it.ref_subnets !== undefined ? formatNumber(it.ref_subnets) : '—',
      opts.csv ? infra : truncateCell(infra, 24),
      `${spfLabel}/${dmarcLabel}`,
      opts.csv ? techList : truncateCell(techList, 30),
    ];
  });

  if (opts.csv) {
    console.log(renderCsv(headers, rows));
    return 0;
  }

  console.log(renderGridTable(headers, rows, new Set([1, 2, 3, 5])));
  const missing = Array.isArray(data.missing) ? data.missing : [];
  const missingNote = missing.length > 0 ? ` · Not indexed: ${missing.join(', ')}` : '';
  console.log(`Compared ${domains.length} domains (${byDomain.size} indexed)${missingNote}`);
  return 0;
}

async function runIntersect(rawCompetitors, opts) {
  const seen = new Set();
  const competitors = [];
  const invalid = [];

  for (const token of rawCompetitors || []) {
    const norm = normalizeDomain(token);
    if (!norm) {
      invalid.push(token);
      continue;
    }
    if (!seen.has(norm)) {
      seen.add(norm);
      competitors.push(norm);
    }
  }

  if (invalid.length > 0) {
    throw new Error(`Invalid competitor domain(s): ${invalid.join(', ')}`);
  }
  if (competitors.length < 2 || competitors.length > 4) {
    throw new Error(
      `intersect requires 2..4 unique competitor domains (got ${competitors.length}). Usage: sumlator intersect <comp1> <comp2> [comp3..comp4] [--target <domain>] [--limit N]`,
    );
  }

  let excludeTarget = '';
  if (opts.target) {
    const normTarget = normalizeDomain(opts.target);
    if (!normTarget) {
      throw new Error(`Invalid --target domain: "${opts.target}"`);
    }
    excludeTarget = normTarget;
  }

  const limit = opts.limit ?? 20;
  const body = {
    competitors,
    ...(excludeTarget ? { exclude: excludeTarget } : {}),
    limit,
  };

  const apiUrl = normalizeApiUrl(opts.api);
  const data = await apiRequest(apiUrl, '/api/v1/tools/link-intersect', {
    method: 'POST',
    body,
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const items = Array.isArray(data.items) ? data.items : [];
  const headers = ['Domain', 'Global Rank', 'Matches', 'Matched Competitors', 'Country', 'TLD'];
  const rows = items.map((it) => {
    const matched = Array.isArray(it.matchedCompetitors) ? it.matchedCompetitors.join(', ') : '—';
    return [
      it.domain || '—',
      formatRank(it.global_rank),
      `${it.matchCount ?? (Array.isArray(it.matchedCompetitors) ? it.matchedCompetitors.length : 0)}/${competitors.length}`,
      opts.csv ? matched : truncateCell(matched, 34),
      it.primary_country || '—',
      it.tld || '—',
    ];
  });

  if (opts.csv) {
    console.log(renderCsv(headers, rows));
    return 0;
  }

  if (rows.length === 0) {
    console.log(`No shared referring domains found across: ${competitors.join(', ')}`);
    return 0;
  }

  console.log(renderGridTable(headers, rows, new Set([1, 2])));
  const totalEst = data.totalEstimated !== null && data.totalEstimated !== undefined
    ? `${formatNumber(data.totalEstimated)}${data.meta?.partial ? '+' : ''}`
    : String(items.length);
  const partialTag = data.meta?.partial ? ' (partial)' : '';
  const targetNote = excludeTarget ? ` · excluding ${excludeTarget}` : '';
  console.log(`Link Intersect (${competitors.join(' ∩ ')}): ${items.length} shown of ${totalEst}${partialTag}${targetNote}`);
  return 0;
}

async function runSubdomains(rawDomain, opts) {
  if (!rawDomain) {
    throw new Error('Missing domain. Usage: sumlator subdomains <domain> [--limit N] [--no-ct]');
  }
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid domain: "${rawDomain}"`);
  }

  const limit = opts.limit ?? 20;
  const apiUrl = normalizeApiUrl(opts.api);

  if (opts.noCt) {
    const path = `/api/v1/explore?q=${encodeURIComponent(`domain:${domain}`)}&scope=subdomains&limit=${limit}`;
    const data = await apiRequest(apiUrl, path, {
      apiKey: opts.apiKey,
      timeoutMs: opts.timeoutMs,
    });

    if (opts.json) {
      console.log(JSON.stringify(data, null, 2));
      return 0;
    }

    const items = Array.isArray(data.items) ? data.items.slice(0, limit) : [];
    const headers = ['Hostname', 'Best Rank', 'Tranco / Umbrella', 'Sources / CC'];
    const rows = items.map((it) => {
      const host = it.hostname || it.subdomain || it.domain || '—';
      const bestRank = it.best_sub_rank !== null && it.best_sub_rank !== undefined
        ? formatRank(it.best_sub_rank)
        : (it.global_rank !== null && it.global_rank !== undefined ? formatRank(it.global_rank) : '—');
      const rankParts = [];
      if (it.tranco_sub_rank !== null && it.tranco_sub_rank !== undefined) {
        rankParts.push(`Tranco ${formatRank(it.tranco_sub_rank)}`);
      }
      if (it.umbrella_sub_rank !== null && it.umbrella_sub_rank !== undefined) {
        rankParts.push(`Umbrella ${formatRank(it.umbrella_sub_rank)}`);
      }
      const rankSources = rankParts.join(' · ') || '—';
      const metaParts = [];
      if (it.sources !== null && it.sources !== undefined) {
        metaParts.push(`${it.sources} src`);
      }
      if (it.primary_country) {
        metaParts.push(it.primary_country);
      }
      const sourceCc = metaParts.join(' · ') || '—';
      return [
        host,
        bestRank,
        opts.csv ? rankSources : truncateCell(rankSources, 30),
        opts.csv ? sourceCc : truncateCell(sourceCc, 18),
      ];
    });

    if (opts.csv) {
      console.log(renderCsv(headers, rows));
      return 0;
    }
    if (rows.length === 0) {
      console.log(`No indexed subdomains found for ${domain}`);
      return 0;
    }

    console.log(renderGridTable(headers, rows, new Set([1])));
    const isPartial = Boolean(data.total_is_lower_bound || data.timed_out || data.degraded);
    const totalLabel = data.total !== null && data.total !== undefined
      ? `${formatNumber(data.total)}${isPartial ? '+ (partial)' : ''}`
      : String(items.length);
    console.log(`Indexed subdomains for ${domain}: ${items.length} shown of ${totalLabel} (scope=subdomains, --no-ct)`);
    return 0;
  }

  const data = await apiRequest(apiUrl, `/api/v1/live/subdomains?domain=${encodeURIComponent(domain)}`, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const recordMap = new Map();
  if (Array.isArray(data.subdomain_records)) {
    for (const rec of data.subdomain_records) {
      if (rec && typeof rec.subdomain === 'string') {
        recordMap.set(rec.subdomain.toLowerCase(), rec);
      }
    }
  }

  const rawSubdomains = Array.isArray(data.subdomains) && data.subdomains.length > 0
    ? data.subdomains
    : Array.from(recordMap.keys());
  const visible = rawSubdomains.slice(0, limit);

  const headers = ['Hostname', 'Rank/IP', 'Hosting/ASN', 'Server/Tech'];
  const rows = visible.map((host) => {
    const rec = recordMap.get(String(host).toLowerCase());
    if (!rec) {
      return [String(host), '—', '—', '—'];
    }
    const ipStr = Array.isArray(rec.ips) && rec.ips.length > 0
      ? rec.ips.slice(0, 2).join(', ')
      : (Array.isArray(rec.ipv4) && rec.ipv4.length > 0 ? rec.ipv4[0] : '—');
    const asnPart = rec.asn ? `AS${rec.asn}` : '';
    const hostingPart = rec.provider || rec.asn_org || rec.asn_name || '';
    const hosting = [hostingPart, asnPart].filter(Boolean).join(' · ') || '—';
    const serverTechParts = [];
    if (rec.http_server) serverTechParts.push(rec.http_server);
    if (Array.isArray(rec.tech_stack) && rec.tech_stack.length > 0) {
      serverTechParts.push(rec.tech_stack.slice(0, 3).join(', '));
    }
    const serverTech = serverTechParts.join(' · ') || '—';
    return [
      rec.subdomain || String(host),
      opts.csv ? ipStr : truncateCell(ipStr, 24),
      opts.csv ? hosting : truncateCell(hosting, 28),
      opts.csv ? serverTech : truncateCell(serverTech, 32),
    ];
  });

  if (opts.csv) {
    console.log(renderCsv(headers, rows));
    return 0;
  }
  if (rows.length === 0) {
    console.log(`No subdomains discovered for ${domain}`);
    return 0;
  }

  console.log(renderGridTable(headers, rows));
  const totalFound = data.total_found ?? rawSubdomains.length;
  const partialFlag = data.truncated || data.discovery?.wordlist_timed_out || data.discovery?.ct_failed ? '+ (partial)' : '';
  console.log(
    `Subdomains for ${domain}: ${visible.length} shown of ${formatNumber(totalFound)}${partialFlag} · source: ${data.source || 'live'}`,
  );
  return 0;
}

async function runSafety(rawDomain, opts) {
  if (!rawDomain) {
    throw new Error('Missing domain. Usage: sumlator safety <domain>');
  }
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid domain: "${rawDomain}"`);
  }

  const apiUrl = normalizeApiUrl(opts.api);
  const safetyPromise = apiRequest(apiUrl, `/api/v1/live/safety?domain=${encodeURIComponent(domain)}`, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });
  const catalogPromise = apiRequest(apiUrl, `/api/v1/domain/${encodeURIComponent(domain)}`, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  }).catch(() => null);

  const [safetyData, catalogData] = await Promise.all([safetyPromise, catalogPromise]);

  const catalogSummary = catalogData && typeof catalogData === 'object'
    ? {
        global_rank: catalogData.global_rank ?? null,
        security_grade: catalogData.tech?.security_grade ?? catalogData.security_grade ?? null,
        has_spf: catalogData.tech?.has_spf ?? catalogData.has_spf ?? null,
        has_dmarc: catalogData.tech?.has_dmarc ?? catalogData.has_dmarc ?? null,
        registered_at: catalogData.tech?.registered_at ?? catalogData.registered_at ?? null,
      }
    : null;

  if (opts.json) {
    console.log(JSON.stringify({ ...safetyData, catalog: catalogSummary }, null, 2));
    return 0;
  }

  const headers = ['Check', 'Status', 'Detail'];
  const providers = Array.isArray(safetyData.providers) ? safetyData.providers : [];
  const rows = providers.map((p) => {
    const status = typeof p.status === 'string' ? p.status.toUpperCase() : 'UNKNOWN';
    const detail = p.reason
      || (Array.isArray(p.answers) && p.answers.length > 0 ? p.answers.join(', ') : (p.category || '—'));
    return [
      p.name || p.id || 'Provider',
      status,
      opts.csv ? detail : truncateCell(detail, 48),
    ];
  });

  if (catalogSummary) {
    rows.push(['Catalog · Global Rank', formatRank(catalogSummary.global_rank), 'Sumlator catalog']);
    rows.push(['Catalog · Security Grade', catalogSummary.security_grade || '—', 'HTTP security headers']);
    rows.push([
      'Catalog · Email Auth',
      `SPF: ${formatBool(catalogSummary.has_spf)} / DMARC: ${formatBool(catalogSummary.has_dmarc)}`,
      'DNS authentication',
    ]);
    rows.push([
      'Catalog · Domain Age',
      formatDomainAge(catalogSummary.registered_at),
      catalogSummary.registered_at ? `Registered ${catalogSummary.registered_at}` : 'RDAP',
    ]);
  }

  if (opts.csv) {
    console.log(renderCsv(headers, rows));
    return 0;
  }

  console.log(renderGridTable(headers, rows));
  const summary = safetyData.summary || {};
  const cleanCount = summary.clean ?? 0;
  const blockedCount = summary.blocked ?? 0;
  const unavailCount = summary.unavailable ?? 0;
  const baseline = safetyData.baseline_resolved === true
    ? 'Resolved'
    : safetyData.baseline_resolved === false
      ? 'Unresolved'
      : 'Unknown';
  console.log(
    `Safety for ${domain}: ${cleanCount} clean · ${blockedCount} blocked · ${unavailCount} unavailable · Baseline DNS: ${baseline}${safetyData.elapsed_ms ? ` (${safetyData.elapsed_ms}ms)` : ''}`,
  );
  return 0;
}

function buildExpiredApiPath(opts = {}) {
  const params = new URLSearchParams();
  if (opts.tld) params.set('tld', opts.tld);
  if (opts.q) params.set('q', opts.q);
  if (opts.mode === 'expiring') params.set('mode', 'expiring');
  params.set('limit', String(opts.limit ?? 20));
  return `/api/v1/tools/expired-domains?${params.toString()}`;
}

async function runExpired(opts) {
  const apiUrl = normalizeApiUrl(opts.api);
  const path = buildExpiredApiPath(opts);
  const data = await apiRequest(apiUrl, path, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const isExpiring = opts.mode === 'expiring' || data.mode === 'expiring';
  const items = Array.isArray(data.items) ? data.items : [];
  const headers = isExpiring
    ? ['Domain', 'TLD', 'Global Rank', 'Expires', 'Status']
    : ['Domain', 'TLD', 'HC Rank', 'PageRank', 'Status'];

  const rows = items.map((it) => {
    if (isExpiring) {
      const expDate = typeof it.expires_at === 'string' ? it.expires_at.slice(0, 10) : '—';
      const expCell = it.expires_in_days !== null && it.expires_in_days !== undefined
        ? `${expDate} (${it.expires_in_days}d)`
        : expDate;
      return [
        it.domain || '—',
        it.tld || '—',
        formatRank(it.global_rank),
        expCell,
        opts.csv ? (it.registrar || 'Expiring') : truncateCell(it.registrar || 'Expiring', 26),
      ];
    }
    const prVal = it.pr_val !== null && it.pr_val !== undefined
      ? Number(it.pr_val).toFixed(2)
      : formatRank(it.pr_rank);
    return [
      it.domain || '—',
      it.tld || '—',
      formatRank(it.hc_rank),
      prVal,
      it.dns_label || it.dns_status || 'Unchecked',
    ];
  });

  if (opts.csv) {
    console.log(renderCsv(headers, rows));
    return 0;
  }
  if (rows.length === 0) {
    console.log(`No ${isExpiring ? 'expiring' : 'expired'} domains matched your filters.`);
    return 0;
  }

  console.log(renderGridTable(headers, rows, new Set([2, 3])));
  const totalRaw = isExpiring ? data.total_matching : data.total_archive_matches;
  const totalLabel = totalRaw !== null && totalRaw !== undefined
    ? `${formatNumber(totalRaw)}${data.total_is_partial ? '+' : ''}`
    : String(items.length);
  const warnNote = data.warning ? ` · Warning: ${data.warning}` : '';
  console.log(
    `${isExpiring ? 'Expiring RDAP' : 'Expired archive'} domains: ${items.length} shown of ${totalLabel}${warnNote}`,
  );
  return 0;
}

function buildDatasetApiPath(name, opts = {}) {
  const params = new URLSearchParams();
  params.set('format', 'json');
  params.set('limit', String(opts.limit ?? 20));
  return `/api/v1/datasets/${encodeURIComponent(name)}?${params.toString()}`;
}

async function runDatasets(rawName, opts) {
  const apiUrl = normalizeApiUrl(opts.api);

  if (opts.list || !rawName) {
    const entries = LIVE_DATASETS.map((ds) => ({
      name: ds.name,
      description: ds.description,
      paged: ds.paged,
      endpoint: `${apiUrl}/api/v1/datasets/${ds.name}`,
    }));

    if (opts.json) {
      console.log(JSON.stringify(entries, null, 2));
      return 0;
    }

    const headers = ['Dataset', 'Description', 'Endpoint'];
    const rows = entries.map((e) => [
      e.name,
      opts.csv ? e.description : truncateCell(e.description, 46),
      e.endpoint,
    ]);

    if (opts.csv) {
      console.log(renderCsv(headers, rows));
      return 0;
    }

    console.log(renderGridTable(headers, rows));
    console.log(`Available live <1ms datasets: ${entries.length} · Usage: sumlator datasets <name> [--limit N] [--json|--csv]`);
    return 0;
  }

  const name = String(rawName).trim().toLowerCase();
  const validNames = LIVE_DATASETS.map((d) => d.name);
  if (!validNames.includes(name)) {
    throw new Error(`Unknown dataset "${rawName}". Valid datasets: ${validNames.join(', ')}`);
  }

  const limit = opts.limit ?? 20;
  const path = buildDatasetApiPath(name, opts);
  const data = await apiRequest(apiUrl, path, {
    apiKey: opts.apiKey,
    timeoutMs: opts.timeoutMs,
  });

  const allRecords = Array.isArray(data.records) ? data.records : [];
  const records = allRecords.slice(0, limit);

  if (opts.json) {
    console.log(JSON.stringify({ ...data, records }, null, 2));
    return 0;
  }

  if (records.length === 0) {
    if (opts.csv) {
      console.log('');
    } else {
      console.log(`Dataset "${name}" returned 0 records.`);
    }
    return 0;
  }

  const columns = Object.keys(records[0]);
  const rows = records.map((rec) =>
    columns.map((col) => {
      const cell = formatDatasetCell(rec[col], opts.csv);
      return opts.csv ? cell : truncateCell(cell, 28);
    }),
  );

  if (opts.csv) {
    console.log(renderCsv(columns, rows));
    return 0;
  }

  console.log(renderGridTable(columns, rows));
  const totalCount = data.total_count ?? allRecords.length;
  console.log(`Dataset "${name}": ${records.length} shown of ${formatNumber(totalCount)} · License: ${data.license || 'CC BY 4.0'}`);
  return 0;
}

const CLI_TABLE_FOOTER = 'Open-source & free · ★ https://github.com/sumlator/sumlator-mcp';

function formatTableFooter(isTty = Boolean(process.stdout && process.stdout.isTTY)) {
  return isTty ? `\x1b[2m${CLI_TABLE_FOOTER}\x1b[0m` : CLI_TABLE_FOOTER;
}

function printTableFooter(opts) {
  if (!opts || opts.json || opts.csv) return;
  console.log(formatTableFooter());
}

async function main() {
  const { positional, opts } = parseArgs(process.argv.slice(2));

  if (opts.version) {
    console.log(VERSION);
    process.exitCode = 0;
    return;
  }

  if (opts.help || positional.length === 0) {
    printHelp();
    process.exitCode = 0;
    return;
  }

  const [first, second] = positional;

  if (first === 'help') {
    printHelp();
    process.exitCode = 0;
    return;
  }

  let exitCode = 0;

  if (first === 'audit') {
    if (!second) {
      throw new Error('Missing domain. Usage: sumlator audit <domain> [--min-grade B] [--require-dmarc]');
    }
    exitCode = await runAudit(second, opts);
  } else if (first === 'search' || first === 'explore') {
    const queryStr = positional.slice(1).join(' ').trim();
    if (!queryStr) {
      throw new Error('Missing search query. Example: sumlator search \'html:"js.stripe.com"\'');
    }
    const apiUrl = normalizeApiUrl(opts.api);
    const data = await apiRequest(
      apiUrl,
      `/api/v1/explore?q=${encodeURIComponent(queryStr)}&limit=20`,
      { apiKey: opts.apiKey, timeoutMs: opts.timeoutMs },
    );
    if (opts.json) {
      console.log(JSON.stringify(data, null, 2));
    } else {
      const items = Array.isArray(data.items) ? data.items : [];
      if (items.length === 0) {
        console.log(`No domains matched query: ${queryStr}`);
      } else {
        const rows = items.map((it) => [
          formatRank(it.global_rank),
          it.domain,
          it.primary_country || '—',
          it.server_header || '—',
          truncateCell(Array.isArray(it.tech_stack) ? it.tech_stack.slice(0, 4).join(', ') : '—', 38),
        ]);
        console.log(renderGridTable(['Rank', 'Domain', 'CC', 'Server', 'Tech Stack'], rows, new Set([0])));
        console.log(
          `Matched: ${formatNumber(data.total ?? items.length)} domains · ${data.query_ms ?? '?'}ms (${data.backend ?? 'search'}) · ${apiUrl}/explorer?q=${encodeURIComponent(queryStr)}`,
        );
      }
    }
    exitCode = 0;
  } else if (first === 'evidence') {
    if (!second) {
      throw new Error('Missing domain. Usage: sumlator evidence <domain>');
    }
    const domain = normalizeDomain(second);
    if (!domain) throw new Error(`Invalid domain: "${second}"`);
    const apiUrl = normalizeApiUrl(opts.api);
    const data = await apiRequest(apiUrl, `/api/v1/domain/${encodeURIComponent(domain)}/evidence`, {
      apiKey: opts.apiKey,
      timeoutMs: opts.timeoutMs,
    });
    if (opts.json) {
      console.log(JSON.stringify(data, null, 2));
    } else {
      const wc = data?.provenance?.web_crawl || {};
      const rows = [
        ['Domain', data.domain],
        ['Crawl Source', `${wc.source_label || 'N/A'} (HTTP ${wc.http_status ?? '—'})`],
        ['ZSTD Shard', wc.corpus_shard || '—'],
        ['Crawled At', wc.crawled_at || '—'],
        ['Raw Corpus HTML', wc.has_raw_corpus ? 'Verified' : 'Metadata only'],
        ['Tech Proofs', String((data.tech_proof || []).length)],
        ['Script Assets', String((data.raw_snapshot?.script_assets || []).length)],
        ['Internal Paths', String((data.raw_snapshot?.discovered_paths || []).length)],
      ];
      console.log(renderKeyValueTable(`SUMLATOR RAW EVIDENCE · ${domain}`, rows));
      for (const tp of (data.tech_proof || []).slice(0, 10)) {
        console.log(`  [PROOF] ${tp.name} <- ${tp.signal}`);
      }
    }
    exitCode = 0;
  } else if (first === 'reverse') {
    exitCode = await runReverse(positional.slice(1), opts);
  } else if (first === 'backlinks') {
    exitCode = await runBacklinks(second, opts);
  } else if (first === 'cve') {
    exitCode = await runCve(second, opts);
  } else if (first === 'ownership') {
    exitCode = await runOwnership(positional.slice(1), opts);
  } else if (first === 'migrations') {
    exitCode = await runMigrations(opts);
  } else if (first === 'bulk') {
    exitCode = await runBulk(positional.slice(1), opts);
  } else if (first === 'compare') {
    exitCode = await runCompare(positional.slice(1), opts);
  } else if (first === 'intersect') {
    exitCode = await runIntersect(positional.slice(1), opts);
  } else if (first === 'subdomains') {
    exitCode = await runSubdomains(second, opts);
  } else if (first === 'safety') {
    exitCode = await runSafety(second, opts);
  } else if (first === 'expired') {
    exitCode = await runExpired(opts);
  } else if (first === 'datasets') {
    exitCode = await runDatasets(second, opts);
  } else {
    exitCode = await runDomainLookup(first, opts);
  }

  printTableFooter(opts);
  process.exitCode = exitCode;
}

if (process.env.SUMLATOR_CLI_NO_AUTO_RUN !== '1') {
  main().catch((err) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`sumlator: ${message}`);
    process.exitCode = 1;
  });
}

export {
  CLI_TABLE_FOOTER,
  LIVE_DATASETS,
  VERSION,
  buildBacklinksApiPath,
  buildCveListApiPath,
  buildDatasetApiPath,
  buildExpiredApiPath,
  buildMigrationsApiPath,
  buildReverseApiPath,
  csvCell,
  formatTableFooter,
  main,
  normalizeApiUrl,
  normalizeDomain,
  parseArgs,
  renderCsv,
  runBacklinks,
  runBulk,
  runCompare,
  runCve,
  runDatasets,
  runExpired,
  runIntersect,
  runMigrations,
  runOwnership,
  runReverse,
  runSafety,
  runSubdomains,
};
