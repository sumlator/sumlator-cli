#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';

const VERSION = '1.2.0';
const DEFAULT_API_URL = 'https://sumlator.com';
const DEFAULT_TIMEOUT_MS = 20_000;
const MAX_BULK_BATCH = 500;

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
Sumlator CLI v${VERSION} — Domain Intelligence & Security Audit (0 dependencies)

USAGE
  sumlator <domain> [options]
  sumlator search "<query>" [options]
  sumlator reverse <domain|snippet> [options]
  sumlator evidence <domain> [options]
  sumlator audit <domain> [options]
  sumlator bulk <file.txt> [options]

COMMANDS
  <domain>              Fetch ranking profile (Global Rank, CrUX, Open PageRank,
                        DNS/Email/Hosting, Security Grade, Domain Age).
  search "<query>"      Run raw web stack search (html:, header:, body:,
                        tech:, kw:, path:, schema:, server:, eol:, missing:,
                        ip:, issuer:, spf:, has:bimi, has:ipv6, lang:, country:, tld:).
  reverse <input>       Reverse-lookup shared <script src>, HTTP headers,
                        /paths, or extract rare fingerprints from a domain.
  evidence <domain>     Inspect raw ZSTD HTTP headers, tech detection proof,
                        script tags, and data provenance for a crawled domain.
  audit <domain>        Run live security inspection (HTTP Headers, SSL/TLS,
                        SPF, DMARC) and exit 0 on pass or 1 on fail for CI/CD.
  bulk <file.txt>       Bulk lookup domains from a file (or "-" for stdin),
                        automatically chunked in batches of ${MAX_BULK_BATCH}.

OPTIONS
  --api <url>           API base URL (default: $SUMLATOR_API_URL or ${DEFAULT_API_URL})
  --api-key <key>       Optional API key sent via X-API-Key header
                        (default: $SUMLATOR_API_KEY)
  --limit <n>           Max results for reverse lookup (1..50, default: 20)
  --no-live             Disable live fetch fallback in reverse domain lookup
  --min-grade <grade>   Minimum security grade for audit: A+, A, B, C, D, F
                        (default: B)
  --require-dmarc       Fail audit if DMARC record is missing
  --require-spf         Fail audit if SPF record is missing
  --json                Output raw JSON instead of ASCII tables
  --timeout <ms>        HTTP request timeout in ms (default: ${DEFAULT_TIMEOUT_MS})
  -h, --help            Show this help message
  -v, --version         Show CLI version

ENVIRONMENT
  SUMLATOR_API_URL      Default API base URL (default: ${DEFAULT_API_URL})
  SUMLATOR_API_KEY      Optional API key sent via X-API-Key header

EXAMPLES
  sumlator google.com
  sumlator search 'html:"js.stripe.com" tech:cloudflare'
  sumlator reverse stripe.com
  sumlator reverse 'js.stripe.com' --limit 15
  sumlator reverse 'x-vercel-id' --json
  sumlator evidence cloudflare.com
  sumlator audit example.com --min-grade B --require-dmarc
  sumlator bulk domains.txt --api https://sumlator.com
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
      const retryHint =
        res.status === 429 && json && typeof json.retry_after_seconds === 'number'
          ? ` (retry after ${json.retry_after_seconds}s)`
          : '';
      const err = new Error(`API ${res.status}: ${apiMsg}${retryHint}`);
      err.status = res.status;
      err.payload = json;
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

function parseArgs(argv) {
  const positional = [];
  const opts = {
    api: process.env.SUMLATOR_API_URL || DEFAULT_API_URL,
    apiKey: process.env.SUMLATOR_API_KEY || '',
    json: false,
    help: false,
    version: false,
    minGrade: 'B',
    requireDmarc: false,
    requireSpf: false,
    limit: 20,
    noLive: false,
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
    } else if (arg === '--no-live') {
      opts.noLive = true;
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
  if (tech?.security_grade) {
    secParts.push(`Grade ${String(tech.security_grade).toUpperCase()}`);
  }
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

function readDomainsFromSource(fileArg) {
  let content;
  if (fileArg === '-') {
    content = readFileSync(0, 'utf8');
  } else {
    const fullPath = resolve(process.cwd(), fileArg);
    content = readFileSync(fullPath, 'utf8');
  }

  const rawTokens = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const noComment = rawLine.split('#', 1)[0].trim();
    if (!noComment) continue;
    for (const token of noComment.split(/[\s,;]+/)) {
      const cleaned = token.trim();
      if (cleaned) rawTokens.push(cleaned);
    }
  }
  return rawTokens;
}

async function runBulk(fileArg, opts) {
  if (!fileArg) {
    throw new Error('Missing file path. Usage: sumlator bulk <file.txt>');
  }

  const rawTokens = readDomainsFromSource(fileArg);
  if (rawTokens.length === 0) {
    throw new Error(`No domains found in ${fileArg}`);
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
    throw new Error(`No valid domains found in ${fileArg} (${localInvalid.length} invalid entries)`);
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
      item.tld ? `.${item.tld}` : '—',
    ]);
    console.log(
      renderGridTable(
        ['Domain', 'Global Rank', 'Delta', 'CrUX', 'PR', 'CC', 'TLD'],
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

  if (first === 'audit') {
    if (!second) {
      throw new Error('Missing domain. Usage: sumlator audit <domain> [--min-grade B] [--require-dmarc]');
    }
    process.exitCode = await runAudit(second, opts);
    return;
  }

  if (first === 'search' || first === 'explore') {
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
      process.exitCode = 0;
      return;
    }
    const items = Array.isArray(data.items) ? data.items : [];
    if (items.length === 0) {
      console.log(`No domains matched query: ${queryStr}`);
      process.exitCode = 0;
      return;
    }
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
    process.exitCode = 0;
    return;
  }

  if (first === 'evidence') {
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
      process.exitCode = 0;
      return;
    }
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
    process.exitCode = 0;
    return;
  }

  if (first === 'reverse') {
    process.exitCode = await runReverse(positional.slice(1), opts);
    return;
  }

  if (first === 'bulk') {
    process.exitCode = await runBulk(second, opts);
    return;
  }

  if (first === 'help') {
    printHelp();
    process.exitCode = 0;
    return;
  }

  process.exitCode = await runDomainLookup(first, opts);
}

if (process.env.SUMLATOR_CLI_NO_AUTO_RUN !== '1') {
  main().catch((err) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`sumlator: ${message}`);
    process.exitCode = 1;
  });
}

export { buildReverseApiPath, main, normalizeApiUrl, normalizeDomain, parseArgs, runReverse };
