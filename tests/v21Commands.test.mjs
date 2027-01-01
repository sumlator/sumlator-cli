import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

process.env.SUMLATOR_CLI_NO_AUTO_RUN = '1';
const {
  CLI_TABLE_FOOTER,
  LIVE_DATASETS,
  VERSION,
  buildDatasetApiPath,
  buildExpiredApiPath,
  parseArgs,
} = await import('../bin/sumlator.mjs');

const execFileAsync = promisify(execFile);
const CLI_ENV = { ...process.env, SUMLATOR_CLI_NO_AUTO_RUN: '0' };
const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'sumlator.mjs');

const EXPECTED_DATASETS = [
  'top-1000-global',
  'countries-238-summary',
  'tech-market-share',
  'ai-crawler-index',
  'ai-economy-index',
  'dns-tech-share',
  'spf-senders-share',
  'txt-saas-share',
];

function runCli(args) {
  return execFileAsync(process.execPath, [CLI_PATH, ...args], { env: CLI_ENV });
}

test('version parity: package.json, VERSION constant, --version output all equal 2.1.0', async () => {
  const pkg = JSON.parse(readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(VERSION, '2.1.0');
  assert.equal(pkg.version, '2.1.0');
  assert.equal(pkg.dependencies, undefined);

  const { stdout } = await runCli(['--version']);
  assert.equal(stdout.trim(), '2.1.0');
  assert.doesNotMatch(stdout, /github\.com\/sumlator\/sumlator-mcp/);

  const readme = readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.doesNotMatch(readme, /\b2\.0\.[12]\b/);
  assert.match(readme, /https:\/\/sumlator\.github\.io\/sumlator-cli\//);
  assert.match(readme, /!\[Sumlator CLI live terminal output\]\(docs\/screenshot-cli\.png\)/);
  assert.match(readme, /npx -y sumlator-cli github\.com/);
  assert.doesNotMatch(readme, /npx -y github:sumlator\/sumlator-cli/);
  assert.match(readme, /28 tools \+ Resources \+ Prompts/);
});

test('parseArgs parses v2.1 flags (--target, --no-ct, --list, --mode) and validates --mode', () => {
  const parsed = parseArgs([
    'intersect',
    'stripe.com',
    'adyen.com',
    '--target',
    'squareup.com',
    '--limit',
    '15',
    '--no-ct',
    '--list',
    '--mode=expiring',
  ]);
  assert.deepEqual(parsed.positional, ['intersect', 'stripe.com', 'adyen.com']);
  assert.equal(parsed.opts.target, 'squareup.com');
  assert.equal(parsed.opts.limit, 15);
  assert.equal(parsed.opts.noCt, true);
  assert.equal(parsed.opts.list, true);
  assert.equal(parsed.opts.mode, 'expiring');

  assert.throws(() => parseArgs(['expired', '--mode', 'invalid']), /Invalid --mode value/);
  assert.throws(() => parseArgs(['intersect', '--target']), /Missing value for --target/);
});

test('URL builders and LIVE_DATASETS registry match v2.1 API contracts', () => {
  assert.deepEqual(
    LIVE_DATASETS.map((d) => d.name),
    EXPECTED_DATASETS,
  );
  assert.equal(
    buildExpiredApiPath({ tld: 'io', q: 'cloud', mode: 'dropped', limit: 15 }),
    '/api/v1/tools/expired-domains?tld=io&q=cloud&limit=15',
  );
  assert.equal(
    buildExpiredApiPath({ tld: 'com', mode: 'expiring', limit: 10 }),
    '/api/v1/tools/expired-domains?tld=com&mode=expiring&limit=10',
  );
  assert.equal(
    buildDatasetApiPath('top-1000-global', { limit: 12 }),
    '/api/v1/datasets/top-1000-global?format=json&limit=12',
  );
});

test('datasets --list works offline across --table, --json, --csv with all 8 datasets', async () => {
  // --json: pure JSON array of 8 datasets, NO star footer
  const jsonRes = await runCli(['datasets', '--list', '--json']);
  assert.doesNotMatch(jsonRes.stdout, /github\.com\/sumlator\/sumlator-mcp/);
  const list = JSON.parse(jsonRes.stdout);
  assert.equal(Array.isArray(list), true);
  assert.equal(list.length, 8);
  assert.deepEqual(
    list.map((d) => d.name),
    EXPECTED_DATASETS,
  );

  // --table (default, also when calling `datasets` with no args): includes star footer
  const tableRes = await runCli(['datasets']);
  assert.ok(tableRes.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
  assert.match(tableRes.stdout, /top-1000-global/);
  assert.match(tableRes.stdout, /txt-saas-share/);

  // --csv: RFC 4180 CSV with 1 header + 8 rows, NO star footer
  const csvRes = await runCli(['datasets', '--list', '--csv']);
  assert.doesNotMatch(csvRes.stdout, /github\.com\/sumlator\/sumlator-mcp/);
  const lines = csvRes.stdout.trim().split(/\r?\n/);
  assert.equal(lines.length, 9);
  assert.equal(lines[0], 'Dataset,Description,Endpoint');
});

test('v2.1 commands (compare, intersect, subdomains, safety, expired, datasets) + CWE-1236 CSV + 429 UX end-to-end', async () => {
  const seenRequests = [];

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    let rawBody = '';
    for await (const chunk of req) {
      rawBody += chunk;
    }
    const parsedBody = rawBody ? JSON.parse(rawBody) : null;
    seenRequests.push({ method: req.method, path: url.pathname + url.search, body: parsedBody });
    res.setHeader('Content-Type', 'application/json');

    // 429 simulation endpoints
    if (url.pathname === '/api/v1/domain/ratelimit-header.com') {
      res.statusCode = 429;
      res.setHeader('Retry-After', '42');
      res.end(JSON.stringify({ error: 'rate_limited', message: 'Rate limit exceeded' }));
      return;
    }
    if (url.pathname === '/api/v1/domain/ratelimit-json.com') {
      res.statusCode = 429;
      res.end(JSON.stringify({ error: 'rate_limited', message: 'Too many requests', retry_after_seconds: 19 }));
      return;
    }

    // 1. compare -> POST /api/v1/bulk
    if (req.method === 'POST' && url.pathname === '/api/v1/bulk') {
      res.end(
        JSON.stringify({
          total_requested: parsedBody.domains.length,
          unique_valid: parsedBody.domains.length,
          found_count: 2,
          missing_count: parsedBody.domains.includes('missing.example') ? 1 : 0,
          invalid_count: 0,
          results: [
            {
              domain: 'stripe.com',
              global_rank: 150,
              crux_rank: 1000,
              pagerank: 7.45,
              opr_rank: 120,
              security_grade: 'A+',
              ref_subnets: 85000,
              hosting_provider: '=AWS_INJECT',
              cdn_provider: 'Cloudflare',
              has_spf: true,
              has_dmarc: true,
              tech_stack: ['+React', 'Cloudflare'],
            },
            {
              domain: 'adyen.com',
              global_rank: 1200,
              crux_rank: 5000,
              pagerank: 6.2,
              opr_rank: 950,
              security_grade: 'A',
              ref_subnets: 14000,
              hosting_provider: 'Adyen',
              cdn_provider: 'Akamai',
              has_spf: true,
              has_dmarc: false,
              tech_stack: ['Vue'],
            },
          ],
          missing: parsedBody.domains.includes('missing.example') ? ['missing.example'] : [],
          invalid: [],
        }),
      );
      return;
    }

    // 2. intersect -> POST /api/v1/tools/link-intersect
    if (req.method === 'POST' && url.pathname === '/api/v1/tools/link-intersect') {
      res.end(
        JSON.stringify({
          competitors: parsedBody.competitors,
          excludeDomain: parsedBody.exclude || null,
          minMatch: 2,
          totalEstimated: 320,
          excludedCount: parsedBody.exclude ? 12 : 0,
          items: [
            {
              domain: 'techcrunch.com',
              global_rank: 210,
              matchCount: 2,
              matchedCompetitors: parsedBody.competitors,
              primary_country: 'US',
              tld: 'com',
            },
            {
              domain: '=evil-formula.com',
              global_rank: 900,
              matchCount: 2,
              matchedCompetitors: parsedBody.competitors,
              primary_country: 'DE',
              tld: 'com',
            },
          ],
          meta: { manticoreActive: true, partial: true },
        }),
      );
      return;
    }

    // 3a. subdomains (live) -> GET /api/v1/live/subdomains
    if (url.pathname === '/api/v1/live/subdomains') {
      res.end(
        JSON.stringify({
          domain: url.searchParams.get('domain'),
          source: 'multi_source',
          total_found: 3,
          truncated: false,
          subdomains: ['api.stripe.com', 'docs.stripe.com', 'dashboard.stripe.com'],
          subdomain_records: [
            {
              subdomain: 'api.stripe.com',
              ips: ['54.187.205.235'],
              asn: 16509,
              provider: 'AWS',
              http_server: '@nginx',
              tech_stack: ['Envoy'],
            },
            {
              subdomain: 'docs.stripe.com',
              ips: ['104.18.2.1'],
              asn: 13335,
              provider: 'Cloudflare',
              http_server: 'cloudflare',
              tech_stack: ['Next.js'],
            },
          ],
        }),
      );
      return;
    }

    // 3b. subdomains (--no-ct) -> GET /api/v1/explore?scope=subdomains (MatchedSubdomainItem schema)
    if (url.pathname === '/api/v1/explore' && url.searchParams.get('scope') === 'subdomains') {
      res.end(
        JSON.stringify({
          total: 5000,
          total_is_lower_bound: true,
          scope: 'subdomains',
          items: [
            {
              hostname: 'docs.github.com',
              root_domain: 'github.com',
              sub_label: 'docs',
              best_sub_rank: 450,
              tranco_sub_rank: 450,
              umbrella_sub_rank: 620,
              sources: 2,
              root_rank: 14,
              tld: 'com',
              primary_country: 'US',
            },
            {
              hostname: '=formula-sub.github.com',
              root_domain: 'github.com',
              sub_label: '=formula-sub',
              best_sub_rank: 1200,
              tranco_sub_rank: 1200,
              umbrella_sub_rank: null,
              sources: 1,
              root_rank: 14,
              tld: 'com',
              primary_country: 'US',
            },
          ],
        }),
      );
      return;
    }

    // 4. safety -> GET /api/v1/live/safety + GET /api/v1/domain/{domain}
    if (url.pathname === '/api/v1/live/safety') {
      const dom = url.searchParams.get('domain');
      res.end(
        JSON.stringify({
          domain: dom,
          checked_at: '2027-01-02T00:00:00Z',
          elapsed_ms: 85,
          baseline_resolved: true,
          summary: { clean: 3, blocked: 1, unavailable: 0 },
          providers: [
            { id: 'quad9', name: 'Quad9', category: 'Malware', status: 'clean', answers: ['93.184.216.34'], reason: null },
            { id: 'adguard', name: 'AdGuard', category: 'Ads/Trackers', status: 'blocked', answers: ['0.0.0.0'], reason: '-Blocked by filter' },
          ],
        }),
      );
      return;
    }
    if (url.pathname === '/api/v1/domain/example.com') {
      res.end(
        JSON.stringify({
          domain: 'example.com',
          global_rank: 500,
          tech: {
            security_grade: 'A',
            has_spf: true,
            has_dmarc: true,
            registered_at: '1995-08-14',
          },
        }),
      );
      return;
    }
    if (url.pathname === '/api/v1/domain/unranked-only.test') {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not_found', message: 'Domain not found' }));
      return;
    }

    // 5. expired -> GET /api/v1/tools/expired-domains
    if (url.pathname === '/api/v1/tools/expired-domains') {
      if (url.searchParams.get('mode') === 'expiring') {
        res.end(
          JSON.stringify({
            mode: 'expiring',
            total_matching: 1,
            items: [
              {
                domain: 'soon-drop.com',
                tld: 'com',
                global_rank: 88000,
                registrar: '+GoDaddy',
                expires_at: '2027-01-20T00:00:00Z',
                expires_in_days: 18,
              },
            ],
          }),
        );
        return;
      }
      res.end(
        JSON.stringify({
          total_archive_matches: 1200,
          items: [
            {
              domain: 'old-cloud.io',
              tld: 'io',
              hc_rank: 42000,
              pr_rank: 51000,
              pr_val: 4.35,
              dns_status: 'nxdomain',
              dns_label: 'NXDOMAIN (Likely Available)',
            },
          ],
        }),
      );
      return;
    }

    // 6. datasets/<name> -> GET /api/v1/datasets/{name}
    if (url.pathname === '/api/v1/datasets/top-1000-global') {
      res.end(
        JSON.stringify({
          dataset: 'top-1000-global',
          license: 'CC BY 4.0',
          total_count: 1000,
          records: [
            { rank: 1, domain: 'google.com', grade: 'A', note: '=SUM(1,2)' },
            { rank: 2, domain: 'youtube.com', grade: 'A', note: 'video' },
            { rank: 3, domain: 'facebook.com', grade: 'A+', note: 'social' },
          ],
        }),
      );
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // --- 1. compare ---
    const cmpTable = await runCli(['compare', 'stripe.com', 'adyen.com', 'missing.example', '--api', baseUrl]);
    assert.ok(cmpTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(cmpTable.stdout, /stripe\.com/);
    assert.match(cmpTable.stdout, /Not indexed/);

    const cmpJson = await runCli(['compare', 'stripe.com', 'adyen.com', '--json', '--api', baseUrl]);
    assert.doesNotMatch(cmpJson.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.equal(JSON.parse(cmpJson.stdout).found_count, 2);

    const cmpCsv = await runCli(['compare', 'stripe.com', 'adyen.com', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(cmpCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(cmpCsv.stdout, /'=AWS_INJECT/);
    assert.match(cmpCsv.stdout, /"\+React|'\+React/);

    // compare validation (<2 and >5)
    await assert.rejects(
      runCli(['compare', 'stripe.com', '--api', baseUrl]),
      (err) => err.code === 1 && /2\.\.5/.test(err.stderr),
    );
    await assert.rejects(
      runCli(['compare', 'a.com', 'b.com', 'c.com', 'd.com', 'e.com', 'f.com', '--api', baseUrl]),
      (err) => err.code === 1 && /2\.\.5/.test(err.stderr),
    );

    // --- 2. intersect ---
    const intTable = await runCli([
      'intersect',
      'stripe.com',
      'adyen.com',
      '--target',
      'squareup.com',
      '--limit',
      '10',
      '--api',
      baseUrl,
    ]);
    assert.ok(intTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(intTable.stdout, /techcrunch\.com/);
    assert.match(intTable.stdout, /320\+ \(partial\)/);
    const intReq = seenRequests.find((r) => r.path === '/api/v1/tools/link-intersect');
    assert.deepEqual(intReq.body, {
      competitors: ['stripe.com', 'adyen.com'],
      exclude: 'squareup.com',
      limit: 10,
    });

    const intJson = await runCli(['intersect', 'stripe.com', 'adyen.com', '--json', '--api', baseUrl]);
    assert.doesNotMatch(intJson.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.equal(JSON.parse(intJson.stdout).items.length, 2);

    const intCsv = await runCli(['intersect', 'stripe.com', 'adyen.com', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(intCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(intCsv.stdout, /'=evil-formula\.com/);

    // intersect validation (<2 and >4)
    await assert.rejects(
      runCli(['intersect', 'stripe.com', '--api', baseUrl]),
      (err) => err.code === 1 && /2\.\.4/.test(err.stderr),
    );
    await assert.rejects(
      runCli(['intersect', 'a.com', 'b.com', 'c.com', 'd.com', 'e.com', '--api', baseUrl]),
      (err) => err.code === 1 && /2\.\.4/.test(err.stderr),
    );

    // --- 3. subdomains (live & --no-ct) ---
    const subLiveTable = await runCli(['subdomains', 'stripe.com', '--limit', '2', '--api', baseUrl]);
    assert.ok(subLiveTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(subLiveTable.stdout, /api\.stripe\.com/);
    assert.match(subLiveTable.stdout, /2 shown of 3/);

    const subLiveCsv = await runCli(['subdomains', 'stripe.com', '--limit', '2', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(subLiveCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(subLiveCsv.stdout, /'@nginx/);

    const subNoCtTable = await runCli(['subdomains', 'github.com', '--no-ct', '--limit', '5', '--api', baseUrl]);
    assert.ok(subNoCtTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(subNoCtTable.stdout, /docs\.github\.com/);
    assert.match(subNoCtTable.stdout, /#450/);
    assert.match(subNoCtTable.stdout, /Tranco #450/);
    assert.match(subNoCtTable.stdout, /2 src · US/);
    assert.match(subNoCtTable.stdout, /5,000\+ \(partial\)/);

    const subNoCtCsv = await runCli(['subdomains', 'github.com', '--no-ct', '--limit', '5', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(subNoCtCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(subNoCtCsv.stdout, /docs\.github\.com,#450/);
    assert.match(subNoCtCsv.stdout, /'=formula-sub\.github\.com/);

    const subNoCtJson = await runCli(['subdomains', 'github.com', '--no-ct', '--limit', '5', '--json', '--api', baseUrl]);
    assert.doesNotMatch(subNoCtJson.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    const subNoCtParsed = JSON.parse(subNoCtJson.stdout);
    assert.equal(subNoCtParsed.scope, 'subdomains');
    assert.equal(subNoCtParsed.total_is_lower_bound, true);
    assert.equal(subNoCtParsed.items[0].hostname, 'docs.github.com');
    assert.ok(
      seenRequests.some((r) => r.path === '/api/v1/explore?q=domain%3Agithub.com&scope=subdomains&limit=5'),
    );

    // --- 4. safety (catalog found + catalog 404 fail-open) ---
    const safTable = await runCli(['safety', 'example.com', '--api', baseUrl]);
    assert.ok(safTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(safTable.stdout, /Quad9/);
    assert.match(safTable.stdout, /Catalog · Global Rank/);

    const safCsv = await runCli(['safety', 'example.com', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(safCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(safCsv.stdout, /'-Blocked by filter/);

    const safFailOpenJson = await runCli(['safety', 'unranked-only.test', '--json', '--api', baseUrl]);
    assert.doesNotMatch(safFailOpenJson.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    const safParsed = JSON.parse(safFailOpenJson.stdout);
    assert.equal(safParsed.domain, 'unranked-only.test');
    assert.equal(safParsed.catalog, null);

    // --- 5. expired (dropped & expiring) ---
    const expDroppedTable = await runCli(['expired', '--tld', 'io', '--q', 'cloud', '--api', baseUrl]);
    assert.ok(expDroppedTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(expDroppedTable.stdout, /old-cloud\.io/);

    const expExpiringCsv = await runCli(['expired', '--mode', 'expiring', '--tld', 'com', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(expExpiringCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(expExpiringCsv.stdout, /'\+GoDaddy/);

    const expJson = await runCli(['expired', '--mode', 'expiring', '--json', '--api', baseUrl]);
    assert.doesNotMatch(expJson.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.equal(JSON.parse(expJson.stdout).mode, 'expiring');

    // --- 6. datasets <name> (client-side limit slice + CWE-1236 CSV) ---
    const dsTable = await runCli(['datasets', 'top-1000-global', '--limit', '2', '--api', baseUrl]);
    assert.ok(dsTable.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER));
    assert.match(dsTable.stdout, /google\.com/);
    assert.doesNotMatch(dsTable.stdout, /facebook\.com/);

    const dsJson = await runCli(['datasets', 'top-1000-global', '--limit', '2', '--json', '--api', baseUrl]);
    assert.doesNotMatch(dsJson.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.equal(JSON.parse(dsJson.stdout).records.length, 2);

    const dsCsv = await runCli(['datasets', 'top-1000-global', '--limit', '2', '--csv', '--api', baseUrl]);
    assert.doesNotMatch(dsCsv.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    assert.match(dsCsv.stdout, /"'=SUM\(1,2\)"/);
    assert.equal(dsCsv.stdout.trim().split(/\r?\n/).length, 3);

    await assert.rejects(
      runCli(['datasets', 'not-a-dataset', '--api', baseUrl]),
      (err) => err.code === 1 && /Unknown dataset/.test(err.stderr),
    );

    // --- 7. HTTP 429 actionable UX (Retry-After header & retry_after_seconds JSON) ---
    await assert.rejects(
      runCli(['ratelimit-header.com', '--api', baseUrl]),
      (err) =>
        err.code === 1 &&
        /API 429:.*retry after 42s/.test(err.stderr) &&
        err.stderr.includes('https://sumlator.com/developers#api-keys') &&
        err.stderr.includes('SUMLATOR_API_KEY') &&
        err.stderr.includes('https://sumlator.com/datasets'),
    );

    await assert.rejects(
      runCli(['ratelimit-json.com', '--api', baseUrl]),
      (err) =>
        err.code === 1 &&
        /API 429:.*retry after 19s/.test(err.stderr) &&
        err.stderr.includes('https://sumlator.com/developers#api-keys'),
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
