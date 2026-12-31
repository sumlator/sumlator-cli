import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

process.env.SUMLATOR_CLI_NO_AUTO_RUN = '1';
const {
  buildBacklinksApiPath,
  buildCveListApiPath,
  buildMigrationsApiPath,
  csvCell,
  parseArgs,
  renderCsv,
} = await import('../bin/sumlator.mjs');

const execFileAsync = promisify(execFile);
const CLI_ENV = { ...process.env, SUMLATOR_CLI_NO_AUTO_RUN: '0' };
const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'sumlator.mjs');

test('csvCell neutralizes formula injection prefixes and escapes RFC 4180 delimiters', () => {
  assert.equal(csvCell('=HYPERLINK("http://evil")'), `"'=HYPERLINK(""http://evil"")"`);
  assert.equal(csvCell('+CMD|"/C calc"!A0'), `"'+"`.slice(0, 3) + `CMD|""/C calc""!A0"`);
  assert.equal(csvCell('-2+3'), `'-2+3`);
  assert.equal(csvCell('@SUM(A1:A2)'), `'@SUM(A1:A2)`);
  assert.equal(csvCell('\t=1+1'), `'\t=1+1`);
  assert.equal(csvCell('  =1+1'), `'  =1+1`);
  assert.equal(csvCell('plain,value'), '"plain,value"');
  assert.equal(csvCell('safe.example.com'), 'safe.example.com');
  assert.equal(renderCsv(['a', 'b'], [['=1', 'ok']]), "a,b\n'=1,ok");
});

test('URL builders construct clean paths for backlinks, cve, and migrations', () => {
  assert.equal(
    buildBacklinksApiPath('stripe.com', { direction: 'outbound', limit: 15, offset: 10, tld: 'org', q: 'docs' }),
    '/api/v1/backlinks/stripe.com?direction=outbound&limit=15&offset=10&tld=org&q=docs',
  );
  assert.equal(
    buildCveListApiPath({ tech: 'wordpress', kev: true, severity: 'critical', q: 'rce', limit: 10 }),
    '/api/v1/cve?tech=wordpress&kev=1&severity=critical&q=rce&limit=10',
  );
  assert.equal(
    buildMigrationsApiPath({ window: '90d', category: 'cdn', direction: 'flows', from: 'aws-cloudfront', limit: 25 }),
    '/api/v1/migrations?window=90d&category=cdn&direction=flows&tech=aws-cloudfront&limit=25',
  );
  assert.equal(
    buildMigrationsApiPath({ from: 'wordpress', to: 'shopify', limit: 20 }),
    '/api/v1/migrations?tech=wordpress&limit=100',
  );
});

test('parseArgs parses v2.0 flags and validates severity/offset', () => {
  const { positional, opts } = parseArgs([
    'migrations',
    '--from', 'wordpress',
    '--to', 'shopify',
    '--window', '90d',
    '--csv',
    '--limit', '15',
  ]);
  assert.deepEqual(positional, ['migrations']);
  assert.equal(opts.from, 'wordpress');
  assert.equal(opts.to, 'shopify');
  assert.equal(opts.window, '90d');
  assert.equal(opts.csv, true);
  assert.equal(opts.limit, 15);

  assert.throws(() => parseArgs(['cve', '--severity', 'bogus']), /Invalid --severity/);
  assert.throws(() => parseArgs(['backlinks', 'example.com', '--offset', '-1']), /Invalid --offset/);
});

test('CLI v2.0 subcommands (backlinks, cve, ownership, migrations, bulk + formula-safe CSV) work end-to-end', async () => {
  const requests = [];
  const bulkBatches = [];

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      requests.push(`${req.method} ${req.url}`);
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      res.setHeader('Content-Type', 'application/json');

      if (url.pathname === '/api/v1/backlinks/stripe.com') {
        res.end(
          JSON.stringify({
            available: true,
            found: true,
            domain: 'stripe.com',
            direction: url.searchParams.get('direction') || 'inbound',
            in_degree: 120000,
            out_degree: 450,
            total: 500,
            total_is_exact: false,
            items: [
              { domain: 'github.com', global_rank: 42, pr_rank: 12, hc_rank: 18, in_degree: 900000, out_degree: 1200, tld: 'com' },
              { domain: '=evil.org', global_rank: 999, pr_rank: 500, hc_rank: 610, in_degree: 42, out_degree: 10, tld: 'org' },
            ],
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/backlinks/offline.example') {
        res.end(
          JSON.stringify({
            available: false,
            found: false,
            domain: 'offline.example',
            direction: 'inbound',
            in_degree: 0,
            out_degree: 0,
            total: 0,
            total_is_exact: true,
            items: [],
            message: 'Common Crawl 126.1M Binary CSR backlink graph is not built on disk yet.',
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/cve/CVE-2024-3094') {
        res.end(
          JSON.stringify({
            cve_id: 'CVE-2024-3094',
            title: 'Malicious backdoor in XZ Utils',
            cvss_score: 10.0,
            cvss_severity: 'CRITICAL',
            epss_score: 0.85,
            is_kev: true,
            published_at: '2024-03-29T00:00:00Z',
            detail_url: 'https://sumlator.com/cve/CVE-2024-3094',
            rules: [{ tech_slug: 'xz-utils', confidence_tier: 'high' }],
            telemetry: {
              affected_sites: 142,
              top_rank_count: 12,
              primary_confidence_tier: 'high',
            },
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/cve') {
        res.end(
          JSON.stringify({
            meta: { total: 482, limit: 20, offset: 0, returned: 1 },
            items: [
              {
                cve_id: 'CVE-2025-1111',
                primary_tech_slug: 'wordpress',
                tech_slugs: ['wordpress'],
                cvss_score: 9.8,
                cvss_severity: 'CRITICAL',
                epss_score: 0.92,
                is_kev: true,
                affected_sites: 4200,
                confidence_tier: 'high',
                title: '=HYPERLINK("bad") RCE',
              },
            ],
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/domain/vuln.example') {
        res.end(
          JSON.stringify({
            domain: 'vuln.example',
            global_rank: 1234,
            security_advisories: {
              summary: { total: 1, high_confidence_count: 1, advisory_count: 0, kev_count: 1, eol_count: 0 },
              high_confidence: [
                {
                  cve_id: 'CVE-2024-9999',
                  tech_slug: 'jquery',
                  detected_version: '2.1.4',
                  confidence_tier: 'high',
                  cvss_score: 7.5,
                  cvss_severity: 'high',
                  epss_score: 0.42,
                  is_kev: true,
                  title: 'jQuery XSS',
                },
              ],
              advisory_os_backport: [],
              eol_versions: [],
              disclaimer: 'Passive version-based advisory only.',
            },
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/tools/ownership') {
        res.end(
          JSON.stringify({
            query: url.searchParams.get('q'),
            mode: 'domain',
            signals: [{ type: 'gtm', label: 'Google Tag Manager', value: 'GTM-ABCD123', sites: 3, confidence: 90 }],
            signals_total: 1,
            sites: [
              {
                domain: 'sibling.example',
                score: 92,
                global_rank: 8100,
                country: 'US',
                shared: [{ type: 'gtm', label: 'GTM', value: 'GTM-ABCD123' }],
                tech_stack: ['Next.js', '=FormulaTech'],
              },
            ],
            total: 1,
            truncated: false,
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/migrations') {
        res.end(
          JSON.stringify({
            flows: [
              { group: 'ecommerce', from: 'WordPress', from_slug: 'wordpress', to: 'Shopify', to_slug: 'shopify', count: 840, top_count: 42, pct_of_left: 31.5 },
              { group: 'cms', from: 'WordPress', from_slug: 'wordpress', to: 'Webflow', to_slug: 'webflow', count: 310, top_count: 18, pct_of_left: 11.2 },
            ],
            gainers: [
              { group: 'cdn', slug: 'cloudflare', name: 'Cloudflare', joined: 5000, left: 1000, net: 4000, retention_pct: 96.2 },
            ],
            losers: [],
          }),
        );
        return;
      }

      if (url.pathname === '/api/v1/bulk' && req.method === 'POST') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        bulkBatches.push(body.domains.length);
        res.end(
          JSON.stringify({
            results: body.domains.slice(0, 2).map((d, idx) => ({
              domain: d,
              global_rank: idx === 0 ? 100 : 250,
              rank_delta: 5,
              crux_rank: 1000,
              pagerank: 6.5,
              primary_country: 'US',
              tld: 'com',
              security_grade: 'A',
              has_spf: true,
              has_dmarc: true,
              cdn_provider: idx === 0 ? '=EVIL_CDN' : 'Cloudflare',
              tech_stack: ['Next.js'],
            })),
            missing: [],
            invalid: [],
          }),
        );
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not_found' }));
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const apiBase = `http://127.0.0.1:${server.address().port}`;
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'sumlator-cli-v2-'));

  try {
    // 1. backlinks (--csv formula-safe + partial scan + unavailable message)
    const blCsv = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'backlinks', 'stripe.com', '--direction', 'inbound', '--tld', 'org', '--csv', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(blCsv.stdout, /^domain,global_rank,cc_pr_rank,cc_hc_rank,in_degree,out_degree,tld/);
    assert.match(blCsv.stdout, /'=evil\.org/);

    const blTable = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'backlinks', 'stripe.com', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(blTable.stdout, /matched 500\+ \(partial scan\)/);

    const blOffline = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'backlinks', 'offline.example', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(blOffline.stdout, /not built on disk yet/);

    // 2. cve: CVE ID mode (real schema), domain mode, and list mode (meta.total + primary_tech_slug)
    const cveIdRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'cve', 'CVE-2024-3094', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(cveIdRes.stdout, /CVE-2024-3094/);
    assert.match(cveIdRes.stdout, /xz-utils/);
    assert.match(cveIdRes.stdout, /142/);
    assert.match(cveIdRes.stdout, /YES \(Known Exploited\)/);

    const cveDomainRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'cve', 'vuln.example', '--json', '--api', apiBase],
      { env: CLI_ENV },
    );
    const cveDomainJson = JSON.parse(cveDomainRes.stdout);
    assert.equal(cveDomainJson.security_advisories.high_confidence[0].cve_id, 'CVE-2024-9999');

    const cveListTable = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'cve', '--tech', 'wordpress', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(cveListTable.stdout, /wordpress/);
    assert.match(cveListTable.stdout, /Showing 1 of 482 tracked web CVEs/);

    const cveListCsv = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'cve', '--tech', 'wordpress', '--kev', '--severity', 'critical', '--csv', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(cveListCsv.stdout, /^cve_id,primary_tech_slug,/);
    assert.match(cveListCsv.stdout, /"'=HYPERLINK\(""bad""\) RCE"/);

    // 3. ownership
    const ownRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'ownership', 'stripe.com', '--limit', '10', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(ownRes.stdout, /sibling\.example/);
    assert.match(ownRes.stdout, /GTM-ABCD123/);

    // 4. migrations (--from + --to filter)
    const migRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'migrations', '--from', 'wordpress', '--to', 'shopify', '--json', '--api', apiBase],
      { env: CLI_ENV },
    );
    const migJson = JSON.parse(migRes.stdout);
    assert.equal(migJson.flows.length, 1);
    assert.equal(migJson.flows[0].to_slug, 'shopify');

    // 5. bulk (inline domains + formula-safe CSV + 1,000 batching from file)
    const bulkInlineCsv = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'bulk', 'stripe.com', 'github.com', '--csv', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(bulkInlineCsv.stdout, /'=EVIL_CDN/);
    assert.match(bulkInlineCsv.stdout, /Cloudflare/);

    const bulkFile = path.join(tmpDir, 'domains.txt');
    const manyDomains = Array.from({ length: 1005 }, (_, i) => `d${i}.example.com`).join('\n');
    writeFileSync(bulkFile, manyDomains, 'utf8');
    const bulkBatchRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'bulk', bulkFile, '--json', '--api', apiBase],
      { env: CLI_ENV },
    );
    const bulkJson = JSON.parse(bulkBatchRes.stdout);
    assert.equal(bulkJson.unique_valid, 1005);
    assert.deepEqual(bulkBatches.slice(-2), [1000, 5]);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
