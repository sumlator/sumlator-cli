import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

process.env.SUMLATOR_CLI_NO_AUTO_RUN = '1';
const { buildReverseApiPath, parseArgs } = await import('../bin/sumlator.mjs');

const execFileAsync = promisify(execFile);
const CLI_ENV = { ...process.env, SUMLATOR_CLI_NO_AUTO_RUN: '0' };
const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'sumlator.mjs');

test('parseArgs parses reverse command flags --limit and --no-live', () => {
  const { positional, opts } = parseArgs(['reverse', 'stripe.com', '--limit', '12', '--no-live', '--json']);
  assert.deepEqual(positional, ['reverse', 'stripe.com']);
  assert.equal(opts.limit, 12);
  assert.equal(opts.noLive, true);
  assert.equal(opts.json, true);

  assert.throws(() => parseArgs(['reverse', 'stripe.com', '--limit', '99']), /Invalid --limit/);
});

test('buildReverseApiPath builds clean query string for domain and snippet modes', () => {
  assert.equal(
    buildReverseApiPath('js.stripe.com', { limit: 15, noLive: true }),
    '/api/v1/tools/reverse-stack?q=js.stripe.com&limit=15&live=0',
  );
  assert.equal(
    buildReverseApiPath('stripe.com', { limit: 20, noLive: false }),
    '/api/v1/tools/reverse-stack?q=stripe.com&limit=20',
  );
});

test('CLI reverse command executes against HTTP API for domain and snippet modes', async () => {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url || '');
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const q = url.searchParams.get('q') || '';
    res.setHeader('Content-Type', 'application/json');

    if (q === 'stripe.com') {
      res.end(
        JSON.stringify({
          mode: 'domain',
          input: 'stripe.com',
          normalizedTarget: 'stripe.com',
          dataSource: 'zstd_corpus',
          totalIndexed: 830000,
          queryMs: 9.2,
          explorerQuery: 'html:"js.stripe.com"',
          fingerprints: [
            {
              kind: 'script',
              label: 'js.stripe.com',
              matchCount: 4200,
              rarity: { tier: 'common', label: 'Common' },
              explorerQuery: 'html:"js.stripe.com"',
            },
          ],
        }),
      );
      return;
    }

    res.end(
      JSON.stringify({
        mode: 'snippet',
        input: q,
        normalizedTarget: q,
        dataSource: 'manticore_direct',
        totalIndexed: 830000,
        totalMatched: 2,
        queryMs: 6.4,
        explorerQuery: 'header:"x-vercel-id"',
        hits: [
          {
            domain: 'vercel.com',
            global_rank: 512,
            primary_country: 'US',
            security_grade: 'A+',
            server_header: 'Vercel',
            tech_stack: ['Next.js', 'Vercel'],
          },
        ],
      }),
    );
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const addr = server.address();
    const apiBase = `http://127.0.0.1:${addr.port}`;

    const domainRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'reverse', 'stripe.com', '--no-live', '--api', apiBase],
      { env: CLI_ENV },
    );
    assert.match(domainRes.stdout, /js\.stripe\.com/);
    assert.match(domainRes.stdout, /4,200/);
    assert.match(domainRes.stdout, /\/tools\/reverse-stack\?domain=stripe\.com/);

    const snippetRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'reverse', 'x-vercel-id', '--limit', '5', '--json', '--api', apiBase],
      { env: CLI_ENV },
    );
    const parsedJson = JSON.parse(snippetRes.stdout);
    assert.equal(parsedJson.mode, 'snippet');
    assert.equal(parsedJson.hits[0].domain, 'vercel.com');

    assert.equal(requests[0], '/api/v1/tools/reverse-stack?q=stripe.com&limit=20&live=0');
    assert.equal(requests[1], '/api/v1/tools/reverse-stack?q=x-vercel-id&limit=5');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('CLI reverse fails cleanly with exit code 1 when argument is missing', async () => {
  let failed = false;
  try {
    await execFileAsync(process.execPath, [CLI_PATH, 'reverse'], { env: CLI_ENV });
  } catch (err) {
    failed = true;
    assert.equal(err.code, 1);
    assert.match(err.stderr, /Missing domain or snippet/);
  }
  assert.equal(failed, true);
});
