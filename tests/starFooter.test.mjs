import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

process.env.SUMLATOR_CLI_NO_AUTO_RUN = '1';
const { CLI_TABLE_FOOTER, formatTableFooter } = await import('../bin/sumlator.mjs');

const execFileAsync = promisify(execFile);
const CLI_ENV = { ...process.env, SUMLATOR_CLI_NO_AUTO_RUN: '0' };
const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'sumlator.mjs');

test('formatTableFooter returns plain text for non-TTY and dim ANSI for TTY', () => {
  assert.equal(formatTableFooter(false), CLI_TABLE_FOOTER);
  assert.ok(CLI_TABLE_FOOTER.includes('https://github.com/sumlator/sumlator-mcp'));
  assert.equal(formatTableFooter(true), `\x1b[2m${CLI_TABLE_FOOTER}\x1b[0m`);
});

test('CLI prints star footer on --table only, never on --json, --csv, or --version', async () => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    res.setHeader('Content-Type', 'application/json');
    if (url.pathname === '/api/v1/backlinks/stripe.com') {
      res.end(
        JSON.stringify({
          available: true,
          found: true,
          domain: 'stripe.com',
          direction: 'inbound',
          in_degree: 100,
          out_degree: 10,
          total: 1,
          total_is_exact: true,
          items: [
            { domain: 'github.com', global_rank: 42, pr_rank: 12, hc_rank: 18, in_degree: 900000, out_degree: 1200, tld: 'com' },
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
    // 1. Default --table includes footer
    const tableRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'backlinks', 'stripe.com', '--api', baseUrl],
      { env: CLI_ENV },
    );
    assert.ok(
      tableRes.stdout.trimEnd().endsWith(CLI_TABLE_FOOTER),
      `Expected table output to end with footer, got:\n${tableRes.stdout}`,
    );

    // 2. --json parses cleanly and has ZERO footer
    const jsonRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'backlinks', 'stripe.com', '--json', '--api', baseUrl],
      { env: CLI_ENV },
    );
    assert.doesNotMatch(jsonRes.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    const parsed = JSON.parse(jsonRes.stdout);
    assert.equal(parsed.domain, 'stripe.com');

    // 3. --csv is 100% clean RFC 4180 CSV with ZERO footer
    const csvRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'backlinks', 'stripe.com', '--csv', '--api', baseUrl],
      { env: CLI_ENV },
    );
    assert.doesNotMatch(csvRes.stdout, /github\.com\/sumlator\/sumlator-mcp/);
    const csvLines = csvRes.stdout.trim().split(/\r?\n/);
    assert.equal(csvLines.length, 2, `Expected header + 1 row, got ${csvLines.length} lines`);

    // 4. --version has ZERO footer
    const verRes = await execFileAsync(
      process.execPath,
      [CLI_PATH, '--version'],
      { env: CLI_ENV },
    );
    assert.doesNotMatch(verRes.stdout, /github\.com\/sumlator\/sumlator-mcp/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
