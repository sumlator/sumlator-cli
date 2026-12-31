import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const PACKAGES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const inspect = (present) => ({
  domain: 'a.example',
  headers: { status: 200, security_grade: 'A' },
  dns_email: { spf: { present }, dmarc: { present } },
  ssl: null,
  errors: { ssl: present === null ? 'TLS handshake timed out after 4000ms for a.example' : 'No working HTTPS on a.example (ECONNREFUSED)' },
});

const run = (args, env) =>
  new Promise((resolve) =>
    execFile(process.execPath, args, { env: { ...process.env, ...env } }, (err, stdout) => resolve({ code: err?.code ?? 0, stdout })),
  );

test('CLI and GitHub Action: SPF/DMARC with no DNS answer still fail the gate but are not called Missing', async () => {
  let present = null;
  const server = http.createServer((_req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(inspect(present)));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${server.address().port}`;
  const summaryFile = path.join(mkdtempSync(path.join(tmpdir(), 'sumlator-')), 'summary.md');
  const both = () =>
    Promise.all([
      run([path.join(PACKAGES, 'cli/bin/sumlator.mjs'), 'audit', 'a.example', '--require-spf', '--require-dmarc', '--api', api], { SUMLATOR_CLI_NO_AUTO_RUN: '0' }),
      run([path.join(PACKAGES, 'github-action/audit.mjs')], { INPUT_DOMAIN: 'a.example', INPUT_API_URL: api, GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: summaryFile }),
    ]);
  try {
    for (const { code, stdout } of await both()) {
      assert.equal(code, 1, stdout);
      assert.match(stdout, /SPF.*Not checked/);
      assert.match(stdout, /DMARC.*Not checked/);
      assert.doesNotMatch(stdout, /Missing/);
    }
    assert.match(readFileSync(summaryFile, 'utf8'), /SSL \/ TLS \| Not checked/);
    present = false;
    for (const { code, stdout } of await both()) {
      assert.equal(code, 1, stdout);
      assert.match(stdout, /SPF.*Missing/);
      assert.match(stdout, /No working HTTPS/);
      assert.doesNotMatch(stdout, /Not checked/);
    }
  } finally {
    server.close();
    rmSync(path.dirname(summaryFile), { recursive: true });
  }
});
