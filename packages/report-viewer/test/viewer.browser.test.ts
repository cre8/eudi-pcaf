// report.html in a real browser: a fixture run with forge material, written by writeReportHtml with the real assets
// and opened from file:// in Playwright Chromium (and once over http for "Read whole file"). Skipped when the
// Chromium of Playwright is not installed (`pnpm playwright:install`).
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildStatusListTokenJwt, createSelfSignedSigner, generateEcKeyPair, issuePidMdoc, issuePidSdJwtVc } from '@eudi-pcaf/forge';
import { type Browser, chromium, type Page } from 'playwright';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type ViewerRunReport, writeReportHtml } from '../src/index';

const installed = (() => {
  try {
    return existsSync(chromium.executablePath());
  } catch {
    return false;
  }
})();
if (!installed) console.warn('viewer.browser.test.ts skipped: Playwright Chromium is not installed (pnpm playwright:install)');

const XSS = 'the RP accepted <img src=x onerror=alert(1)></script><b id="injected">x</b>';
const now = new Date('2026-12-20T08:00:00Z');
const FAIL_ID = 'RP_WS_SM_Revocation_006a_UF';
const CONTROL_ID = 'RP_WS_IA_MainInteraction_001a';
const SKIPPED_ID = 'RP_WS_SM_Revocation_001a';

let runDir: string;
let browser: Browser;
let gen: string;

const step = (n: number, dir: string, files: string[], extra: Record<string, unknown> = {}) => ({
  step: n,
  action: 'presentation',
  text: `step ${n}`,
  expected: 'ACC',
  expectedResult: 'the RP accepts the presentation',
  fault: null as string | null,
  verdict: 'PASS',
  reason: 'accepted as expected',
  artifacts: files.map((f) => `artifacts/${dir}/step-${n}/${f}`),
  ...extra,
});

async function writeFixture(dir: string): Promise<void> {
  const signer = await createSelfSignedSigner('Report viewer browser test', 'viewer signer', now);
  const holder = await generateEcKeyPair();
  const statusList = await buildStatusListTokenJwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/1', statuses: [0, 1, 0, 0], now });
  const sdJwt = (await issuePidSdJwtVc({ signer, issuer: 'https://pp-a.rp-test', holderPublicJwk: holder.publicJwk, status: { uri: 'https://status.rp-test/1', idx: 1 }, now })).compact;
  const mdoc = (await issuePidMdoc({ signer, holderPublicJwk: holder.publicJwk, status: { statusList: { uri: 'https://status.rp-test/1', idx: 2 } }, now })).issuerSigned;
  const material: Record<string, string | Uint8Array> = {
    'status-list.jwt': statusList,
    'credential.sd-jwt': sdJwt,
    'credential.issuer-signed.cbor': mdoc,
    'rp-result.json': JSON.stringify({ outcome: 'accepted', claims: { family_name: 'Mustermann' } }),
  };
  const files = Object.keys(material);
  const put = async (path: string, content: string | Uint8Array) => {
    await mkdir(join(dir, path, '..'), { recursive: true });
    await writeFile(join(dir, path), content);
  };
  const report: ViewerRunReport = {
    run: { id: 'r20261220T080000-b10b10', adapter: 'reference', startedAt: now.toISOString(), finishedAt: '2026-12-20T08:01:00Z', flows: ['redirect'], summary: {} },
    testBook: [],
    results: [
      { testCase: CONTROL_ID, flow: 'redirect', verdict: 'PASS', durationMs: 900, control: null, steps: [step(1, 'control', files)] },
      {
        testCase: FAIL_ID,
        flow: 'redirect',
        verdict: 'FAIL',
        reason: XSS,
        durationMs: 1200,
        control: { id: CONTROL_ID, verdict: 'PASS' },
        steps: [
          step(1, 'fail', [...files, 'wallet-evidence.json'], {
            expected: 'REJ + NOFETCH',
            expectedResult: 'the RP rejects the presentation and does not fetch the status list',
            fault: 'credential.status-idx-out-of-range',
            verdict: 'FAIL',
            reason: XSS,
            requestChecks: [{ check: 'status-reference', status: 'fail', detail: 'idx outside the list' }],
          }),
        ],
      },
      {
        testCase: 'RP_WS_SM_Revocation_005a_UF',
        flow: 'redirect',
        verdict: 'INCONCLUSIVE',
        reason: 'the wallet stub did not answer',
        control: { id: CONTROL_ID, verdict: 'PASS' },
        steps: [step(1, 'inconclusive', [], { verdict: 'INCONCLUSIVE', reason: 'the wallet stub did not answer' })],
      },
      {
        testCase: 'RP_WS_SM_Revocation_008a_UF',
        flow: 'redirect',
        verdict: 'FAIL',
        knownFinding: 'ignores a missing status (cre8/rp-conformance#1)',
        control: { id: CONTROL_ID, verdict: 'PASS' },
        steps: [step(1, 'known', [], { fault: 'credential.no-status', expected: 'REJ', verdict: 'FAIL', reason: 'accepted' })],
      },
      { testCase: 'RP_WS_MS_ProtocolMessages_005', flow: 'redirect', verdict: 'NOT APPLICABLE', reason: 'redirect not declared', control: null, steps: [] },
      {
        testCase: SKIPPED_ID,
        flow: 'redirect',
        verdict: 'PASS',
        control: null,
        steps: [step(1, 'skipped', []), step(2, 'skipped', [], { verdict: 'NOT APPLICABLE', fault: 'credential.no-status', reason: 'not applicable here' })],
      },
    ],
  };
  for (const [name, content] of Object.entries(material)) {
    await put(`artifacts/control/step-1/${name}`, content);
    await put(`artifacts/fail/step-1/${name}`, content);
  }
  // Larger than the inline limit: listed with its head, read in full by "Read whole file".
  await put('artifacts/fail/step-1/wallet-evidence.json', JSON.stringify({ marker: 'whole-file-loaded', padding: 'p'.repeat(70_000) }));
  await writeReportHtml(report, dir, { env: {}, now });
}

interface Watch {
  problems: string[];
}

async function open(url: string, ignore: RegExp[] = []): Promise<{ page: Page; watch: Watch }> {
  const page = await browser.newPage({ viewport: { width: 1400, height: 900 } });
  const watch: Watch = { problems: [] };
  page.on('pageerror', (e) => watch.problems.push(`pageerror ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !ignore.some((re) => re.test(m.text()))) watch.problems.push(`console ${m.text()}`);
  });
  page.on('dialog', (d) => {
    watch.problems.push(`dialog ${d.message()}`);
    void d.dismiss();
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  await page.goto(url);
  return { page, watch };
}

const fileUrl = (hash = '') => `${pathToFileURL(join(runDir, 'report.html')).href}${hash}`;
const failHash = `#/tc/${FAIL_ID}/redirect`;

describe.skipIf(!installed)('report.html in Chromium', () => {
  beforeAll(async () => {
    runDir = await mkdtemp(join(tmpdir(), 'pcaf-viewer-'));
    await writeFixture(runDir);
    gen = (await readdir(runDir)).find((e) => e.startsWith('report-data-'))!.slice('report-data-'.length);
    browser = await chromium.launch({ headless: true });
  }, 60_000);

  afterAll(async () => {
    await browser?.close();
    if (runDir) await rm(runDir, { recursive: true, force: true });
  });

  it('opens from file:// with the new FAIL first, and shows the failing step, fault, PCAF link and decoded credential', async () => {
    const { page, watch } = await open(fileUrl());
    await page.waitForSelector('.row');
    const rows = await page.$$eval('.row .tc', (els) => els.map((e) => e.textContent));
    expect(rows[0]).toBe(FAIL_ID);
    // The default filter is "Problems": no PASS row.
    expect(rows).not.toContain('RP_WS_MS_ProtocolMessages_005');
    expect(await page.title()).toContain('r20261220T080000-b10b10');

    await page.click('.row .tc');
    await page.waitForSelector('.fault-card');
    expect(await page.textContent('.fault-card')).toContain('credential.status-idx-out-of-range');
    const pcaf = await page.getAttribute('a:text("Test case on the PCAF site")', 'href');
    expect(pcaf).toMatch(new RegExp(`^https://eudi-pcaf\\.eudi-wallet\\.dev/pcaf/.*/${FAIL_ID}/$`));
    await page.waitForSelector('.panel .view-kind');
    expect(await page.textContent('.panel .files li.sel')).toContain('credential.sd-jwt');
    expect(await page.textContent('.panel .view-kind')).toBe('decoded as sd-jwt');
    expect(await page.textContent('.panel')).toContain('https://pp-a.rp-test');

    // The XSS reason is text: no dialog, no element made from it.
    expect(await page.textContent('main')).toContain('<img src=x onerror=alert(1)>');
    expect(await page.$$eval('img, #injected', (els) => els.length)).toBe(0);

    // A deep link restores the view after a reload.
    await page.evaluate((hash) => {
      location.hash = hash;
    }, `${failHash}/1/status-list.jwt`);
    await page.waitForFunction(() => document.querySelector('.panel .files li.sel')?.textContent?.includes('status-list.jwt'));
    await page.reload();
    await page.waitForSelector('.panel .view-kind');
    expect(await page.textContent('.panel .files li.sel')).toContain('status-list.jwt');
    expect(await page.textContent('.panel .view-kind')).toBe('decoded as status-list');
    expect(await page.textContent('.fault-card')).toContain('credential.status-idx-out-of-range');

    // Compare with the control's same file (loads the control's shard).
    await page.evaluate((hash) => {
      location.hash = hash;
    }, `${failHash}/1/credential.issuer-signed.cbor`);
    await page.waitForFunction(() => document.querySelector('.panel .files li.sel')?.textContent?.includes('credential.issuer-signed.cbor'));
    await page.click('.tabs button[data-tab=compare]');
    await page.waitForFunction(() => document.querySelectorAll('.compare .view-kind').length === 2);
    expect(await page.$$eval('.compare .view-kind', (els) => els.map((e) => e.textContent))).toEqual(['decoded as mdoc', 'decoded as mdoc']);

    // On file:// an omitted file is read from a file the user picks.
    await page.evaluate((hash) => {
      location.hash = hash;
    }, `${failHash}/1/wallet-evidence.json`);
    await page.waitForSelector('.panel input[type=file]');
    await page.setInputFiles('.panel input[type=file]', join(runDir, 'artifacts/fail/step-1/wallet-evidence.json'));
    await page.waitForSelector('.panel .view-kind');
    expect(await page.textContent('.panel')).toContain('whole-file-loaded');

    expect(watch.problems).toEqual([]);
    await page.close();
  }, 60_000);

  it('reads an omitted file in full over http', async () => {
    const server: Server = createServer(async (req, res) => {
      const path = normalize(decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname)).replace(/^\/+/, '');
      if (path.startsWith('..')) return void res.writeHead(403).end();
      try {
        const body = await readFile(join(runDir, path));
        const type = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json' }[extname(path)] ?? 'application/octet-stream';
        res.writeHead(200, { 'content-type': type }).end(body);
      } catch {
        res.writeHead(404).end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const { page, watch } = await open(`http://127.0.0.1:${port}/report.html${failHash}/1/wallet-evidence.json`);
      await page.waitForSelector('button:text("Read whole file")');
      expect(await page.textContent('.panel')).toContain('was not embedded');
      await page.click('button:text("Read whole file")');
      await page.waitForSelector('.panel .view-kind');
      expect(await page.textContent('.panel .view-kind')).toBe('decoded as json');
      expect(await page.textContent('.panel')).toContain('whole-file-loaded');
      expect(watch.problems).toEqual([]);
      await page.close();
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  }, 60_000);

  it('opens the row selected with j by Enter while a filter button has focus', async () => {
    const { page, watch } = await open(fileUrl());
    await page.waitForSelector('.row');
    await page.click('button.preset:text("Problems")');
    await page.keyboard.press('j');
    const target = await page.getAttribute('.row.sel', 'data-open');
    expect(target).toBe(failHash);
    await page.keyboard.press('Enter');
    await page.waitForSelector('.result-head');
    expect(await page.evaluate(() => location.hash)).toBe(failHash);
    expect(watch.problems).toEqual([]);
    await page.close();
  }, 60_000);

  it('shows the known findings when "known findings only" is chosen under the default filter', async () => {
    const { page, watch } = await open(fileUrl());
    await page.waitForSelector('.row');
    await page.selectOption('select[aria-label="Known findings"]', 'known');
    await page.waitForFunction(() => document.querySelector('.shown')?.textContent?.startsWith('1 of'));
    expect(await page.$$eval('.row .tc', (els) => els.map((e) => e.textContent))).toEqual(['RP_WS_SM_Revocation_008a_UF']);
    expect(await page.evaluate(() => location.hash)).toMatch(/k=known/);
    expect(watch.problems).toEqual([]);
    await page.close();
  }, 60_000);

  it('shows no failing-step card for a PASS record with a NOT APPLICABLE step', async () => {
    const { page, watch } = await open(fileUrl(`#/tc/${SKIPPED_ID}/redirect`));
    await page.waitForSelector('section[aria-label="Steps"]');
    expect(await page.$$('.fail-card')).toHaveLength(0);
    expect(watch.problems).toEqual([]);
    await page.close();
  }, 60_000);

  it('says that a run without results has none, and points at the run error', async () => {
    const emptyDir = await mkdtemp(join(tmpdir(), 'pcaf-viewer-empty-'));
    try {
      await writeReportHtml({ run: { id: 'rX', error: 'adapter crashed: boom' }, results: [] }, emptyDir, { env: {}, now });
      const { page, watch } = await open(pathToFileURL(join(emptyDir, 'report.html')).href);
      await page.waitForSelector('.rows .empty');
      expect(await page.textContent('.rows .empty')).toBe('This run has no results: see the run error above.');
      expect(await page.textContent('.shown')).toBe('no test cases');
      expect(watch.problems).toEqual([]);
      await page.close();
    } finally {
      await rm(emptyDir, { recursive: true, force: true });
    }
  }, 60_000);

  it('says to keep the report-data folder when the shards are gone', async () => {
    await rm(join(runDir, `report-data-${gen}`), { recursive: true });
    const { page, watch } = await open(fileUrl(failHash), [/ERR_FILE_NOT_FOUND|Failed to load resource/]);
    await page.waitForSelector('p.error');
    expect(await page.textContent('p.error')).toBe(
      `report-data-${gen}/1.js could not be loaded: keep the report-data-${gen} folder next to report.html`,
    );
    expect(watch.problems).toEqual([]);
    await page.close();
  }, 60_000);
});
