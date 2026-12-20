import { chmod, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { pool } from '../src/shards';
import { buildIndex, indexJson, renderPage, type PageAssets, type ShardContent, type ViewerIndex, type ViewerRunReport, writeReportHtml } from '../src/index';

// Stand-in assets, so these tests do not depend on the viewer's own files.
const assets: PageAssets = {
  template: '<!doctype html><html><head><style>/*PCAF-STYLE*/</style></head><body><script id="pcaf-index" type="application/json">{}</script><script>/*PCAF-SCRIPT*/</script></body></html>',
  css: 'body{color:black}',
  decode: 'globalThis.PcafDecode = (() => ({}))();',
  viewer: '(() => { window.pcafShard = () => {}; })();',
};

const XSS = '</script><img src=x onerror=alert(1)> \u2028 \u2029 $& $1 <!--';
const env = {};
const now = new Date('2026-12-20T10:00:00Z');

const step = (n: number, extra: Record<string, unknown> = {}) => ({
  step: n,
  action: 'presentation',
  text: `step ${n}`,
  expected: 'ACC',
  expectedResult: 'accepts',
  fault: null as string | null,
  verdict: 'PASS',
  reason: 'ok',
  artifacts: [] as string[],
  ...extra,
});

function rpReport(): ViewerRunReport {
  return {
    run: { id: 'r20261220T100000-abcdef', adapter: 'reference', startedAt: '2026-12-20T09:00:00Z', summary: {} },
    testBook: [{ id: 'RP_TB_X', verdict: 'REVIEW' }],
    results: [
      {
        testCase: 'RP_WS_MS_CredentialFormats_001',
        flow: 'redirect',
        verdict: 'FAIL',
        reason: XSS,
        knownFinding: 'accepts expired credentials (eudiplo/eudiplo#123)',
        durationMs: 42,
        control: { id: 'RP_WS_MS_CredentialFormats_000', verdict: 'PASS' },
        steps: [
          step(1, {
            fault: 'credential.exp-past, credential.signature-bitflip',
            expected: 'REJ + NOFETCH',
            verdict: 'FAIL',
            reason: 'x'.repeat(400),
            artifacts: ['artifacts/a/credential.sd-jwt', 'artifacts/a/big.json', 'artifacts/a/data.cbor', 'artifacts/a/bin.dat', 'artifacts/../secret.txt', '/etc/passwd', 'artifacts/a/absent.txt'],
            wallet: { findings: [{ check: 'status-reference', status: 'fail' }, { check: 'validity', status: 'pass' }] },
            requestChecks: [{ check: 'request-signature', status: 'fail', nested: { deeper: [{ check: 'status-reference', status: 'fail' }] } }],
            body: 'y'.repeat(70_000),
          }),
        ],
      },
      { testCase: 'RP_WS_MS_CredentialFormats_000', flow: 'dc-api', verdict: 'PASS', control: null, steps: [step(1)] },
      { testCase: 'NOT_A_KNOWN_ID', flow: 'redirect', verdict: 'NOT APPLICABLE', reason: '', control: null, steps: [step(1, { fault: 'no.such-fault' })] },
    ],
  };
}

function issuerReport(): ViewerRunReport {
  return {
    run: { id: 'i20261220T100000-abcdef', sut: 'issuer', adapter: 'eudiplo', provider: { version: '1' } },
    results: [
      {
        testCase: 'PP_WS_SM_ClientAttestation_002_UF',
        variant: 'SD+PA',
        verdict: 'FAIL',
        knownFinding: 'see https://github.com/openwallet-foundation-labs/eudiplo/issues/7.',
        control: null,
        steps: [step(1, { action: 'issuance', fault: 'wia.missing', verdict: 'FAIL', exchanges: [], credentials: [] }), step(2, { fault: 'authorization.pkce-missing' })],
      },
    ],
  };
}

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'pcaf-viewer-'));
  await mkdir(join(dir, 'artifacts/a'), { recursive: true });
  await writeFile(join(dir, 'artifacts/a/credential.sd-jwt'), 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln~');
  await writeFile(join(dir, 'artifacts/a/big.json'), `{"k":"${'z'.repeat(200)}"}`);
  await writeFile(join(dir, 'artifacts/a/data.cbor'), Buffer.from('a16161', 'hex'));
  await writeFile(join(dir, 'artifacts/a/bin.dat'), Buffer.from([0xff, 0xfe, 0x00]));
  await writeFile(join(dir, 'secret.txt'), 'must not be read');
});
afterEach(() => rm(dir, { recursive: true, force: true }));

const indexOf = (html: string): ViewerIndex => {
  const match = /<script id="pcaf-index" type="application\/json">([\s\S]*?)<\/script>/.exec(html);
  if (!match) throw new Error('no index');
  return JSON.parse(match[1]);
};

const shardOf = async (shardDir: string, i: number): Promise<ShardContent> => {
  const text = await readFile(join(shardDir, `${i}.js`), 'utf8');
  const match = /^pcafShard\((\d+),"([0-9a-f]{10})","([A-Za-z0-9+/=]+)"\);\n$/.exec(text);
  if (!match) throw new Error(`shard ${i} has an unexpected wrapper`);
  const content = JSON.parse(gunzipSync(Buffer.from(match[3], 'base64')).toString('utf8')) as ShardContent;
  expect(content.i).toBe(Number(match[1]));
  expect(content.gen).toBe(match[2]);
  return content;
};

describe('writeReportHtml', () => {
  it('writes the page and one shard per result, the index surviving hostile strings', async () => {
    const report = rpReport();
    report.run.id = `run ${XSS}`;
    const { htmlPath, shardDir, shards, bytes } = await writeReportHtml(report, dir, { assets, env, now, inlineLimit: 100 });
    expect(shards).toBe(3);
    expect(bytes).toBeGreaterThan(0);
    const html = await readFile(htmlPath, 'utf8');
    // Only the template's own script elements end in </script>; nothing from the data does.
    expect(html.match(/<\/script>/g)).toHaveLength(2);
    expect(html).not.toContain('<img');
    expect(html).not.toMatch(/[\u2028\u2029]/);
    const index = indexOf(html);
    expect(index.run.id).toBe(`run ${XSS}`);
    expect(index.results[0].reason).toBe(XSS);
    expect(index).toEqual(JSON.parse(indexJson(index)));
    expect(index.gen).toMatch(/^[0-9a-f]{10}$/);
    expect(index.shardDir).toBe(`report-data-${index.gen}`);
    expect(shardDir).toBe(join(dir, index.shardDir));
    expect(html).toContain('body{color:black}');
    expect(html).toContain(`${assets.decode}\n${assets.viewer}`);
  });

  it('builds the RP index', async () => {
    const { htmlPath } = await writeReportHtml(rpReport(), dir, { assets, env, now, inlineLimit: 100 });
    const index = indexOf(await readFile(htmlPath, 'utf8'));
    expect(index).toMatchObject({ format: 1, suite: 'rp', generatedAt: now.toISOString(), site: 'https://eudi-pcaf.eudi-wallet.dev/pcaf/', ci: null, testBook: [{ id: 'RP_TB_X' }] });
    const [fail, pass, other] = index.results;
    expect(fail).toMatchObject({ i: 0, group: 'redirect', verdict: 'FAIL', durationMs: 42, control: { id: 'RP_WS_MS_CredentialFormats_000', verdict: 'PASS' } });
    expect(fail.knownFindingUrl).toBe('https://github.com/eudiplo/eudiplo/issues/123');
    expect(fail.url).toBe('https://eudi-pcaf.eudi-wallet.dev/pcaf/suts/relying_party/' + fail.url!.split('/suts/relying_party/')[1]);
    expect(fail.url).toMatch(/\/RP_WS_MS_CredentialFormats_001\/$/);
    expect(fail.steps[0].reason).toHaveLength(300);
    expect(fail.steps[0].failingChecks).toEqual(['status-reference', 'request-signature']);
    expect(fail.steps[0].artifacts).toEqual([
      { path: 'artifacts/a/credential.sd-jwt', size: 30, inline: true },
      { path: 'artifacts/a/big.json', size: 208, inline: false },
      { path: 'artifacts/a/data.cbor', size: 3, inline: true },
      { path: 'artifacts/a/bin.dat', size: 3, inline: true },
      { path: 'artifacts/../secret.txt', size: 0, inline: false, missing: true },
      { path: '/etc/passwd', size: 0, inline: false, missing: true },
      { path: 'artifacts/a/absent.txt', size: 0, inline: false, missing: true },
    ]);
    expect(pass).toMatchObject({ i: 1, group: 'dc-api', verdict: 'PASS', control: null });
    expect(pass.reason).toBeUndefined();
    expect(pass.knownFinding).toBeUndefined();
    expect(other.url).toBeUndefined();
    expect(other.reason).toBeUndefined();
    // Only the ids that occur, and an unknown id is left out.
    expect(Object.keys(index.faults).sort()).toEqual(['credential.exp-past', 'credential.signature-bitflip']);
    expect(index.faults['credential.exp-past']).toEqual({ point: 'credential', format: 'dc+sd-jwt', target: 'validity', text: expect.stringContaining('`exp`') });
  });

  it('builds the issuer index', () => {
    const index = buildIndex(issuerReport(), { gen: '0123456789', env: { GITHUB_SERVER_URL: 'https://github.com', GITHUB_REPOSITORY: 'o/r', GITHUB_RUN_ID: '9' }, now });
    expect(index.suite).toBe('issuer');
    expect(index.ci).toEqual({ url: 'https://github.com/o/r/actions/runs/9' });
    expect(index.testBook).toEqual([]);
    const [result] = index.results;
    expect(result.group).toBe('SD+PA');
    expect(result.knownFindingUrl).toBe('https://github.com/openwallet-foundation-labs/eudiplo/issues/7');
    expect(result.url).toMatch(/^https:\/\/eudi-pcaf\.eudi-wallet\.dev\/pcaf\/.*\/PP_WS_SM_ClientAttestation_002_UF\/$/);
    expect(Object.keys(index.faults).sort()).toEqual(['authorization.pkce-missing', 'wia.missing']);
    expect(index.faults['wia.missing']).toMatchObject({ point: 'wia', target: 'wia-format' });
    expect(index.faults['wia.missing']).not.toHaveProperty('testCases');
    expect(index.faults['authorization.pkce-missing']).toMatchObject({ point: 'authorization', target: 'pkce' });
  });

  it('writes shards that round-trip, with long strings truncated and artifacts inlined, omitted or missing', async () => {
    const { shardDir } = await writeReportHtml(rpReport(), dir, { assets, env, now, inlineLimit: 100 });
    const shard = await shardOf(shardDir, 0);
    expect(shard.format).toBe(1);
    const record = shard.record as { reason: string; steps: { body: unknown; reason: string }[] };
    expect(record.reason).toBe(XSS);
    expect(record.steps[0].reason).toHaveLength(400);
    expect(record.steps[0].body).toEqual({ $type: 'truncated', length: 70_000, head: 'y'.repeat(4096) });
    expect(shard.files['artifacts/a/credential.sd-jwt']).toEqual({ enc: 'utf8', data: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln~' });
    expect(shard.files['artifacts/a/big.json']).toEqual({ size: 208, omitted: true, head: `{"k":"${'z'.repeat(200)}"}` });
    expect(shard.files['artifacts/a/data.cbor']).toEqual({ enc: 'base64', data: 'oWFh' });
    expect(shard.files['artifacts/a/bin.dat']).toEqual({ enc: 'base64', data: '//4A' });
    expect(shard.files['artifacts/../secret.txt']).toEqual({ missing: true });
    expect(shard.files['/etc/passwd']).toEqual({ missing: true });
    expect(shard.files['artifacts/a/absent.txt']).toEqual({ missing: true });
    expect(JSON.stringify(shard)).not.toContain('must not be read');
    expect((await shardOf(shardDir, 2)).record).toMatchObject({ testCase: 'NOT_A_KNOWN_ID' });
  });

  it('leaves exactly one generation after writing again', async () => {
    const first = await writeReportHtml(rpReport(), dir, { assets, env, now });
    await mkdir(join(dir, 'report-data-stale'));
    await writeFile(join(dir, 'report.html.tmp'), 'stale');
    const second = await writeReportHtml(rpReport(), dir, { assets, env, now });
    expect(second.shardDir).not.toBe(first.shardDir);
    const entries = await readdir(dir);
    expect(entries.filter((e) => e.startsWith('report-data-'))).toEqual([second.shardDir.split('/').pop()]);
    expect(entries).not.toContain('report.html.tmp');
    expect(indexOf(await readFile(second.htmlPath, 'utf8')).shardDir).toBe(second.shardDir.split('/').pop());
  });

  it('keeps the previous page and generation when writing fails', async () => {
    const first = await writeReportHtml(rpReport(), dir, { assets, env, now });
    const before = (await readdir(dir)).sort();
    await expect(writeReportHtml(rpReport(), dir, { assets: { ...assets, template: '<html></html>' }, env, now })).rejects.toThrow(/exactly once/);
    expect((await readdir(dir)).sort()).toEqual(before);
    expect(indexOf(await readFile(first.htmlPath, 'utf8')).shardDir).toBe(first.shardDir.split('/').pop());
  });

  it('refuses a template without its markers', () => {
    const index = buildIndex(rpReport(), { gen: '0123456789', env, now });
    expect(() => renderPage(index, { assets: { ...assets, template: '<html></html>' } })).toThrow(/exactly once/);
    expect(() => renderPage(index, { assets: { ...assets, viewer: 'x("</script>")' } })).toThrow(/viewer\.js/);
  });

  it('records symlinks out of artifacts/ and unreadable files as missing, and still writes the page', async () => {
    await symlink(join(dir, 'secret.txt'), join(dir, 'artifacts/a/link.json'));
    await mkdir(join(dir, 'outside'));
    await writeFile(join(dir, 'outside/x.json'), 'must not be read');
    await rm(join(dir, 'artifacts'), { recursive: true });
    await mkdir(join(dir, 'real/a'), { recursive: true });
    await writeFile(join(dir, 'real/a/ok.json'), '{}');
    // The whole artifacts directory is a symlink: nothing below it is read.
    await symlink(join(dir, 'real'), join(dir, 'artifacts'));
    const report = rpReport();
    report.results[0].steps[0].artifacts = ['artifacts/a/ok.json'];
    let { shardDir } = await writeReportHtml(report, dir, { assets, env, now });
    expect((await shardOf(shardDir, 0)).files['artifacts/a/ok.json']).toEqual({ missing: true });

    await rm(join(dir, 'artifacts'));
    await mkdir(join(dir, 'artifacts/a'), { recursive: true });
    await symlink(join(dir, 'secret.txt'), join(dir, 'artifacts/a/link.json'));
    await symlink(join(dir, 'outside'), join(dir, 'artifacts/dir'));
    await writeFile(join(dir, 'artifacts/a/inside.json'), '{"ok":1}');
    await symlink(join(dir, 'artifacts/a/inside.json'), join(dir, 'artifacts/a/inner-link.json'));
    await writeFile(join(dir, 'artifacts/a/locked.json'), '{}');
    await writeFile(join(dir, 'artifacts/a/locked-big.json'), 'x'.repeat(500));
    await chmod(join(dir, 'artifacts/a/locked.json'), 0);
    await chmod(join(dir, 'artifacts/a/locked-big.json'), 0);
    const paths = ['artifacts/a/link.json', 'artifacts/dir/x.json', 'artifacts/a/inner-link.json', 'artifacts/a/locked.json', 'artifacts/a/locked-big.json'];
    report.results[0].steps[0].artifacts = paths;
    ({ shardDir } = await writeReportHtml(report, dir, { assets, env, now, inlineLimit: 100 }));
    const files = (await shardOf(shardDir, 0)).files;
    expect(files['artifacts/a/link.json']).toEqual({ missing: true });
    expect(files['artifacts/dir/x.json']).toEqual({ missing: true });
    expect(files['artifacts/a/inner-link.json']).toEqual({ enc: 'utf8', data: '{"ok":1}' });
    // Root reads files whatever their mode; the check only holds for other users.
    if (process.getuid?.() !== 0) {
      expect(files['artifacts/a/locked.json']).toEqual({ missing: true });
      expect(files['artifacts/a/locked-big.json']).toEqual({ missing: true });
    }
    expect(JSON.stringify(files)).not.toContain('must not be read');
  });
});

describe('pool', () => {
  it('starts nothing after a failure and rethrows it once the tasks in flight have settled', async () => {
    const started: number[] = [];
    let settled = 0;
    const run = pool([0, 1, 2, 3, 4, 5, 6, 7], 3, async (item) => {
      started.push(item);
      if (item === 1) throw new Error('first');
      await new Promise((resolve) => setTimeout(resolve, 20));
      settled++;
      if (item === 2) throw new Error('second');
      return item;
    });
    await expect(run).rejects.toThrow('first');
    expect(started).toEqual([0, 1, 2]);
    expect(settled).toBe(2);
  });

  it('keeps input order', async () => {
    expect(await pool([3, 1, 2], 2, async (n) => {
      await new Promise((resolve) => setTimeout(resolve, n * 5));
      return n * 10;
    })).toEqual([30, 10, 20]);
  });
});
