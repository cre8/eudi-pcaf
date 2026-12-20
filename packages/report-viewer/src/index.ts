// report.html next to report.json: a self-contained triage viewer of a run (RP or issuer suite) that opens from
// file://. The index is inline; the full record and the artifacts of each result are in `report-data-<gen>/<i>.js`.
import { randomBytes } from 'node:crypto';
import { mkdir, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { buildIndex } from './index-data';
import { defaultAssets, type PageAssets, renderPage } from './page';
import { pool, writeShard } from './shards';
import type { ViewerRunReport } from './types';

export { buildIndex, failingChecks, findingUrl } from './index-data';
export { defaultAssets, indexJson, renderPage, type PageAssets } from './page';
export { ARTIFACT_PATH, isArtifactPath, shardText, truncateStrings, type ShardContent } from './shards';
export { PCAF_SITE, testCaseUrl } from './site';
export { faultIds, faultSummary } from './faults';
export type * from './types';

export interface WriteReportHtmlOptions {
  /** Largest artifact inlined in a shard, in bytes; default 64 KiB. */
  inlineLimit?: number;
  /** Longest string of a record kept whole in a shard; default 65536 characters. */
  stringLimit?: number;
  /** For the CI link (`GITHUB_SERVER_URL`, `GITHUB_REPOSITORY`, `GITHUB_RUN_ID`); default `process.env`. */
  env?: NodeJS.ProcessEnv;
  now?: Date;
  /** The page assets; default the files of packages/report-viewer/assets. */
  assets?: PageAssets;
}

const SHARDS_IN_FLIGHT = 4;

/**
 * Writes `<runDir>/report.html` and its shard directory. Readers never see a page without its shards: the shards of a
 * new generation are written first, then the page is renamed into place, then the other generations are removed.
 */
export async function writeReportHtml(
  report: ViewerRunReport,
  runDir: string,
  options: WriteReportHtmlOptions = {},
): Promise<{ htmlPath: string; shardDir: string; shards: number; bytes: number }> {
  // Read before any shard is written, so missing assets fail without leaving a shard directory behind.
  const assets = options.assets ?? defaultAssets();
  const gen = randomBytes(5).toString('hex');
  const shardName = `report-data-${gen}`;
  const shardDir = join(runDir, shardName);
  const htmlPath = join(runDir, 'report.html');
  const tmp = `${htmlPath}.tmp`;
  let written: Awaited<ReturnType<typeof writeShard>>[];
  let html: string;
  try {
    await mkdir(shardDir, { recursive: true });
    const shardOptions = { inlineLimit: options.inlineLimit ?? 65536, stringLimit: options.stringLimit ?? 65536 };
    written = await pool(report.results, SHARDS_IN_FLIGHT, (result, i) => writeShard(result, i, gen, runDir, shardDir, shardOptions));
    const index = buildIndex(report, { gen, artifacts: written.map((w) => w.artifacts), env: options.env, now: options.now });
    html = renderPage(index, { assets });
    await writeFile(tmp, html);
    await rename(tmp, htmlPath);
  } catch (error) {
    // The previous report.html, if any, still points at its own generation, which stays.
    await rm(shardDir, { recursive: true, force: true });
    await rm(tmp, { force: true });
    throw error;
  }
  for (const entry of await readdir(runDir)) {
    if ((entry.startsWith('report-data-') && entry !== shardName) || entry === 'report.html.tmp') await rm(join(runDir, entry), { recursive: true, force: true });
  }
  const bytes = Buffer.byteLength(html) + written.reduce((sum, w) => sum + w.bytes, 0);
  return { htmlPath, shardDir, shards: written.length, bytes };
}
