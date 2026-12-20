// One shard per result: `report-data-<gen>/<i>.js`, a classic script that hands the gzipped JSON of the full record
// and its artifacts to `pcafShard`. Classic scripts load from file:// where fetch does not.
import { open, readFile, realpath, stat, writeFile } from 'node:fs/promises';
import { join, sep } from 'node:path';
import { promisify } from 'node:util';
import { gzip as gzipCallback } from 'node:zlib';
import type { ArtifactMeta, ShardFile, ViewerResult } from './types';

const gzip = promisify(gzipCallback);

/** Artifact paths the viewer may read and link: below `artifacts/`, no `..` segment. */
export const ARTIFACT_PATH = /^artifacts\/[A-Za-z0-9._+\-/]+$/;
export const isArtifactPath = (path: string) => ARTIFACT_PATH.test(path) && !path.split('/').includes('..');

/** Files always inlined as base64: binary formats, even when their bytes happen to be valid UTF-8. */
const BINARY = /\.(cbor|cwt)$/;
/** Files whose head is shown when they are too large to inline. */
const TEXT_LIKE = /\.(json|txt|jwt|sd-jwt|html|xml)$/;
const HEAD_BYTES = 16 * 1024;
const TRUNCATED_HEAD = 4096;

export interface ShardOptions {
  /** Largest artifact inlined, in bytes. */
  inlineLimit: number;
  /** Longest string kept whole in the record. */
  stringLimit: number;
}

export interface ShardContent {
  format: 1;
  gen: string;
  i: number;
  record: unknown;
  files: Record<string, ShardFile>;
}

/** The text of a shard file. */
export async function shardText(content: ShardContent): Promise<string> {
  const packed = await gzip(Buffer.from(JSON.stringify(content)), { level: 6 });
  return `pcafShard(${content.i},"${content.gen}","${packed.toString('base64')}");\n`;
}

/**
 * Every string anywhere in `value` longer than `limit` replaced by a `truncated` marker with its length and first 4096
 * characters; by length only, whatever the field.
 */
export function truncateStrings(value: unknown, limit: number): unknown {
  if (typeof value === 'string') return value.length > limit ? { $type: 'truncated', length: value.length, head: value.slice(0, TRUNCATED_HEAD) } : value;
  if (Array.isArray(value)) return value.map((item) => truncateStrings(item, limit));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) out[key] = truncateStrings(item, limit);
    return out;
  }
  return value;
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const decodeUtf8 = (bytes: Uint8Array): string | undefined => {
  try {
    return utf8.decode(bytes);
  } catch {
    return undefined;
  }
};

/**
 * One artifact for the shard and the index. Paths that fail the whitelist are not read. The file is read only when its
 * real path (symlinks resolved) is a regular file below the run's own `artifacts/` directory, so a symlink in a copied
 * run folder cannot pull in a file from elsewhere. Any error while reading records the file as missing, never fails the
 * shard.
 */
async function readArtifact(runDir: string, path: string, inlineLimit: number): Promise<{ file: ShardFile; meta: ArtifactMeta }> {
  const missing = { file: { missing: true } as const, meta: { path, size: 0, inline: false, missing: true } as const };
  if (!isArtifactPath(path)) return missing;
  try {
    const root = join(await realpath(runDir), 'artifacts') + sep;
    const full = await realpath(join(runDir, path));
    if (!full.startsWith(root)) return missing;
    const info = await stat(full);
    if (!info.isFile()) return missing;
    const size = info.size;
    if (size > inlineLimit) {
      let head: string | undefined;
      if (TEXT_LIKE.test(path)) {
        const handle = await open(full, 'r');
        try {
          const buffer = Buffer.alloc(Math.min(HEAD_BYTES, size));
          const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
          // The cut may split a character; drop the replacement character it leaves at the end.
          head = new TextDecoder().decode(buffer.subarray(0, bytesRead)).replace(/\uFFFD$/, '');
        } finally {
          await handle.close();
        }
      }
      return { file: { size, omitted: true, ...(head !== undefined ? { head } : {}) }, meta: { path, size, inline: false } };
    }
    const bytes = await readFile(full);
    const text = BINARY.test(path) ? undefined : decodeUtf8(bytes);
    const file: ShardFile = text === undefined ? { enc: 'base64', data: bytes.toString('base64') } : { enc: 'utf8', data: text };
    return { file, meta: { path, size: bytes.length, inline: true } };
  } catch {
    return missing;
  }
}

/** Writes the shard of result `i` into `shardDir`; returns the artifacts of its steps for the index and the bytes written. */
export async function writeShard(
  result: ViewerResult,
  i: number,
  gen: string,
  runDir: string,
  shardDir: string,
  options: ShardOptions,
): Promise<{ artifacts: ArtifactMeta[][]; bytes: number }> {
  const files: Record<string, ShardFile> = {};
  const read = new Map<string, ArtifactMeta>();
  const artifacts: ArtifactMeta[][] = [];
  for (const step of result.steps) {
    const metas: ArtifactMeta[] = [];
    for (const path of step.artifacts ?? []) {
      let meta = read.get(path);
      if (!meta) {
        const artifact = await readArtifact(runDir, path, options.inlineLimit);
        files[path] = artifact.file;
        meta = artifact.meta;
        read.set(path, meta);
      }
      metas.push(meta);
    }
    artifacts.push(metas);
  }
  const text = await shardText({ format: 1, gen, i, record: truncateStrings(result, options.stringLimit), files });
  await writeFile(join(shardDir, `${i}.js`), text);
  return { artifacts, bytes: Buffer.byteLength(text) };
}

/**
 * Runs `task` over `items` with at most `limit` in flight; results in input order. After a task fails no new item is
 * started, and the first error is rethrown only once every task in flight has settled, so the caller may clean up
 * behind it.
 */
export async function pool<T, R>(items: T[], limit: number, task: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  let failed = false;
  let firstError: unknown;
  const worker = async () => {
    while (!failed && next < items.length) {
      const index = next++;
      try {
        results[index] = await task(items[index], index);
      } catch (error) {
        if (!failed) firstError = error;
        failed = true;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  if (failed) throw firstError;
  return results;
}
