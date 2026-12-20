// report.html: the template with the stylesheet, the index and the scripts filled in. Everything is inline, so the page
// opens from file:// with no server; only the shards are separate files.
import { readFileSync } from 'node:fs';
import type { ViewerIndex } from './types';

export interface PageAssets {
  /** A complete HTML document with the three markers below, each once. */
  template: string;
  css: string;
  /** `assets/decode.js`: assigns `globalThis.PcafDecode`. */
  decode: string;
  /** `assets/viewer.js`: the viewer, exposes `window.pcafShard`. */
  viewer: string;
}

const STYLE_MARKER = '/*PCAF-STYLE*/';
const INDEX_MARKER = '<script id="pcaf-index" type="application/json">{}</script>';
const SCRIPT_MARKER = '/*PCAF-SCRIPT*/';

const asset = (name: string) => readFileSync(new URL(`../assets/${name}`, import.meta.url), 'utf8');

/** The assets of packages/report-viewer/assets, read on each call (they are small). */
export const defaultAssets = (): PageAssets => ({
  template: asset('template.html'),
  css: asset('viewer.css'),
  decode: asset('decode.js'),
  viewer: asset('viewer.js'),
});

/**
 * The index as the content of a `<script type="application/json">`: JSON with `<` escaped, so no `</script>` or
 * `<!--` in the data ends or changes the element, and U+2028 / U+2029 escaped for older parsers.
 */
export const indexJson = (index: ViewerIndex): string =>
  JSON.stringify(index).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

export function renderPage(index: ViewerIndex, options: { assets?: PageAssets } = {}): string {
  const assets = options.assets ?? defaultAssets();
  // Inline content cannot be escaped inside <style> and <script>; refuse what would end the element early.
  if (/<\/style/i.test(assets.css)) throw new Error('viewer.css contains </style');
  for (const [name, text] of [['decode.js', assets.decode], ['viewer.js', assets.viewer]] as const) {
    if (/<\/script|<!--/i.test(text)) throw new Error(`${name} contains </script or <!--`);
  }
  const fills: [string, string][] = [
    [STYLE_MARKER, assets.css],
    [INDEX_MARKER, INDEX_MARKER.replace('{}', () => indexJson(index))],
    [SCRIPT_MARKER, `${assets.decode}\n${assets.viewer}`],
  ];
  // Positions in the template only, so a marker that happens to occur in filled-in content stays as it is.
  const at = fills.map(([marker, content]) => {
    const first = assets.template.indexOf(marker);
    if (first < 0 || assets.template.indexOf(marker, first + 1) >= 0) throw new Error(`template.html must contain ${marker} exactly once`);
    return { start: first, end: first + marker.length, content };
  });
  at.sort((a, b) => a.start - b.start);
  let html = '';
  let from = 0;
  for (const { start, end, content } of at) {
    html += assets.template.slice(from, start) + content;
    from = end;
  }
  return html + assets.template.slice(from);
}
