import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

// The viewer renders untrusted report data (SUT answers, artifact content) with DOM APIs only; no HTML parsing sinks.
const dir = new URL('../assets/', import.meta.url);
const SINKS = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|new Function|\beval\(/;

describe('assets', () => {
  const scripts = readdirSync(dir).filter((f) => f.endsWith('.js'));
  it.each(scripts.length ? scripts : ['(none yet)'])('%s uses no HTML sink', (name) => {
    if (name === '(none yet)') return;
    const lines = readFileSync(new URL(name, dir), 'utf8').split('\n');
    const hits = lines.map((line, n) => (SINKS.test(line) ? `${name}:${n + 1}: ${line.trim()}` : undefined)).filter(Boolean);
    expect(hits).toEqual([]);
  });
});
