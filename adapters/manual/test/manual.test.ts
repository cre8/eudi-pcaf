import type { DcqlQuery } from '@eudi-pcaf/core';
import { environment } from './environment';
import { afterEach, describe, expect, it } from 'vitest';
import { attributeRows, releasedAttributesOf } from '../src/attributes';
import { ManualAdapter } from '../src/index';
import { page } from '../src/page';

const adapters: ManualAdapter[] = [];
afterEach(async () => {
  await Promise.all(adapters.splice(0).map((a) => a.tearDown()));
}, 10_000);

/** An adapter past its set-up, and a client that answers like the page. */
async function ready() {
  const adapter = new ManualAdapter({ port: 0, log: () => {} });
  adapters.push(adapter);
  const setUp = adapter.setUp(environment());
  await expect.poll(() => adapter.url).toBeTruthy();
  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    fetch(`${adapter.url}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const state = async () => (await fetch(`${adapter.url}/api/state`)).json();
  const answer = async (body: object) => {
    const response = await post('/api/answer', { promptId: (await state()).promptId, ...body });
    return { status: response.status, body: await response.json() };
  };
  return { adapter, setUp, post, state, answer };
}

const start = (adapter: ManualAdapter) => adapter.startPresentation({ query: 'default_query_pid', flow: 'redirect' });
const LINK = 'openid4vp://?client_id=x509_hash:abc&request_uri=http%3A%2F%2F127.0.0.1%2Fr%2F';

describe('manual adapter', () => {
  it('lists only what the ICS and the selected test cases need, and records the product', async () => {
    const { adapter, setUp, state, answer } = await ready();
    const { prompt } = await state();
    expect(prompt.sections.map((s: { title: string }) => s.title)).toEqual(['Trust list TL-PID', 'Access certificate', 'Registration certificate', 'Queries']);
    expect(prompt.sections.at(-1).fields.map((f: { label: string }) => f.label)).toEqual(['default_query_pid']);
    expect((await answer({ product: ' ' })).status).toBe(400);
    expect((await answer({ product: 'My RP', version: '1.2' })).status).toBe(200);
    await setUp;
    expect(await adapter.describe()).toEqual({ product: 'My RP', version: '1.2', operation: 'manual, results entered by a person' });
  });

  it('takes a wallet link once and refuses what is not one', async () => {
    const { adapter, setUp, answer } = await ready();
    await answer({ product: 'My RP' });
    await setUp;
    const first = start(adapter);
    for (const uri of ['', 'hello', 'https://rp.example/login']) expect((await answer({ uri })).status, uri).toBe(400);
    expect((await answer({ uri: `${LINK}1` })).status).toBe(200);
    expect(await first).toEqual({ transactionId: 'manual-1', invocation: { uri: `${LINK}1` } });
    const second = start(adapter);
    expect((await answer({ uri: `${LINK}1` })).body.error).toMatch(/used before/);
    await answer({ uri: `${LINK}2` });
    expect((await second).transactionId).toBe('manual-2');
    await expect(adapter.startPresentation({ query: 'default_query_pid', flow: 'dc-api' })).rejects.toThrow(/redirects only/);
  });

  it('returns the result the operator enters, without revealing issued values or waiting for a timeout', async () => {
    const { adapter, setUp, state, answer } = await ready();
    await answer({ product: 'My RP' });
    await setUp;
    const started = start(adapter);
    await answer({ uri: `${LINK}1` });
    const { transactionId } = await started;
    const result = adapter.readResult(transactionId);
    expect((await state()).prompt).toMatchObject({ kind: 'result', again: false, attributes: [{ name: 'family_name', type: 'text' }, { name: 'age_in_years', type: 'number' }] });
    expect((await answer({})).status).toBe(400);
    expect((await answer({ outcome: 'success', attributes: [{ name: 'age_in_years', type: 'number', value: 'old' }] })).body.error).toMatch(/not a number/);
    await answer({ outcome: 'success', attributes: [{ name: 'family_name', type: 'text', value: 'Doe' }, { name: 'age_in_years', type: 'number', value: '' }], flags: ['status-unknown', 'other'], note: 'slow' });
    expect(await result).toMatchObject({ outcome: 'success', releasedAttributes: { family_name: 'Doe' }, flags: ['status-unknown'], raw: { source: 'entered by the operator', note: 'slow' } });
    const again = adapter.readResult(transactionId);
    expect((await state()).prompt.again).toBe(true);
    await answer({ outcome: 'failure' });
    expect(await again).not.toHaveProperty('releasedAttributes');
  });

  it('skips one step, and stops the run at every later one', async () => {
    const { adapter, setUp, post, state, answer } = await ready();
    await answer({ product: 'My RP' });
    await setUp;
    const skipped = expect(start(adapter)).rejects.toThrow('the operator skipped the step');
    const { promptId } = await state();
    await answer({ skip: true });
    await skipped;
    const refresh = expect(adapter.refreshTrust()).rejects.toThrow('stopped the run');
    // A second click on the skipped step does not answer the next one.
    expect((await post('/api/answer', { promptId, skip: true })).status).toBe(400);
    await post('/api/stop', {});
    await refresh;
    await expect(start(adapter)).rejects.toThrow('stopped the run');
  });

  it('answers only its own page', async () => {
    const { adapter, setUp, post, answer } = await ready();
    expect((await post('/api/stop', {}, { origin: 'https://evil.example' })).status).toBe(403);
    expect((await post('/api/stop', {}, { 'content-type': 'text/plain' })).status).toBe(415);
    expect((await fetch(`${adapter.url}/`)).headers.get('content-security-policy')).toContain("default-src 'none'");
    await answer({ product: 'My RP' });
    await setUp;
  });

  it('serves a page whose script parses', () => {
    const script = /<script>([\s\S]*)<\/script>/.exec(page)![1];
    expect(() => new Function(script)).not.toThrow();
  });
});

describe('attributes', () => {
  it('suggests a type per requested claim', () => {
    const query: DcqlQuery = {
      credentials: [{
        id: 'pid',
        format: 'dc+sd-jwt',
        claims: [{ path: ['age_equal_or_over', '18'] }, { path: ['nationalities', 0] }, { path: ['nationalities', null] }, { path: ['address', 'postal_code'] }, { path: ['place_of_birth'] }],
      }],
    };
    expect(attributeRows(query)).toEqual([
      { name: 'age_equal_or_over.18', type: 'yes/no' },
      { name: 'nationalities.0', type: 'text' },
      { name: 'nationalities', type: 'json' },
      { name: 'address.postal_code', type: 'text' },
      { name: 'place_of_birth', type: 'json' },
    ]);
  });

  it('keeps digits of a text as text and reads the other types', () => {
    expect(releasedAttributesOf([
      { name: 'postal_code', type: 'text', value: '01067' },
      { name: 'over', type: 'yes/no', value: 'No' },
      { name: 'nationalities', type: 'json', value: '["DE"]' },
      { name: 'empty', type: 'text', value: ' ' },
    ])).toEqual({ postal_code: '01067', over: false, nationalities: ['DE'] });
    expect(() => releasedAttributesOf([{ name: 'a', type: 'json', value: 'DE' }])).toThrow(/not valid JSON/);
  });
});
