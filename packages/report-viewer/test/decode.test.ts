// The browser decoders of the report viewer (assets/decode.js), loaded with node:vm as the page loads them, against
// the material forge builds and forge's own decoders: CBOR (cborg), JWS, SD-JWT digests, Token Status List and mdoc.
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import vm from 'node:vm';
import {
  applyCredentialFault,
  decodeEmbedded,
  embedded,
  base64url,
  buildIdentifierListCwt,
  buildStatusListTokenCwt,
  buildStatusListTokenJwt,
  createSelfSignedSigner,
  decodeCbor as forgeDecodeCbor,
  decodeJws as forgeDecodeJws,
  disclosureDigest,
  encodeCbor,
  generateEcKeyPair,
  issuePidMdoc,
  issuePidSdJwtVc,
  presentMdoc,
  presentSdJwtVc,
  Tagged,
} from '@eudi-pcaf/forge';
import { beforeAll, describe, expect, it } from 'vitest';

type Tree = unknown;
interface View {
  kind: string;
  summary?: [string, string][];
  sections: { label: string; value: Tree; note?: string }[];
  warnings: string[];
}
interface Decode {
  base64ToBytes(s: string): Uint8Array | null;
  base64urlToBytes(s: string): Uint8Array | null;
  bytesToHex(bytes: Uint8Array, max?: number): string;
  utf8(bytes: Uint8Array): string | null;
  gunzip(bytes: Uint8Array): Promise<Uint8Array>;
  inflate(bytes: Uint8Array): Promise<Uint8Array>;
  decodeCbor(bytes: Uint8Array): Tree;
  decodeJws(text: string): Record<string, unknown>;
  decodeSdJwt(text: string): Promise<{
    issuerJwt: Record<string, unknown>;
    disclosures: { encoded: string; salt: unknown; name: unknown; value: unknown; digest: string | null; referencedAt: string | null; duplicate: boolean }[];
    kbJwt: { header: unknown; payload: Record<string, unknown> } | null;
    sdHash?: { expected: unknown; computed: string | null; match: boolean };
    claims: unknown;
    warnings: string[];
    error?: string;
  }>;
  statusList(
    token: string | Uint8Array,
    kind: 'jwt' | 'cwt',
  ): Promise<{ bits: number; length: number; histogram: Record<string, number>; valueAt(idx: number): number | undefined; error?: string }>;
  looksLikeJws(s: string): boolean;
  looksLikeSdJwt(s: string): boolean;
  decodeArtifact(name: string, bytes: Uint8Array | undefined, ctx: { stepFiles: Record<string, Uint8Array | undefined>; runStartedAt?: string }): Promise<View>;
}

const SOURCE = readFileSync(new URL('../assets/decode.js', import.meta.url), 'utf8');

function load(globals: Record<string, unknown> = {}) {
  const context = vm.createContext({
    atob,
    btoa,
    TextDecoder,
    TextEncoder,
    crypto: globalThis.crypto,
    DecompressionStream,
    Blob,
    Response,
    URL,
    ...globals,
  });
  vm.runInContext(SOURCE, context, { filename: 'decode.js' });
  return { context, D: (context as { PcafDecode: Decode }).PcafDecode };
}

/** Plain JSON copy, so that values made in the vm realm compare with values of this realm. */
const plain = <T>(value: T): T => JSON.parse(JSON.stringify(value));

const hex = (bytes: Uint8Array, max = bytes.length) => Buffer.from(bytes.subarray(0, max)).toString('hex');
const fromHex = (h: string) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));

/** What cborg decodes, in the viewer's tree form: the reference the CBOR decoder of decode.js is compared with. */
function cborgTree(value: unknown): unknown {
  if (value instanceof Uint8Array) return { $type: 'bytes', length: value.length, hex: hex(value, 64) };
  if (typeof value === 'bigint') return { $type: 'bigint', value: value.toString() };
  if (value === undefined) return { $type: 'undefined' };
  if (typeof value === 'number' && !Number.isFinite(value)) return { $type: 'float', value: String(value) };
  if (Array.isArray(value)) return value.map(cborgTree);
  if (value instanceof Tagged) {
    if (value.tag === 24 && value.value instanceof Uint8Array) return { $type: 'embedded', value: cborgTree(forgeDecodeCbor(value.value)) };
    return { $type: 'tag', tag: value.tag, value: cborgTree(value.value) };
  }
  if (value instanceof Map) {
    const keys = [...value.keys()];
    if (keys.every((k) => typeof k === 'string' && k !== '$type')) return Object.fromEntries([...value].map(([k, v]) => [k, cborgTree(v)]));
    return { $type: 'map', entries: [...value].map(([k, v]) => [cborgTree(k), cborgTree(v)]), duplicates: [] };
  }
  return value;
}

const section = (view: View, label: string) => view.sections.find((s) => s.label === label)?.value as never;
const row = (view: View, label: string) => view.summary?.find(([l]) => l === label)?.[1];
const hasErrorSection = (view: View) => view.sections.some((s) => s.label === 'Error');

let D: Decode;
let signer: Awaited<ReturnType<typeof createSelfSignedSigner>>;
let holder: Awaited<ReturnType<typeof generateEcKeyPair>>;
const now = new Date('2026-12-20T08:00:00Z');

beforeAll(async () => {
  D = load().D;
  signer = await createSelfSignedSigner('Report viewer test', 'decode signer', now);
  holder = await generateEcKeyPair();
});

describe('the script', () => {
  it('assigns exactly one global, PcafDecode, and has no import, export or DOM access', () => {
    const { context } = load();
    expect(Object.keys(context).filter((k) => !['atob', 'btoa', 'TextDecoder', 'TextEncoder', 'crypto', 'DecompressionStream', 'Blob', 'Response', 'URL'].includes(k))).toEqual([
      'PcafDecode',
    ]);
    expect(SOURCE).not.toMatch(/^\s*(import|export)\s/m);
    expect(SOURCE).not.toMatch(/\bdocument\.|\bwindow\./);
  });
});

describe('bytes and text', () => {
  it('base64, base64url, hex, UTF-8', async () => {
    const bytes = new Uint8Array(randomBytes(301));
    expect(hex(D.base64ToBytes(Buffer.from(bytes).toString('base64'))!)).toBe(hex(bytes));
    expect(hex(D.base64urlToBytes(Buffer.from(bytes).toString('base64url'))!)).toBe(hex(bytes));
    expect(D.base64ToBytes('not base64!')).toBeNull();
    expect(D.bytesToHex(bytes, 4)).toBe(hex(bytes, 4));
    expect(D.utf8(new TextEncoder().encode('Grüße'))).toBe('Grüße');
    expect(D.utf8(new Uint8Array([0xc3, 0x28]))).toBeNull();
    const { gzipSync, deflateSync } = await import('node:zlib');
    expect(hex(await D.gunzip(new Uint8Array(gzipSync(bytes))))).toBe(hex(bytes));
    expect(hex(await D.inflate(new Uint8Array(deflateSync(bytes))))).toBe(hex(bytes));
    await expect(D.inflate(new Uint8Array([1, 2, 3]))).rejects.toBeDefined();
  });
});

describe('CBOR', () => {
  it('decodes what forge encodes as cborg decodes it', () => {
    const value = new Map<unknown, unknown>([
      ['uint', 23],
      ['uint64', 2n ** 64n - 1n],
      ['neg', -500],
      ['negbig', -(2n ** 64n)],
      ['float', 1.5],
      ['double', 0.1],
      ['inf', -Infinity],
      ['nan', NaN],
      ['text', 'Grüße'],
      ['bytes', new Uint8Array(randomBytes(100))],
      ['array', [true, false, null, undefined, [1, [2]]]],
      ['tdate', new Tagged(0, '2026-12-20T08:00:00Z')],
      ['epoch', new Tagged(1, 1797755854)],
      ['fullDate', new Tagged(1004, '1964-08-12')],
      ['embedded', new Tagged(24, encodeCbor(new Map([['a', 1]])))],
      ['$type', 'not a marker'],
      [1, 'integer key'],
      [new Uint8Array([1, 2]), 'bytes key'],
    ]);
    const bytes = encodeCbor(value);
    expect(plain(D.decodeCbor(bytes))).toEqual(cborgTree(forgeDecodeCbor(bytes)));
  });

  it('decodes indefinite lengths, half floats, simple values and undefined', () => {
    // [_ h'0102' h'03'] as indefinite bytes, (_ "ab" "c"), [_ 1, 2], {_ "a": 1}, half floats 1.0, Infinity, NaN, -0, 2^-24, simple(16), undefined
    const bytes = fromHex(`8b 5f 42 0102 41 03 ff 7f 62 6162 61 63 ff 9f 01 02 ff bf 61 61 01 ff
      f9 3c00 f9 7c00 f9 7e00 f9 8000 f9 0001 f0 f7`);
    expect(plain(D.decodeCbor(bytes))).toEqual([
      { $type: 'bytes', length: 3, hex: '010203' },
      'abc',
      [1, 2],
      { a: 1 },
      1,
      { $type: 'float', value: 'Infinity' },
      { $type: 'float', value: 'NaN' },
      0,
      2 ** -24,
      { $type: 'simple', value: 16 },
      { $type: 'undefined' },
    ]);
    // cborg decodes indefinite-length arrays and maps (not strings)
    const indefinite = fromHex('9f 9f 01 02 ff bf 61 61 01 61 62 9f ff ff ff');
    expect(plain(D.decodeCbor(indefinite))).toEqual(cborgTree(forgeDecodeCbor(indefinite)));
  });

  it('shows a map with a duplicate key as entries and marks the duplicate', () => {
    // {1: -7, 1: -35, 4: h'01'}: the duplicate protected header label of mdoc.issuer-auth-duplicate-label
    const tree = plain(D.decodeCbor(fromHex('a3 01 26 01 38 22 04 41 01')));
    expect(tree).toEqual({
      $type: 'map',
      entries: [
        [1, -7],
        [1, -35],
        [4, { $type: 'bytes', length: 1, hex: '01' }],
      ],
      duplicates: [1],
    });
    expect(plain(D.decodeCbor(fromHex('a2 61 61 01 61 61 02')))).toMatchObject({ $type: 'map', duplicates: [1] });
  });

  it('decodes tag 24 content and keeps it when it is not CBOR', () => {
    expect(plain(D.decodeCbor(fromHex('d8 18 43 a1 01 02')))).toEqual({ $type: 'embedded', value: { $type: 'map', entries: [[1, 2]], duplicates: [] } });
    expect(plain(D.decodeCbor(fromHex('d8 18 41 ff')))).toMatchObject({ $type: 'embedded', value: { $type: 'error' } });
  });

  it('returns errors with an offset and a partial result, never throws', () => {
    expect(plain(D.decodeCbor(fromHex('83 01 02 19 01')))).toMatchObject({ $type: 'error', offset: 3, partial: [1, 2] });
    expect((D.decodeCbor(fromHex('83 01 02 19 01')) as { message: string }).message).toMatch(/at byte offset 3$/);
    expect(plain(D.decodeCbor(fromHex('83 01 02')))).toMatchObject({ $type: 'error', offset: 0, message: expect.stringMatching(/array of 3 items/) });
    expect(plain(D.decodeCbor(fromHex('01 02')))).toMatchObject({ $type: 'error', offset: 1, partial: 1 });
    expect(plain(D.decodeCbor(fromHex('62 c3 28')))).toMatchObject({ $type: 'error', message: expect.stringMatching(/UTF-8/) });
    expect(plain(D.decodeCbor(fromHex('1c')))).toMatchObject({ $type: 'error', message: expect.stringMatching(/reserved/) });
    expect(plain(D.decodeCbor(fromHex('ff')))).toMatchObject({ $type: 'error' });
    expect(plain(D.decodeCbor(fromHex('5b ffffffffffffffff')))).toMatchObject({ $type: 'error' });
    expect(plain(D.decodeCbor(fromHex('9b 00000000ffffffff')))).toMatchObject({ $type: 'error' });
    expect(plain(D.decodeCbor(new Uint8Array(100_000).fill(0x81)))).toMatchObject({ $type: 'error', message: expect.stringMatching(/nesting/) });
    expect(plain(D.decodeCbor(new Uint8Array(0)))).toMatchObject({ $type: 'error', offset: 0 });
    for (let i = 0; i < 2000; i++) expect(() => JSON.stringify(D.decodeCbor(new Uint8Array(randomBytes(1 + (i % 40)))))).not.toThrow();
  });
});

describe('JWS', () => {
  it('decodes a Status List Token JWT as forge does', async () => {
    const jwt = await buildStatusListTokenJwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/1', statuses: [0, 1], now });
    const forge = forgeDecodeJws(jwt);
    const decoded = plain(D.decodeJws(jwt));
    expect(decoded.header).toEqual(forge.header);
    expect(decoded.payload).toEqual(forge.payload);
    expect(decoded.signatureLength).toBe(64);
    expect(D.looksLikeJws(jwt)).toBe(true);
    expect(D.looksLikeSdJwt(jwt)).toBe(false);
  });

  it('reports a JWE by its header and malformed input as an error', () => {
    const header = base64url.encode(JSON.stringify({ alg: 'ECDH-ES', enc: 'A128GCM' }));
    expect(plain(D.decodeJws(`${header}.x.y.z.w`))).toEqual({ jwe: true, header: { alg: 'ECDH-ES', enc: 'A128GCM' } });
    expect(D.decodeJws('a.b')).toHaveProperty('error');
    expect(D.decodeJws('!!.b.c')).toHaveProperty('error');
    expect(D.decodeJws(`${base64url.encode('{x')}.e30.`)).toHaveProperty('error');
    expect(plain(D.decodeJws(`${header}.${base64url.encode('plain text')}.`))).toMatchObject({ payload: 'plain text', signatureLength: 0 });
  });
});

describe('SD-JWT', () => {
  const frame = {
    _sd: ['family_name', 'given_name', 'birthdate', 'place_of_birth', 'nationalities'],
    place_of_birth: { _sd: ['locality', 'country'] },
    nationalities: { _sd: [0] },
  };
  const issue = () =>
    issuePidSdJwtVc({
      signer,
      issuer: 'https://pp-a.rp-test',
      holderPublicJwk: holder.publicJwk,
      status: { uri: 'https://status.rp-test/1', idx: 5 },
      now,
      disclosureFrame: frame,
    });

  it('references every disclosure of a valid credential, with forge digests, and rebuilds the claims', async () => {
    const issued = await issue();
    const sd = plain(await D.decodeSdJwt(issued.compact));
    const encoded = issued.compact.split('~').slice(1).filter(Boolean);
    expect(sd.disclosures).toHaveLength(encoded.length);
    expect(sd.disclosures.map((d) => d.digest)).toEqual(encoded.map((d) => disclosureDigest(d)));
    expect(sd.disclosures.every((d) => d.referencedAt !== null && !d.duplicate)).toBe(true);
    expect(sd.disclosures.find((d) => d.name === 'family_name')?.referencedAt).toMatch(/^\$\._sd\[\d+\]$/);
    expect(sd.disclosures.find((d) => d.name === 'locality')?.referencedAt).toMatch(/^\$\.place_of_birth\._sd\[\d+\]$/);
    expect(sd.disclosures.find((d) => d.name === null)?.referencedAt).toBe('$.nationalities[0]');
    expect(sd.claims).toEqual(issued.claims);
    expect(sd.kbJwt).toBeNull();
    expect(sd.warnings).toEqual([]);
  });

  it('checks the sd_hash of a presentation', async () => {
    const issued = await issue();
    const presented = await presentSdJwtVc(issued.compact, { holderPrivateKey: holder.privateKey, disclose: ['family_name'], audience: 'x509_hash:rp', nonce: 'n-1', now });
    const sd = await D.decodeSdJwt(presented);
    expect(sd.kbJwt?.payload).toMatchObject({ aud: 'x509_hash:rp', nonce: 'n-1' });
    expect(sd.sdHash).toMatchObject({ match: true });
    const swapped = presented.replace(/~[^~]*$/, (kb) => kb.replace(/\.[^.]*\./, `.${base64url.encode(JSON.stringify({ sd_hash: 'x' }))}.`));
    expect((await D.decodeSdJwt(swapped)).sdHash).toMatchObject({ match: false, expected: 'x' });
  });

  it('flags a foreign disclosure as unreferenced and a repeated one as duplicate', async () => {
    const issued = await issue();
    const ctx = { signer, now, skewSeconds: 60 };
    const foreign = plain(await D.decodeSdJwt(await applyCredentialFault('credential.disclosure-foreign', issued.compact, ctx)));
    const unreferenced = foreign.disclosures.filter((d) => d.referencedAt === null);
    expect(unreferenced.map((d) => [d.name, d.value])).toEqual([['family_name', 'Musterfrau']]);
    expect(foreign.warnings.join('\n')).toMatch(/family_name\) is not referenced/);
    expect((foreign.claims as Record<string, unknown>).family_name).toBe('Mustermann');

    const duplicate = plain(await D.decodeSdJwt(await applyCredentialFault('credential.disclosure-duplicate', issued.compact, ctx)));
    expect(duplicate.disclosures.filter((d) => d.duplicate)).toHaveLength(1);
    expect(duplicate.warnings.join('\n')).toMatch(/duplicate/);
  });

  it('turns malformed input into errors and warnings', async () => {
    expect(await D.decodeSdJwt('nonsense~')).toHaveProperty('error');
    const issued = await issue();
    const broken = plain(await D.decodeSdJwt(`${issued.compact}!!!~`));
    expect(broken.disclosures.some((d) => 'error' in d)).toBe(true);
    const noCrypto = load({ crypto: {} }).D;
    const withoutDigests = plain(await noCrypto.decodeSdJwt(issued.compact));
    expect(withoutDigests.disclosures.every((d) => d.digest === null)).toBe(true);
    expect(withoutDigests.warnings.join('\n')).toMatch(/crypto\.subtle/);
  });
});

describe('Token Status List', () => {
  const statuses = Array.from({ length: 2048 }, (_, i) => (i * 7919) % 4);
  const expectedHistogram = statuses.reduce<Record<string, number>>((h, v) => ((h[v] = (h[v] ?? 0) + 1), h), {});

  it('reads every value of a JWT and a CWT token as issued', async () => {
    const options = { signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/2', statuses, bits: 2 as const, now };
    const jwt = await D.statusList(await buildStatusListTokenJwt(options), 'jwt');
    const cwt = await D.statusList(await buildStatusListTokenCwt(options), 'cwt');
    for (const list of [jwt, cwt]) {
      expect(list.error).toBeUndefined();
      expect(list.bits).toBe(2);
      expect(list.length).toBe(2048);
      expect(plain(list.histogram)).toEqual(expectedHistogram);
      expect(statuses.map((_, i) => list.valueAt(i))).toEqual(statuses);
      expect(list.valueAt(2048)).toBeUndefined();
    }
  });

  it('returns an error for a token without a list or with a broken one', async () => {
    expect(await D.statusList('a.b.c', 'jwt')).toHaveProperty('error');
    expect(await D.statusList(new Uint8Array([0xa0]), 'cwt')).toHaveProperty('error');
    expect((await D.statusList(JSON.stringify({ bits: 3, lst: 'eNpjYBhYAAAAgAAB' }), 'jwt')).error).toMatch(/bits 3/);
    expect((await D.statusList(JSON.stringify({ bits: 1, lst: 'AAAA' }), 'jwt')).error).toMatch(/ZLIB/);
    expect((await D.statusList(JSON.stringify({ bits: 1, lst: 'eNpjYBhYAAAAgAAB' }), 'jwt')).length).toBe(1024);
  });

  it('shows the status of the step credential in the status list view', async () => {
    const statusesWithRevoked = Array.from({ length: 1024 }, (_, i) => (i === 5 ? 1 : 0));
    const token = await buildStatusListTokenJwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/1', statuses: statusesWithRevoked, now });
    const issued = await issuePidSdJwtVc({ signer, issuer: 'https://pp-a.rp-test', holderPublicJwk: holder.publicJwk, status: { uri: 'https://status.rp-test/1', idx: 5 }, now });
    const enc = (s: string) => new TextEncoder().encode(s);
    const view = await D.decodeArtifact('status-list.jwt', enc(token), {
      stepFiles: { 'status-list.jwt': enc(token), 'credential.sd-jwt': enc(issued.compact) },
      runStartedAt: '2026-12-20T09:00:00Z',
    });
    expect(view.kind).toBe('status-list');
    expect(row(view, 'value at idx 5')).toMatch(/^0x01 \(INVALID\)/);
    expect(row(view, 'statuses')).toBe('0x00 (VALID): 1023, 0x01 (INVALID): 1');
    expect(row(view, 'iat')).toBe('2026-12-20T08:00:00Z (1.0 h before the run)');
    // an alongside list reads the alongside credential
    const alongside = await D.decodeArtifact('alongside-1.status-list.valid.jwt', enc(token), {
      stepFiles: { 'alongside-1.credential.sd-jwt': enc(issued.compact), 'credential.sd-jwt': undefined },
    });
    expect(row(alongside, 'value at idx 5')).toMatch(/^0x01/);
  });
});

describe('mdoc', () => {
  const issue = () => issuePidMdoc({ signer, holderPublicJwk: holder.publicJwk, status: { statusList: { uri: 'https://status.rp-test/3', idx: 7 } }, now });

  it('decodes an IssuerSigned as cborg does and recomputes every digest', async () => {
    const issued = await issue();
    expect(plain(D.decodeCbor(issued.issuerSigned))).toEqual(cborgTree(forgeDecodeCbor(issued.issuerSigned)));
    const view = await D.decodeArtifact('credential.issuer-signed.cbor', issued.issuerSigned, { stepFiles: {}, runStartedAt: now.toISOString() });
    expect(view.kind).toBe('mdoc');
    expect(view.warnings).toEqual([]);
    expect(row(view, 'docType')).toBe('eu.europa.ec.eudi.pid.1');
    expect(row(view, 'elements')).toBe('8, all digests match the MSO');
    expect(row(view, 'status')).toBe('status_list idx 7 in https://status.rp-test/3');
    expect(row(view, 'validFrom')).toMatch(/before the run\)$/);
    const elements = section(view, 'Elements') as { element: string; value: unknown; digest: string }[];
    expect(elements.map((e) => e.element)).toEqual(Object.keys(issued.claims['eu.europa.ec.eudi.pid.1']));
    expect(elements.find((e) => e.element === 'birth_date')?.value).toEqual({ $type: 'tag', tag: 1004, value: '1964-08-12' });
    expect(section(view, 'MSO')).toMatchObject({ docType: 'eu.europa.ec.eudi.pid.1', digestAlgorithm: 'SHA-256' });
  });

  it('decodes a DeviceResponse', async () => {
    const issued = await issue();
    const deviceResponse = await presentMdoc(issued.issuerSigned, {
      holderPrivateKey: holder.privateKey,
      handover: { flow: 'redirect', clientId: 'x509_hash:rp', responseUri: 'https://rp.rp-test/response' },
      nonce: 'n-2',
      jwkThumbprint: null,
      elements: { 'eu.europa.ec.eudi.pid.1': ['family_name', 'birth_date'] },
    });
    expect(plain(D.decodeCbor(deviceResponse))).toEqual(cborgTree(forgeDecodeCbor(deviceResponse)));
    const view = await D.decodeArtifact('presentation.device-response.cbor', deviceResponse, { stepFiles: {} });
    expect(view.kind).toBe('mdoc');
    expect(row(view, 'structure')).toBe('DeviceResponse');
    expect(row(view, 'documents')).toBe('1');
    expect(row(view, 'elements')).toBe('2, all digests match the MSO');
    expect(section(view, 'deviceSigned')).toBeDefined();
  });

  it('flags a changed element value and a duplicate header label', async () => {
    const issued = await issue();
    // mdoc.element-value-changed: one IssuerSignedItem re-encoded with another value, the MSO left as signed
    const issuerSigned = forgeDecodeCbor<Map<string, unknown>>(issued.issuerSigned);
    const items = (issuerSigned.get('nameSpaces') as Map<string, Tagged[]>).get('eu.europa.ec.eudi.pid.1')!;
    const item = decodeEmbedded<Map<string, unknown>>(items[0]);
    item.set('elementValue', 'Musterfrau');
    items[0] = embedded(item);
    const changed = await D.decodeArtifact('credential.issuer-signed.cbor', encodeCbor(issuerSigned), { stepFiles: {} });
    const rows = section(changed, 'Elements') as { element: string; value: unknown; digest: string }[];
    expect(rows.filter((e) => e.digest !== 'match')).toEqual([expect.objectContaining({ value: 'Musterfrau', digest: 'MISMATCH' })]);
    expect(changed.warnings.join('\n')).toMatch(/1 element digest does not match/);
    // mdoc.issuer-auth-duplicate-label: the protected header {1: -7, 1: -7}
    const issuerAuth = issuerSigned.get('issuerAuth');
    ((issuerAuth instanceof Tagged ? issuerAuth.value : issuerAuth) as unknown[])[0] = fromHex('a2 01 26 01 26');
    const duplicate = await D.decodeArtifact('credential.issuer-signed.cbor', encodeCbor(issuerSigned), { stepFiles: {} });
    expect(section(duplicate, 'issuerAuth protected header')).toEqual({ $type: 'map', entries: [[1, -7], [1, -7]], duplicates: [1] });
  });
});

describe('CWT artifacts', () => {
  it('decodes a Status List Token CWT with claims, times and the mdoc status', async () => {
    const statuses = Array.from({ length: 1024 }, (_, i) => (i === 7 ? 2 : 0));
    const token = await buildStatusListTokenCwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/3', statuses, bits: 2, now });
    const mdoc = await issuePidMdoc({ signer, holderPublicJwk: holder.publicJwk, status: { statusList: { uri: 'https://status.rp-test/3', idx: 7 } }, now });
    const view = await D.decodeArtifact('status-list.cwt', token, { stepFiles: { 'credential.issuer-signed.cbor': mdoc.issuerSigned } });
    expect(view.kind).toBe('status-list');
    expect(row(view, 'typ')).toBe('application/statuslist+cwt');
    expect(row(view, 'iss')).toBe('https://pp-a.rp-test');
    expect(row(view, 'iat')).toBe('2026-12-20T08:00:00Z');
    expect(row(view, 'ttl')).toBe('300 s');
    expect(row(view, 'value at idx 7')).toMatch(/^0x02 \(SUSPENDED\)/);
    expect(section(view, 'Claims')).toMatchObject({ 'iss (1)': 'https://pp-a.rp-test', 'sub (2)': 'https://status.rp-test/3' });
    expect(hasErrorSection(view)).toBe(false);
  });

  it('decodes an identifier list and finds the credential identifier', async () => {
    const id = new Uint8Array(randomBytes(16));
    const token = await buildIdentifierListCwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/4', identifiers: [id, new Uint8Array(randomBytes(16))], now });
    expect(plain(D.decodeCbor(token))).toEqual(cborgTree(forgeDecodeCbor(token)));
    const mdoc = await issuePidMdoc({ signer, holderPublicJwk: holder.publicJwk, status: { identifierList: { uri: 'https://status.rp-test/4', id } }, now });
    const view = await D.decodeArtifact('identifier-list.cwt', token, { stepFiles: { 'credential.issuer-signed.cbor': mdoc.issuerSigned } });
    expect(row(view, 'identifiers')).toBe('2');
    expect(row(view, `id ${hex(id)}`)).toMatch(/^listed/);
    expect(JSON.stringify(section(view, 'Claims'))).toContain(hex(id));
  });
});

describe('decodeArtifact routing', () => {
  const enc = (s: string) => new TextEncoder().encode(s);

  it('decodes invocation.txt as a URL with its query parameters', async () => {
    const view = await D.decodeArtifact('invocation.txt', enc('openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Frp.example%2Freq%2F1\n'), { stepFiles: {} });
    expect(view.kind).toBe('url');
    expect(row(view, 'scheme')).toBe('openid4vp');
    expect(section(view, 'Query parameters')).toEqual({ client_id: 'x509_hash:abc', request_uri: 'https://rp.example/req/1' });
  });

  it('detects the format of an issuer credential-<n>.txt', async () => {
    const sdJwt = await issuePidSdJwtVc({ signer, issuer: 'https://pp-t.rp-test', holderPublicJwk: holder.publicJwk, now });
    expect((await D.decodeArtifact('credential-1.txt', enc(sdJwt.compact), { stepFiles: {} })).kind).toBe('sd-jwt');
    const jws = sdJwt.compact.split('~')[0];
    expect((await D.decodeArtifact('credential-2.txt', enc(jws), { stepFiles: {} })).kind).toBe('jwt');
    const mdoc = await issuePidMdoc({ signer, holderPublicJwk: holder.publicJwk, now });
    const view = await D.decodeArtifact('credential-3.txt', enc(base64url.encode(mdoc.issuerSigned)), { stepFiles: {} });
    expect(view.kind).toBe('mdoc');
    expect(view.warnings).toEqual([]);
  });

  it('strips prefixes, treats .valid. like the plain name, and falls back to text and hex', async () => {
    const token = await buildStatusListTokenJwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/1', statuses: [0], now });
    expect((await D.decodeArtifact('alongside-2.status-list.valid.jwt', enc(token), { stepFiles: {} })).kind).toBe('status-list');
    expect((await D.decodeArtifact('artifacts/x/step-1/3-captured-request.json', enc('{"a":1}'), { stepFiles: {} })).kind).toBe('json');
    expect((await D.decodeArtifact('dc-api-page.txt', enc('<html>'), { stepFiles: {} })).sections).toEqual([{ label: 'Text', value: '<html>' }]);
    const binary = await D.decodeArtifact('blob.bin', new Uint8Array(5000).fill(0xff), { stepFiles: {} });
    expect(binary.kind).toBe('hex');
    expect((binary.sections[0].value as string).length).toBe(8192);
    const notJson = await D.decodeArtifact('rp-result.json', enc('{'), { stepFiles: {} });
    expect(notJson.warnings[0]).toMatch(/not JSON/);
    const missing = await D.decodeArtifact('request.jwt', undefined, { stepFiles: {} });
    expect(hasErrorSection(missing)).toBe(true);
  });

  it('never throws or rejects on random and damaged input', async () => {
    const names = ['request.jwt', 'status-list.jwt', 'presentation.sd-jwt', 'credential.issuer-signed.cbor', 'status-list.cwt', 'identifier-list.cwt', 'rp-result.json', 'invocation.txt', 'credential-1.txt', 'x.bin'];
    const mdoc = (await issuePidMdoc({ signer, holderPublicJwk: holder.publicJwk, now })).issuerSigned;
    const sdJwt = enc((await issuePidSdJwtVc({ signer, issuer: 'https://pp-a.rp-test', holderPublicJwk: holder.publicJwk, now })).compact);
    for (let i = 0; i < 300; i++) {
      const base = i % 3 === 0 ? new Uint8Array(randomBytes(1 + (i % 200))) : new Uint8Array(i % 3 === 1 ? mdoc : sdJwt);
      if (i % 3 !== 0) for (let k = 0; k < 3; k++) base[(i * 31 + k * 97) % base.length] ^= 1 << (k + (i % 5));
      const bytes = i % 7 === 0 ? base.subarray(0, Math.floor(base.length / 2)) : base;
      for (const name of names) {
        const view = await D.decodeArtifact(name, bytes, { stepFiles: { 'credential.sd-jwt': bytes, 'credential.issuer-signed.cbor': bytes } });
        expect(() => JSON.stringify(view)).not.toThrow();
        expect(Array.isArray(view.sections)).toBe(true);
      }
    }
  });
});

describe('regressions', () => {
  const enc = (s: string) => new TextEncoder().encode(s);
  const b64 = (s: string) => base64url.encode(s);
  const issue = (status: { uri: string; idx: number } = { uri: 'https://status.rp-test/1', idx: 5 }) =>
    issuePidSdJwtVc({
      signer,
      issuer: 'https://pp-a.rp-test',
      holderPublicJwk: holder.publicJwk,
      status,
      now,
      disclosureFrame: { _sd: ['family_name', 'given_name', 'birthdate', 'place_of_birth', 'nationalities'], nationalities: { _sd: [0] } },
    });

  it('reports disclosures of the wrong shape and with a reserved claim name (RFC 9901)', async () => {
    const issued = await issue();
    const ctx = { signer, now, skewSeconds: 60 };
    const decode = async (fault: string) => {
      const compact = await applyCredentialFault(fault as never, issued.compact, ctx);
      return { sd: plain(await D.decodeSdJwt(compact)), view: await D.decodeArtifact('credential.sd-jwt', enc(compact), { stepFiles: {} }) };
    };
    const two = await decode('credential.disclosure-two-elements');
    expect(two.sd.warnings.join('\n')).toMatch(/2 elements .* referenced from \$\._sd/);
    expect(row(two.view, 'disclosures')).toMatch(/1 malformed/);
    const three = await decode('credential.disclosure-array-three-elements');
    expect(three.sd.warnings.join('\n')).toMatch(/3 elements .* referenced from the array at \$\.nationalities\[0\]/);
    expect(row(three.view, 'disclosures')).toMatch(/1 malformed/);
    for (const [fault, name] of [['credential.disclosure-name-sd', '_sd'], ['credential.disclosure-name-ellipsis', '...']]) {
      const { sd, view } = await decode(fault);
      expect(sd.warnings.join('\n')).toContain(`claim name ${JSON.stringify(name)} is reserved`);
      expect(sd.claims).not.toHaveProperty([name]);
      expect(row(view, 'disclosures')).toMatch(/1 malformed/);
    }
  });

  it('warns about duplicate member names in JWS segments and JSON', async () => {
    const jws = `${b64('{"alg":"ES256","typ":"kb+jwt","alg":"none"}')}.${b64('{"nonce":"a","x":{"k":1,"k":2},"nonce":"b"}')}.c2ln`;
    const decoded = plain(D.decodeJws(jws));
    expect(decoded.header).toEqual({ alg: 'none', typ: 'kb+jwt' });
    expect((decoded.warnings as string[]).join('\n')).toMatch(/JWS header has the member "alg" more than once/);
    expect((decoded.warnings as string[]).join('\n')).toMatch(/JWS payload has the member "nonce" more than once/);
    expect((decoded.warnings as string[]).join('\n')).toMatch(/JWS payload has the member "k" more than once/);
    expect(plain(D.decodeJws(`${b64('{"a":"\\"a\\":1,","b":[{"a":1},{"a":2}]}')}.e30.`)).warnings).toBeUndefined();
    const view = await D.decodeArtifact('request.jwt', enc(jws), { stepFiles: {} });
    expect(view.warnings.join('\n')).toMatch(/"alg" more than once/);
    const issued = await issue();
    const sd = plain(await D.decodeSdJwt(`${issued.compact}${jws}`));
    expect(sd.warnings.join('\n')).toMatch(/KB-JWT: the JWS header has the member "alg"/);
    const json = await D.decodeArtifact('x.json', enc('{"a":1,"a":2}'), { stepFiles: {} });
    expect(json.warnings.join('\n')).toMatch(/"a" more than once/);
  });

  it('shows JSON and CWT objects with a $type member as maps, not as decoder markers', async () => {
    const hostile = { $type: 'error', message: 'x', offset: 0, other: 1 };
    const jws = `${b64('{"alg":"ES256"}')}.${b64(JSON.stringify({ iss: 'i', nested: hostile }))}.c2ln`;
    const view = await D.decodeArtifact('request.jwt', enc(jws), { stepFiles: {} });
    const payload = plain(section(view, 'Payload')) as { nested: { $type: string; entries: [string, unknown][] } };
    expect(payload.nested.$type).toBe('map');
    expect(payload.nested.entries).toContainEqual(['other', 1]);
    expect(plain(D.decodeJws(jws)).payload).toMatchObject({ nested: { $type: 'map' } });
    expect(plain(section(await D.decodeArtifact('x.json', enc(JSON.stringify(hostile)), { stepFiles: {} }), 'JSON'))).toMatchObject({ $type: 'map', duplicates: [] });
    const cose = encodeCbor(new Tagged(18, [new Uint8Array(0), new Map(), encodeCbor(new Map<unknown, unknown>([[1, 'iss'], ['$type', 'error']])), new Uint8Array(1)]));
    expect(plain(section(await D.decodeArtifact('token.cwt', cose, { stepFiles: {} }), 'Claims'))).toMatchObject({ $type: 'map' });
  });

  it('rejects the two-byte form of a simple value below 32', () => {
    expect(plain(D.decodeCbor(fromHex('f8 10')))).toMatchObject({ $type: 'error', message: expect.stringMatching(/not well-formed/) });
    expect(plain(D.decodeCbor(fromHex('f8 20')))).toEqual({ $type: 'simple', value: 32 });
  });

  it('reads a CWT in the CWT tag 61, and warns when a status list is not COSE', async () => {
    const statuses = Array.from({ length: 64 }, (_, i) => (i === 7 ? 1 : 0));
    const token = await buildStatusListTokenCwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/3', statuses, now });
    const tagged = new Uint8Array([0xd8, 0x3d, ...token]);
    const list = await D.statusList(tagged, 'cwt');
    expect(list.error).toBeUndefined();
    expect(list.valueAt(7)).toBe(1);
    const view = await D.decodeArtifact('status-list.cwt', tagged, { stepFiles: {} });
    expect(view.kind).toBe('status-list');
    expect(row(view, 'structure')).toBe('COSE_Sign1');
    const broken = await D.decodeArtifact('status-list.cwt', encodeCbor([1, 2]), { stepFiles: {} });
    expect(broken.warnings.join('\n')).toMatch(/status list: not a COSE structure/);
  });

  it('tells a wrong-type or negative idx from one out of range', async () => {
    const token = await buildStatusListTokenJwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/1', statuses: Array(64).fill(0), now });
    for (const idx of [-1, '7', 1.5, 2000]) {
      const issued = await issue({ uri: 'https://status.rp-test/1', idx: idx as number });
      const view = await D.decodeArtifact('status-list.jwt', enc(token), { stepFiles: { 'credential.sd-jwt': enc(issued.compact) } });
      const value = row(view, `value at idx ${JSON.stringify(idx)}`);
      if (idx === 2000) expect(value).toMatch(/^outside the \d+ entries/);
      else expect(value).toMatch(/^idx is not a non-negative integer/);
    }
  });

  it('finds the non-zero entries of a large, mostly-zero status list quickly', async () => {
    const bytes = Buffer.alloc(16 * 1024 * 1024);
    bytes[bytes.length - 1] = 0x80;
    bytes[3] = 0x05;
    const lst = base64url.encode(deflateSync(bytes, { level: 9 }));
    const started = Date.now();
    const view = await D.decodeArtifact('status-list.json', enc(JSON.stringify({ bits: 1, lst })), { stepFiles: {} });
    expect(Date.now() - started).toBeLessThan(5000);
    const nonZero = (plain(section(view, 'Status list')) as { nonZero: string[] }).nonZero;
    expect(nonZero).toEqual(['24: 0x01 (INVALID)', '26: 0x01 (INVALID)', `${bytes.length * 8 - 1}: 0x01 (INVALID)`]);
    // The same entries as reading every index, for a two-bit list.
    const statuses = Array.from({ length: 2048 }, (_, i) => (i % 37 === 0 ? (i % 3) + 1 : 0));
    const list = await D.statusList(await buildStatusListTokenJwt({ signer, issuer: 'https://pp-a.rp-test', uri: 'https://status.rp-test/2', statuses, bits: 2, now }), 'jwt');
    const expected = statuses.flatMap((v, i) => (v ? [`${i}: ${['', '0x01 (INVALID)', '0x02 (SUSPENDED)', '0x03'][v]}`] : [])).slice(0, 64);
    const listView = await D.decodeArtifact('status-list.json', enc(JSON.stringify({ bits: 2, lst: base64url.encode(deflateSync(Buffer.from(packBits(statuses, 2)))) })), { stepFiles: {} });
    expect((plain(section(listView, 'Status list')) as { nonZero: string[] }).nonZero).toEqual(expected);
    expect(list.error).toBeUndefined();
  });
});

function packBits(values: number[], bits: number): Uint8Array {
  const out = new Uint8Array(Math.ceil((values.length * bits) / 8));
  values.forEach((v, i) => (out[Math.floor((i * bits) / 8)] |= v << ((i * bits) % 8)));
  return out;
}

