// Output-side self-validation of the Type Metadata checks (issuer catalogue section 8.7; issuer harness design section
// 7): an SD-JWT VC whose type publishes Type Metadata that it follows passes `type-metadata` and the four
// `type-metadata-*` checks; each defect, of a document, of the `extends` chain, of the credential against the claim
// metadata, or of a rendering resource, fails exactly the check of its rule. A type that publishes no Type Metadata is
// not applicable.
import { createHash } from 'node:crypto';
import { buildSealedLote, createTestPki, type EcKeyPair, generateEcKeyPair, issueSdJwtVc, LIST_PROFILES, type TestPki } from '@eudi-pcaf/forge';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  disclosedTree,
  type FetchedDocument,
  type IssuedOutputOptions,
  selectPath,
  svgTemplateProblems,
  TRUST_RULES,
  TrustStore,
  TYPE_METADATA_CHECKS,
  TYPE_METADATA_NOT_PUBLISHED,
  typeMetadataDocumentProblems,
  validateIssuedSdJwtVc,
} from '../src/index';
import { processDisclosures } from '../src/disclosures';

const URL_TL_PID = 'https://trust.rp-test/type-metadata/TL-PID';
const VCT = 'https://pp-t.rp-test/types/person/2';
const BASE = 'https://types.rp-test/person/1';
const LOGO = 'https://pp-t.rp-test/assets/logo.png';
const BACKGROUND = 'https://pp-t.rp-test/assets/background.png';
const TEMPLATE = 'https://pp-t.rp-test/assets/card.svg';
const ALL = ['type-metadata', ...TYPE_METADATA_CHECKS] as const;
type Json = Record<string, unknown>;

const bytes = (value: string | Json) => new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value));
const sri = (body: Uint8Array, algorithm = 'sha256') => `${algorithm}-${createHash(algorithm).update(body).digest('base64')}`;

const LOGO_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);
const BACKGROUND_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 9, 8, 7]);
const SVG = '<svg xmlns="http://www.w3.org/2000/svg"><!-- card --><text x="1">{{given}} {{family}}</text><text>{{street}}</text></svg>';

/** The Type Metadata of the base type: `given_name` mandatory and always disclosable, `family_name` never. */
const baseDocument = (): Json => ({
  vct: BASE,
  name: 'Person',
  claims: [
    { path: ['given_name'], mandatory: true, sd: 'always', svg_id: 'given', display: [{ locale: 'en', label: 'Given name' }] },
    { path: ['family_name'], mandatory: true, sd: 'never', svg_id: 'family' },
    { path: ['address'], sd: 'allowed' },
    { path: ['nationalities'], sd: 'never' },
  ],
});

/** The Type Metadata of the credential's type, which extends the base type. */
const childDocument = (base: Json = baseDocument()): Json => ({
  vct: VCT,
  name: 'Person, version 2',
  description: 'A test type',
  extends: BASE,
  'extends#integrity': sri(bytes(base)),
  display: [
    {
      locale: 'en-GB',
      name: 'Person',
      description: 'A person',
      rendering: {
        simple: { logo: { uri: LOGO, 'uri#integrity': sri(LOGO_BYTES), alt_text: 'Logo' }, background_image: { uri: BACKGROUND, 'uri#integrity': sri(BACKGROUND_BYTES, 'sha384') }, background_color: '#12107c', text_color: '#FFFFFF' },
        svg_templates: [{ uri: TEMPLATE, 'uri#integrity': sri(bytes(SVG)), properties: { orientation: 'landscape', color_scheme: 'light', contrast: 'high' } }],
      },
    },
  ],
  claims: [
    { path: ['address'], sd: 'always' },
    { path: ['address', 'street_address'], mandatory: true, sd: 'always', svg_id: 'street', display: [{ locale: 'en', label: 'Street', description: 'Street and number' }] },
    { path: ['address', 'country'], sd: 'never' },
    { path: ['nationalities', null], sd: 'always' },
    { path: ['nationalities', 0], mandatory: true },
    { path: ['degrees', null, 'name'], sd: 'allowed' },
    { path: ['email'] },
  ],
  unknown_member: true,
});

/** What the URLs serve. */
interface World {
  child: Json | string;
  base: Json | string;
  childContentType?: string;
  resources: Record<string, Uint8Array | number>;
}

const world = (): World => ({ child: childDocument(), base: baseDocument(), resources: { [LOGO]: LOGO_BYTES, [BACKGROUND]: BACKGROUND_BYTES, [TEMPLATE]: bytes(SVG) } });

const fetchOf = (w: World, requested: string[] = []) => async (url: string): Promise<FetchedDocument> => {
  requested.push(url);
  if (url === VCT) return { status: 200, body: bytes(w.child), contentType: w.childContentType ?? 'application/json' };
  if (url === BASE) return { status: 200, body: bytes(w.base), contentType: 'application/json; charset=utf-8' };
  const resource = w.resources[url];
  if (resource instanceof Uint8Array) return { status: 200, body: resource, contentType: 'application/octet-stream' };
  return { status: typeof resource === 'number' ? resource : 404, body: new Uint8Array() };
};

const keyAttestation = (keys: JsonWebKey[]) =>
  [{ alg: 'ES256', typ: 'key-attestation+jwt' }, { attested_keys: keys }].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.c2ln';

let pki: TestPki;
let trust: TrustStore;
let holder: EcKeyPair;

beforeAll(async () => {
  pki = await createTestPki();
  holder = await generateEcKeyPair();
  const { jws } = await buildSealedLote({ list: 'TL-PID', pki, distributionPoint: URL_TL_PID });
  trust = new TrustStore(
    [{ id: 'TL-PID', url: URL_TL_PID, loteType: LIST_PROFILES['TL-PID'].loteType, schemeOperatorCertificatePem: pki.schemeOperators['TL-PID'].certificate.pem }],
    (async () => new Response(jws, { status: 200 })) as unknown as typeof fetch,
  );
  await trust.refresh();
});

const CLAIMS = {
  given_name: 'Erika',
  family_name: 'Mustermann',
  address: { street_address: 'Heidestraße 17', country: 'DE' },
  nationalities: ['DE', 'FR'],
};
/** `given_name`, `address` and its `street_address`, and each nationality in a Disclosure; `family_name` and `address.country` in the clear. */
const FRAME = { _sd: ['given_name', 'address'], address: { _sd: ['street_address'] }, nationalities: { _sd: [0, 1] } };

const issue = async (options: { claims?: Json; frame?: Json; vct?: string; integrity?: string } = {}) =>
  (
    await issueSdJwtVc({
      signer: pki.entities['PP-T'].signers.issuance,
      issuer: 'https://pp-t.rp-test',
      holderPublicJwk: holder.publicJwk,
      vct: options.vct ?? VCT,
      claims: { ...(options.claims ?? CLAIMS), ...(options.integrity ? { 'vct#integrity': options.integrity } : {}) },
      disclosureFrame: options.frame ?? FRAME,
    })
  ).compact;

const validate = (credential: string, w: World, overrides: Partial<IssuedOutputOptions> = {}, vct = VCT, requested: string[] = []) =>
  validateIssuedSdJwtVc(credential, {
    trust,
    trustRule: TRUST_RULES.pid,
    issuerEntity: 'PP-T',
    expectedVct: [vct],
    proofKeys: [holder.publicJwk],
    keyAttestations: [keyAttestation([holder.publicJwk])],
    skewSeconds: 60,
    requireStatus: false,
    maxStatusListBytes: 1 << 20,
    fetchStatusList: async () => ({ status: 404, body: '' }),
    output: { checks: [...ALL], fetchTypeMetadata: fetchOf(w, requested), ...overrides },
  });

const statusOf = (result: Awaited<ReturnType<typeof validate>>) => Object.fromEntries(ALL.map((check) => [check, result.checks.find((c) => c.check === check)?.status]));
const detailOf = (result: Awaited<ReturnType<typeof validate>>, check: string) => result.checks.find((c) => c.check === check)?.detail ?? '';
/** A copy of the child document with one change, and the same base. */
const child = (change: (document: Json) => void, base?: Json): World => {
  const w = world();
  if (base) w.base = base;
  const document = childDocument(base ?? baseDocument());
  change(document);
  w.child = document;
  return w;
};
const claimsOf = (document: Json) => document.claims as Json[];
const renderingOf = (document: Json) => (document.display as Json[])[0].rendering as { simple: Record<string, Json>; svg_templates: Json[] };

describe('published Type Metadata: the valid case', () => {
  it('a credential that follows the Type Metadata of its type and of the type it extends passes every check', async () => {
    const requested: string[] = [];
    const w = world();
    const result = await validate(await issue({ integrity: sri(bytes(w.child as Json), 'sha512') }), w, {}, VCT, requested);
    expect(result.failures).toEqual([]);
    expect(statusOf(result)).toEqual({ 'type-metadata': 'pass', 'type-metadata-document': 'pass', 'type-metadata-extends': 'pass', 'type-metadata-claims': 'pass', 'type-metadata-rendering': 'pass' });
    expect(detailOf(result, 'type-metadata')).toMatch(/vct#integrity matches/);
    expect(detailOf(result, 'type-metadata-document')).toMatch(/2 Type Metadata document\(s\).*1 display and 7 claim entries, application\/json/);
    expect(detailOf(result, 'type-metadata-extends')).toBe(`${VCT} → ${BASE}: 2 type(s) retrieved, no cycle, every extends#integrity present matches`);
    // 4 claims of the base type (`address` overridden) and 6 more of the child: 10; `degrees` and `email` are absent and optional.
    expect(detailOf(result, 'type-metadata-claims')).toMatch(/10 claim\(s\) of the Type Metadata, 8 present in the credential: 4 mandatory all present, 4 with sd always each in a Disclosure, 3 with sd never in none/);
    expect(detailOf(result, 'type-metadata-rendering')).toMatch(/3 rendering resource\(s\): 3 uri#integrity value\(s\) match, 1 SVG template\(s\)/);
    // The chain is retrieved once for the four checks: the type, the type it extends, and the three resources.
    expect(requested.filter((url) => url === BASE)).toHaveLength(1);
    expect(new Set(requested)).toEqual(new Set([VCT, BASE, LOGO, BACKGROUND, TEMPLATE]));
  });

  it('a type that extends no other, with a data URL as logo and no claims, passes; the claims check does not apply', async () => {
    const png = Buffer.from(LOGO_BYTES).toString('base64');
    const document = { vct: VCT, display: [{ locale: 'de', name: 'Person', rendering: { simple: { logo: { uri: `data:image/png;base64,${png}`, 'uri#integrity': sri(LOGO_BYTES) } } } }] };
    const result = await validate(await issue(), { ...world(), child: document });
    expect(result.failures).toEqual([]);
    expect(statusOf(result)).toMatchObject({ 'type-metadata-document': 'pass', 'type-metadata-extends': 'pass', 'type-metadata-claims': 'skip', 'type-metadata-rendering': 'pass' });
    expect(detailOf(result, 'type-metadata-extends')).toBe(`${VCT} extends no other type`);
    expect(detailOf(result, 'type-metadata-claims')).toMatch(new RegExp(`^${TYPE_METADATA_NOT_PUBLISHED}.*has no claims`));
  });

  it('records an extends that is no https URL, an extended type that is not retrievable, and a resource that is not', async () => {
    const urn = await validate(await issue(), child((d) => Object.assign(d, { extends: 'urn:eudi:person:1', 'extends#integrity': undefined })));
    expect(urn.failures).toEqual([]);
    expect(detailOf(urn, 'type-metadata-extends')).toMatch(/urn:eudi:person:1, which .* extends, is not an https URL: its Type Metadata is not retrieved \(recorded\)/);
    const w = world();
    w.resources[LOGO] = 503;
    const fetchBase = fetchOf(w);
    const gone = await validate(await issue(), w, { fetchTypeMetadata: async (url) => (url === BASE ? { status: 404, body: new Uint8Array() } : fetchBase(url)) });
    // Without the base type its mandatory claims are not known; the credential still follows what was retrieved.
    expect(gone.failures).toEqual([]);
    expect(detailOf(gone, 'type-metadata-extends')).toMatch(/is not retrievable \(HTTP 404\) \(recorded\)/);
    expect(detailOf(gone, 'type-metadata-rendering')).toMatch(/logo: .* is not retrievable \(HTTP 503\); .*\{\{given\}\}, \{\{family\}\} name no svg_id of the claim metadata, of a chain whose claim metadata is not known completely \(recorded\)/);
  });
});

describe('published Type Metadata: one defect fails exactly its check', () => {
  const documents: [string, (document: Json) => void][] = [
    ['claims that is no array', (d) => Object.assign(d, { claims: { path: ['email'] } })],
    ['a claim that is no object', (d) => void claimsOf(d).push('email' as unknown as Json)],
    ['a claim without path', (d) => void claimsOf(d).push({ mandatory: false })],
    ['an empty path', (d) => void claimsOf(d).push({ path: [] })],
    ['a path with a boolean component', (d) => void claimsOf(d).push({ path: ['email', true] })],
    ['a path with a negative index', (d) => void claimsOf(d).push({ path: ['nationalities', -1] })],
    ['mandatory that is no boolean', (d) => void Object.assign(claimsOf(d)[6], { mandatory: 'true' })],
    ['an sd value the specification does not define', (d) => void Object.assign(claimsOf(d)[6], { sd: 'sometimes' })],
    ['an svg_id that starts with a digit', (d) => void Object.assign(claimsOf(d)[6], { svg_id: '1mail' })],
    ['an svg_id used by two claims', (d) => void Object.assign(claimsOf(d)[6], { svg_id: 'street' })],
    // SD-JWT VC draft 28, section 5.6: an svg_id "MUST NOT be used in a claim metadata object whose path contains a null component".
    ['an svg_id on a path with a null component', (d) => void Object.assign(claimsOf(d)[3], { svg_id: 'nationality' })],
    // Sections 5.5 and 5.6.2: dir is "one of the strings ltr, rtl, or auto".
    ['a display dir the specification does not define', (d) => void Object.assign((d.display as Json[])[0], { dir: 'left' })],
    ['a claim display dir the specification does not define', (d) => void Object.assign(claimsOf(d)[6], { display: [{ locale: 'en', label: 'E-mail', dir: 'LTR' }] })],
    // Section 5.5.1: the uri properties "MUST be either HTTPS URLs or data: URIs".
    ['a logo uri that is neither an HTTPS URL nor a data: URI', (d) => void Object.assign(renderingOf(d).simple.logo, { uri: 'http://pp-t.rp-test/assets/logo.png', 'uri#integrity': undefined })],
    ['an SVG template uri that is neither an HTTPS URL nor a data: URI', (d) => void Object.assign(renderingOf(d).svg_templates[0], { uri: 'ipfs://card.svg', 'uri#integrity': undefined })],
    ['a claim display that is no array', (d) => void Object.assign(claimsOf(d)[6], { display: { locale: 'en', label: 'E-mail' } })],
    ['a claim display entry without label', (d) => void Object.assign(claimsOf(d)[6], { display: [{ locale: 'en' }] })],
    ['display that is no array', (d) => Object.assign(d, { display: (d.display as Json[])[0] })],
    ['a display entry without name', (d) => void delete (d.display as Json[])[0].name],
    ['a display entry whose locale is no language tag', (d) => void Object.assign((d.display as Json[])[0], { locale: 'English (UK)' })],
    ['svg_templates that is no array', (d) => void Object.assign(renderingOf(d), { svg_templates: renderingOf(d).svg_templates[0] })],
    ['two SVG templates, one without properties', (d) => void renderingOf(d).svg_templates.push({ uri: TEMPLATE })],
    ['SVG template properties with none of the three', (d) => void Object.assign(renderingOf(d).svg_templates[0], { properties: { theme: 'dark' } })],
    ['an orientation the specification does not define', (d) => void Object.assign(renderingOf(d).svg_templates[0], { properties: { orientation: 'square' } })],
    ['a name that is no string', (d) => Object.assign(d, { name: { en: 'Person' } })],
  ];
  it.each(documents)('type-metadata-document: %s', async (_name, change) => {
    const result = await validate(await issue(), child(change));
    expect(result.failures).toEqual(['type-metadata-document']);
  });

  it('type-metadata-document: a logo without uri, and a content type other than application/json', async () => {
    expect((await validate(await issue(), child((d) => void delete renderingOf(d).simple.logo.uri))).failures).toEqual(['type-metadata-document']);
    const result = await validate(await issue(), { ...world(), childContentType: 'text/plain' });
    expect(result.failures).toEqual(['type-metadata-document']);
    expect(detailOf(result, 'type-metadata-document')).toMatch(/the content type is text\/plain, not application\/json/);
  });

  it('type-metadata-document: a defect of the extended type is named with its type', async () => {
    const base = baseDocument();
    Object.assign(claimsOf(base)[0], { mandatory: 1 });
    const result = await validate(await issue(), child(() => {}, base));
    expect(result.failures).toEqual(['type-metadata-document']);
    expect(detailOf(result, 'type-metadata-document')).toMatch(new RegExp(`^${BASE}: claims\\[0\\]\\.mandatory is 1, not a boolean`));
  });

  it('type-metadata-extends: an extends#integrity that does not match, or is no integrity metadata string', async () => {
    const mismatch = await validate(await issue(), child((d) => Object.assign(d, { 'extends#integrity': sri(bytes('another document')) })));
    expect(mismatch.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(mismatch, 'type-metadata-extends')).toMatch(/extends#integrity of .* does not match the Type Metadata at/);
    const syntax = await validate(await issue(), child((d) => Object.assign(d, { 'extends#integrity': 'md5-AAAA' })));
    expect(syntax.failures).toEqual(['type-metadata-extends']);
  });

  it('type-metadata-extends: a circular chain, directly and with a step in between', async () => {
    const direct = await validate(await issue(), child((d) => Object.assign(d, { extends: VCT, 'extends#integrity': undefined })));
    expect(direct.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(direct, 'type-metadata-extends')).toBe(`circular extends: ${VCT} → ${VCT}`);
    const base = { ...baseDocument(), extends: VCT };
    const indirect = await validate(await issue(), child(() => {}, base));
    expect(indirect.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(indirect, 'type-metadata-extends')).toBe(`circular extends: ${VCT} → ${BASE} → ${VCT}`);
  });

  it('type-metadata-extends: a chain that does not end, an extended document for another type, an extends that is no string', async () => {
    // Every type extends a new one: the walk stops after 16 types.
    const endless = async (url: string): Promise<FetchedDocument> => {
      const n = Number(/\/chain\/(\d+)$/.exec(url)?.[1] ?? 0);
      return { status: 200, body: bytes({ vct: url, extends: `https://types.rp-test/chain/${n + 1}` }), contentType: 'application/json' };
    };
    const vct = 'https://types.rp-test/chain/0';
    const long = await validate(await issue({ vct }), world(), { fetchTypeMetadata: endless }, vct);
    expect(long.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(long, 'type-metadata-extends')).toMatch(/does not end within 16 types/);
    const other = await validate(await issue(), child(() => {}, { ...baseDocument(), vct: 'https://types.rp-test/person/9' }));
    expect(other.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(other, 'type-metadata-extends')).toMatch(/names vct "https:\/\/types.rp-test\/person\/9", not the type/);
    const number = await validate(await issue(), child((d) => Object.assign(d, { extends: 7, 'extends#integrity': undefined })));
    expect(number.failures).toEqual(['type-metadata-extends']);
  });

  it('type-metadata-extends: an extending type that loosens sd or mandatory of the type it extends', async () => {
    // `family_name` is `never` and `given_name` mandatory in the base type; the credential follows the child's values.
    const sd = await validate(
      await issue({ frame: { ...FRAME, _sd: ['given_name', 'address', 'family_name'] } }),
      child((d) => void claimsOf(d).push({ path: ['family_name'], sd: 'always' })),
    );
    expect(sd.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(sd, 'type-metadata-extends')).toMatch(/changes sd of \["family_name"\] from never .* to always/);
    const allowed = await validate(await issue(), child((d) => void claimsOf(d).push({ path: ['given_name'], sd: 'allowed' })));
    expect(allowed.failures).toEqual(['type-metadata-extends']);
    const mandatory = await validate(await issue(), child((d) => void claimsOf(d).push({ path: ['given_name'], mandatory: false })));
    expect(mandatory.failures).toEqual(['type-metadata-extends']);
    expect(detailOf(mandatory, 'type-metadata-extends')).toMatch(/makes \["given_name"\] optional, which .* makes mandatory/);
    // What section 5.6.5.1 allows: `allowed` to `always` (the child document does it for `address`), optional to mandatory.
    expect((await validate(await issue(), child((d) => void claimsOf(d).push({ path: ['nationalities'], mandatory: true })))).failures).toEqual([]);
  });

  const credentials: [string, { claims?: Json; frame?: Json }, RegExp][] = [
    ['a claim of the type that is mandatory and absent', { claims: { ...CLAIMS, address: { country: 'DE' } }, frame: { ...FRAME, address: {} } }, /\["address","street_address"\] is mandatory .* and absent/],
    ['an inherited mandatory claim that is absent', { claims: { family_name: 'Mustermann', address: CLAIMS.address, nationalities: CLAIMS.nationalities }, frame: { ...FRAME, _sd: ['address'] } }, /\["given_name"\] is mandatory \(https:\/\/types.rp-test\/person\/1\) and absent/],
    ['a mandatory array element that is absent', { claims: { ...CLAIMS, nationalities: [] }, frame: { ...FRAME, nationalities: {} } }, /\["nationalities",0\] is mandatory/],
    ['a claim with sd always in the clear', { frame: { ...FRAME, _sd: ['address'] } }, /\["given_name"\] has sd always .* and is not selectively disclosable/],
    ['a nested claim with sd always in the clear', { frame: { ...FRAME, address: {} } }, /\["address","street_address"\] has sd always/],
    ['one array element with sd always in the clear', { frame: { ...FRAME, nationalities: { _sd: [0] } } }, /\["nationalities",null\] has sd always/],
    ['a claim with sd never in a Disclosure', { frame: { ...FRAME, _sd: ['given_name', 'address', 'family_name'] } }, /\["family_name"\] has sd never .* and is selectively disclosable/],
    ['a nested claim with sd never in a Disclosure', { frame: { ...FRAME, address: { _sd: ['street_address', 'country'] } } }, /\["address","country"\] has sd never/],
    ['an inherited sd never on an array that is in a Disclosure', { frame: { ...FRAME, _sd: ['given_name', 'address', 'nationalities'] } }, /\["nationalities"\] has sd never/],
    ['a path with null over a value that is no array', { claims: { ...CLAIMS, degrees: { name: 'MSc' } } }, /path \["degrees",null,"name"\] does not fit the credential: component 2 \(null\) selects the elements of a value that is not an array/],
    ['a path with a key over a value that is no object', { claims: { ...CLAIMS, degrees: ['MSc'] } }, /path \["degrees",null,"name"\] does not fit the credential: component 3 \("name"\) selects a key of a value that is not an object/],
    ['a path with an index over a value that is no array', { claims: { ...CLAIMS, nationalities: 'DE' }, frame: { ...FRAME, nationalities: {} } }, /path \["nationalities",null\] does not fit the credential/],
  ];
  it.each(credentials)('type-metadata-claims: %s', async (_name, options, reason) => {
    const result = await validate(await issue(options), world());
    expect(result.failures).toEqual(['type-metadata-claims']);
    expect(detailOf(result, 'type-metadata-claims')).toMatch(reason);
  });

  // SD-JWT VC draft 28, section 5.6.1.2: for a mandatory claim "every object traversed contains the respective key and
  // every array traversed contains the respective index", and "A null component applied to an empty array selects
  // nothing without violating this requirement".
  it('type-metadata-claims: a mandatory claim under a null component is absent where one element lacks it, not where the array is empty', async () => {
    const mandatory = () => child((d) => void Object.assign(claimsOf(d)[5], { mandatory: true }));
    const frame = { ...FRAME, _sd: ['given_name', 'address'] };
    const partial = await validate(await issue({ claims: { ...CLAIMS, degrees: [{ name: 'BSc' }, {}] }, frame }), mandatory());
    expect(partial.failures).toEqual(['type-metadata-claims']);
    expect(detailOf(partial, 'type-metadata-claims')).toMatch(/\["degrees",null,"name"\] is mandatory .* and absent from the credential in part/);
    expect((await validate(await issue({ claims: { ...CLAIMS, degrees: [{ name: 'BSc' }, { name: 'MSc' }] }, frame }), mandatory())).failures).toEqual([]);
    expect((await validate(await issue({ claims: { ...CLAIMS, degrees: [] }, frame }), mandatory())).failures).toEqual([]);
    // Without the array itself the key `degrees` is missing: the mandatory claim is absent.
    expect((await validate(await issue(), mandatory())).failures).toEqual(['type-metadata-claims']);
  });

  it('type-metadata-claims: optional claims may be absent, and a path may select several elements', async () => {
    const result = await validate(await issue({ claims: { ...CLAIMS, degrees: [{ name: 'BSc' }, { name: 'MSc' }, {}], email: 'erika@example.org' }, frame: { ...FRAME, _sd: ['given_name', 'address', 'email'] } }), world());
    expect(result.failures).toEqual([]);
    expect(detailOf(result, 'type-metadata-claims')).toMatch(/10 claim\(s\) of the Type Metadata, 10 present/);
  });

  const resources: [string, (w: World) => void, RegExp][] = [
    ['a logo that is not what uri#integrity names', (w) => void (w.resources[LOGO] = BACKGROUND_BYTES), /simple\.logo: uri#integrity does not match/],
    ['a background image that is not what uri#integrity names', (w) => void (w.resources[BACKGROUND] = LOGO_BYTES), /simple\.background_image: uri#integrity does not match/],
    ['an SVG template that is not what uri#integrity names', (w) => void (w.resources[TEMPLATE] = bytes(SVG.replace('card', 'changed'))), /svg_templates\[0\]: uri#integrity does not match/],
  ];
  it.each(resources)('type-metadata-rendering: %s', async (_name, change, reason) => {
    const w = world();
    change(w);
    const result = await validate(await issue(), w);
    expect(result.failures).toEqual(['type-metadata-rendering']);
    expect(detailOf(result, 'type-metadata-rendering')).toMatch(reason);
  });

  it('type-metadata-rendering: a uri#integrity that is no integrity metadata string', async () => {
    const result = await validate(await issue(), child((d) => void Object.assign(renderingOf(d).simple.logo, { 'uri#integrity': 'sha1-AAAA' })));
    expect(result.failures).toEqual(['type-metadata-rendering']);
  });

  const templates: [string, string, RegExp][] = [
    ['a placeholder that names no svg_id of the claim metadata', SVG.replace('{{street}}', '{{postal_code}}'), /\{\{postal_code\}\} name no svg_id/],
    ['a placeholder in an attribute', SVG.replace('<text x="1">', '<text x="{{given}}">'), /a placeholder in the tag <text x="\{\{given\}\}">/],
    ['a placeholder in a comment', SVG.replace('<!-- card -->', '<!-- {{family}} -->'), /a placeholder in a comment/],
  ];
  it.each(templates)('type-metadata-rendering: %s', async (_name, svg, reason) => {
    const w = child((d) => void Object.assign(renderingOf(d).svg_templates[0], { 'uri#integrity': sri(bytes(svg)) }));
    w.resources[TEMPLATE] = bytes(svg);
    const result = await validate(await issue(), w);
    expect(result.failures).toEqual(['type-metadata-rendering']);
    expect(detailOf(result, 'type-metadata-rendering')).toMatch(reason);
  });

  it('type-metadata: a document that is no JSON object, or names another vct, fails it and the other checks are skipped', async () => {
    for (const document of ['[]', 'not json', { ...childDocument(), vct: BASE }]) {
      const result = await validate(await issue(), { ...world(), child: document });
      expect(result.failures, JSON.stringify(document).slice(0, 30)).toEqual(['type-metadata']);
      for (const check of TYPE_METADATA_CHECKS) expect(result.checks.find((c) => c.check === check)).toMatchObject({ status: 'skip', detail: expect.stringContaining('requires type-metadata') });
    }
  });
});

describe('published Type Metadata: where it applies', () => {
  const URN = 'urn:eudi:person:2';
  const notApplicable = (result: Awaited<ReturnType<typeof validate>>) => TYPE_METADATA_CHECKS.map((check) => result.checks.find((c) => c.check === check)).every((c) => c?.status === 'skip' && c.detail?.startsWith(TYPE_METADATA_NOT_PUBLISHED));

  it('does not apply to a vct that is no https URL when the ICS declares no URL, nor to an https vct that does not serve the document', async () => {
    const urn = await validate(await issue({ vct: URN }), world(), {}, URN);
    expect(urn.failures).toEqual([]);
    expect(notApplicable(urn)).toBe(true);
    expect(detailOf(urn, 'type-metadata-document')).toMatch(/is not an https URL and the ICS declares no URL for its Type Metadata/);
    const gone = await validate(await issue(), world(), { fetchTypeMetadata: async () => ({ status: 404, body: new Uint8Array() }) });
    expect(gone.failures).toEqual([]);
    expect(notApplicable(gone)).toBe(true);
    const unreachable = await validate(await issue(), world(), { fetchTypeMetadata: async () => Promise.reject(new Error('ECONNREFUSED')) });
    expect(unreachable.failures).toEqual([]);
    expect(detailOf(unreachable, 'type-metadata-extends')).toMatch(/not retrievable from .* \(ECONNREFUSED\), which SD-JWT VC section 5.3.1 does not require/);
  });

  it('applies to a URN vct whose Type Metadata the ICS declares a URL for, and matches vct#integrity there', async () => {
    const declared = 'https://pp-t.rp-test/metadata/person-2.json';
    const document = { ...childDocument(), vct: URN };
    const serve = (body: Json | string, status = 200, contentType = 'application/json') => {
      const inner = fetchOf(world());
      return async (url: string) => (url === declared ? { status, body: bytes(body), contentType } : inner(url));
    };
    const result = await validate(await issue({ vct: URN, integrity: sri(bytes(document)) }), world(), { fetchTypeMetadata: serve(document), typeMetadataUrl: declared }, URN);
    expect(result.failures).toEqual([]);
    expect(statusOf(result)).toEqual({ 'type-metadata': 'pass', 'type-metadata-document': 'pass', 'type-metadata-extends': 'pass', 'type-metadata-claims': 'pass', 'type-metadata-rendering': 'pass' });
    expect(detailOf(result, 'type-metadata')).toBe(`Type Metadata of ${URN} retrieved from the declared URL ${declared}, vct#integrity matches`);
    // The integrity value is now matched: one for another document fails `type-metadata`.
    const mismatch = await validate(await issue({ vct: URN, integrity: sri(bytes('other')) }), world(), { fetchTypeMetadata: serve(document), typeMetadataUrl: declared }, URN);
    expect(mismatch.failures).toEqual(['type-metadata']);
    // A declared URL that does not serve the document, or serves that of another type, fails: the Provider said it is there.
    const absent = await validate(await issue({ vct: URN }), world(), { fetchTypeMetadata: serve(document, 404), typeMetadataUrl: declared }, URN);
    expect(absent.failures).toEqual(['type-metadata']);
    expect(detailOf(absent, 'type-metadata')).toMatch(/the ICS declares for the Type Metadata of .* does not serve it \(HTTP 404\)/);
    expect((await validate(await issue({ vct: URN }), world(), { fetchTypeMetadata: serve(childDocument()), typeMetadataUrl: declared }, URN)).failures).toEqual(['type-metadata']);
    // The content type at a declared URL is recorded: section 5.3.1 requires application/json of the URL that is the type.
    const plain = await validate(await issue({ vct: URN }), world(), { fetchTypeMetadata: serve(document, 200, 'text/plain'), typeMetadataUrl: declared }, URN);
    expect(plain.failures).toEqual([]);
    expect(detailOf(plain, 'type-metadata-document')).toMatch(/the declared URL serves it as text\/plain, not application\/json \(recorded\)$/);
    // The declared URL is for a type that is no https URL: an https `vct` is retrieved from itself.
    const https = await validate(await issue(), world(), { typeMetadataUrl: declared });
    expect(https.failures).toEqual([]);
    expect(detailOf(https, 'type-metadata')).toBe(`Type Metadata retrieved from ${VCT}`);
  });

  it('runs only the checks a test case names, with type-metadata before them', async () => {
    const result = await validate(await issue(), world(), { checks: ['type-metadata-claims'] });
    expect(result.checks.filter((c) => /^type-metadata/.test(c.check)).map((c) => c.check)).toEqual(['type-metadata', 'type-metadata-claims']);
  });
});

// SD-JWT VC draft 28, sections 2.2.2.2 and 2.2.2.3: `aka_vcts` is "a non-empty array of case-sensitive strings" that
// "MUST NOT contain the value of the vct claim", and it and the subclaims of the claims of section 2.2.2.3 "MUST NOT be
// included in Disclosures".
describe('aka_vcts and the claims that are not selectively disclosable', () => {
  const none = { checks: [] };
  it('an aka_vcts in the issuer-signed JWT passes; one that holds the vct, is empty or is no array of strings fails format', async () => {
    expect((await validate(await issue({ claims: { ...CLAIMS, aka_vcts: [BASE] } }), world(), none)).failures).toEqual([]);
    for (const aka of [[VCT], [BASE, VCT], [], BASE, [BASE, 1]]) {
      const result = await validate(await issue({ claims: { ...CLAIMS, aka_vcts: aka } }), world(), none);
      expect(result.failures, JSON.stringify(aka)).toEqual(['format']);
      expect(detailOf(result, 'format')).toMatch(/aka_vcts/);
    }
  });

  it('an aka_vcts in a Disclosure fails disclosures', async () => {
    const whole = await validate(await issue({ claims: { ...CLAIMS, aka_vcts: [BASE] }, frame: { ...FRAME, _sd: [...FRAME._sd, 'aka_vcts'] } }), world(), none);
    expect(whole.failures).toEqual(['disclosures']);
    expect(detailOf(whole, 'disclosures')).toMatch(/a disclosure carries the claim aka_vcts/);
  });

  it('processDisclosures refuses a Disclosure of a subclaim of cnf or status and of an element of aka_vcts', () => {
    const disclosure = (elements: unknown[]) => Buffer.from(JSON.stringify(elements)).toString('base64url');
    const digest = (encoded: string) => createHash('sha256').update(encoded).digest('base64url');
    const jwk = disclosure(['c2FsdC0x', 'jwk', { kty: 'EC' }]);
    expect(() => processDisclosures({ cnf: { _sd: [digest(jwk)] } }, [jwk])).toThrow(/a disclosure carries the subclaim jwk of cnf/);
    const idx = disclosure(['c2FsdC0y', 'idx', 7]);
    expect(() => processDisclosures({ status: { status_list: { uri: 'https://status.rp-test/1', _sd: [digest(idx)] } } }, [idx])).toThrow(/a disclosure carries the subclaim idx of status/);
    const type = disclosure(['c2FsdC0z', BASE]);
    expect(() => processDisclosures({ aka_vcts: [{ '...': digest(type) }] }, [type])).toThrow(/a disclosure carries an element of the claim aka_vcts/);
    // A decoy digest in such a claim is no Disclosure, and a subclaim of another claim may be disclosed.
    expect(processDisclosures({ cnf: { jwk: { kty: 'EC' }, _sd: ['ZGVjb3k'] }, address: { _sd: [digest(jwk)] } }, [jwk]).claims).toEqual({ cnf: { jwk: { kty: 'EC' } }, address: { jwk: { kty: 'EC' } } });
  });
});

describe('Type Metadata helpers', () => {
  it('disclosedTree marks what has a Disclosure of its own, and selectPath follows section 5.6.1.2', async () => {
    const credential = await issue();
    const [jwt, ...rest] = credential.split('~');
    const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString()) as Json;
    const tree = disclosedTree(payload, rest.slice(0, -1));
    const select = (path: (string | number | null)[]) => selectPath(tree, path);
    expect(select(['given_name']).selected.map((n) => [n.value, n.sd])).toEqual([['Erika', true]]);
    expect(select(['family_name']).selected.map((n) => [n.value, n.sd])).toEqual([['Mustermann', false]]);
    expect(select(['address', 'country']).selected.map((n) => [n.value, n.sd])).toEqual([['DE', false]]);
    expect(select(['nationalities', null]).selected.map((n) => [n.value, n.sd])).toEqual([['DE', true], ['FR', true]]);
    expect(select(['nationalities', 1]).selected.map((n) => n.value)).toEqual(['FR']);
    // An index that does not exist and a key that does not exist empty the selection without an error, and are
    // reported as removed; a null component over an empty array selects nothing and removes nothing.
    expect(select(['nationalities', 5])).toEqual({ selected: [], removed: true });
    expect(select(['degrees', null, 'name'])).toEqual({ selected: [], removed: true });
    expect(select(['nationalities', null]).removed).toBe(false);
    expect(selectPath(disclosedTree({ degrees: [] }, []), ['degrees', null, 'name'])).toEqual({ selected: [], removed: false });
    expect(select(['given_name', 'first']).error).toMatch(/component 2 \("first"\) selects a key of a value that is not an object/);
    expect(select(['address', 0]).error).toMatch(/selects an index of a value that is not an array/);
    // Registered claims of the issuer-signed payload are addressed the same way.
    expect(select(['cnf', 'jwk', 'kty']).selected.map((n) => n.value)).toEqual(['EC']);
  });

  it('typeMetadataDocumentProblems accepts the example structure and unknown members', () => {
    expect(typeMetadataDocumentProblems(childDocument())).toEqual([]);
    expect(typeMetadataDocumentProblems({ vct: VCT })).toEqual([]);
    expect(typeMetadataDocumentProblems({})).toEqual(['vct is missing or not a string']);
  });

  it('svgTemplateProblems reads placeholders in text content only', () => {
    const ids = new Set(['a', 'b_1']);
    expect(svgTemplateProblems('<svg><text>{{a}} and {{ b_1 }}</text></svg>', ids)).toEqual([]);
    expect(svgTemplateProblems('<svg><text>{{c}}</text><text>{{c}}</text></svg>', ids)).toEqual(['placeholder(s) {{c}} name no svg_id of the claim metadata']);
    expect(svgTemplateProblems('<svg><text>no placeholder</text></svg>', new Set())).toEqual([]);
  });
});
