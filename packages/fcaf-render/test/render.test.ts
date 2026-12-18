import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { ics } from '@eudi-pcaf/core';
import { baselineDefinitions, definitions, attestationProviderDefinitions } from '@eudi-pcaf/definitions';
import { describe, expect, it } from 'vitest';
import { compareOverlay, renderBaseline, renderTestCase, testCasePath } from '../src/index';

const overlay = fileURLToPath(new URL('../../../fcaf-overlay/docs/fcaf/', import.meta.url));

// The executable definitions are the source of truth: the committed overlay is exactly what they render to.
describe('FCAF rendering', () => {
  it('there are 121 baseline test cases, 435 further ones, and the 399 of RP_AP', () => {
    expect(baselineDefinitions).toHaveLength(121);
    expect(definitions).toHaveLength(955);
    expect(definitions.slice(0, 121)).toEqual(baselineDefinitions);
  });

  it('RP_AP holds the Q, PB and E variants of every RP_PP test case except _011, _044 and _050 to _052, _055 and _056 (PP-I), with the same number and format, and those of the 41 credential-level RP_WS test cases', () => {
    const pp = definitions.filter((d) => d.id.startsWith('RP_PP_') && !/_011[ab]_UF$/.test(d.id) && !/_044_UF$/.test(d.id) && !/_Revocation_05[012][ab](_UF)?$/.test(d.id) && !/_Revocation_05[56](_UF)?$/.test(d.id));
    const ws = [
      ...['SM_IssuerIntegrity_001_UF', 'SM_IssuerIntegrity_020_UF', 'SM_IssuerIntegrity_030a_UF', 'SM_IssuerIntegrity_030b_UF', 'SM_Validity_001_UF', 'SM_Validity_010_UF', 'SM_DeviceBinding_002_UF', 'SM_DeviceBinding_009_UF'],
      // Follow-up of the coverage audit (catalogue section 8.11).
      ...['002', '004', '005', '006', '026', '031a', '031b', '043a', '043b', '050', '051', '056', '057', '060', '061', '065a', '065b', '066'].map((n) => `SM_IssuerIntegrity_${n}_UF`),
      ...['003', '011', '021', '023', '029', '031'].map((n) => `SM_Validity_${n}_UF`),
      ...['001', '003', '010'].map((n) => `SM_DeviceBinding_${n}_UF`),
      'SM_SessionBinding_001_UF',
      // Review of the follow-up (catalogue section 8.12): the algorithm and the key of the issuer signature.
      ...['003', '036a', '036b', '058', '059'].map((n) => `SM_IssuerIntegrity_${n}_UF`),
    ];
    expect(ws).toHaveLength(41);
    const expected = [
      ...pp.flatMap((d) => ['Q', 'PB', 'E'].map((c) => d.id.replace(/^RP_PP_(.*_\d{3}[a-z]?)(_UF)?$/, `RP_AP_$1${c}$2`))),
      ...ws.flatMap((id) => ['Q', 'PB', 'E'].map((c) => `RP_AP_${id}`.replace(/(_\d{3}[a-z]?)(_UF)$/, `$1${c}$2`))),
    ];
    expect(attestationProviderDefinitions.map((d) => d.id)).toEqual(expected);
    expect(definitions.slice(-399)).toEqual(attestationProviderDefinitions);
  });

  it.each(definitions.map((d) => [d.id, d] as const))('%s renders to the committed FCAF test case', async (_id, definition) => {
    const committed = await readFile(`${overlay}${testCasePath(definition.id)}`, 'utf8');
    expect(renderTestCase(definition)).toBe(committed);
  });

  it('the whole overlay, shared pages included, equals the committed fcaf-overlay/docs/fcaf byte for byte', async () => {
    const files = await renderBaseline(definitions, baselineDefinitions);
    expect(await compareOverlay(files, overlay)).toEqual([]);
  });

  it('every ICS condition a definition can use is worded as in the Relying Party ICS', async () => {
    const icsPage = await readFile(`${overlay}ics-rp.md`, 'utf8');
    for (const condition of Object.values(ics)) expect(icsPage).toContain(`| ${condition.item} | ${condition.text} |`);
  });
});

// The overlay appends its rows to the FCAF references page; a key the FCAF page defines itself must not be added again.
describe('references page of the overlay', () => {
  const base = '# References\n\n| Reference | Version | Description |\n| --- | --- | --- |\n| [RFC7517] | - | JSON Web Key (JWK). |\n';

  it('appends the rows of the overlay to the table of the base page', async () => {
    const { appendReferences } = await import('../src/index');
    expect(appendReferences(base, '| [RFC8392] | - | CBOR Web Token (CWT). |\n')).toBe(`${base}| [RFC8392] | - | CBOR Web Token (CWT). |\n`);
  });

  it('fails on a reference key that the base page and the overlay both define', async () => {
    const { appendReferences } = await import('../src/index');
    expect(() => appendReferences(base, '| [RFC8392] | - | CWT. |\n| [RFC7517] | - | JWK. |\n')).toThrow('reference keys defined twice in references.md: [RFC7517]');
  });

  it('no reference key is defined twice in the rendered references pages, and the base pages are those of the pinned FCAF commit', async () => {
    for (const dir of ['fcaf-overlay', 'fcaf-overlay-issuer']) {
      const page = await readFile(fileURLToPath(new URL(`../../../${dir}/docs/fcaf/references.md`, import.meta.url)), 'utf8');
      const keys = [...page.matchAll(/^\| (\[[^\]]+\]) \|/gm)].map((m) => m[1]);
      expect(keys.filter((key, i) => keys.indexOf(key) !== i)).toEqual([]);
    }
    const pin = await readFile(fileURLToPath(new URL('../../../scripts/fcaf-upstream.sh', import.meta.url)), 'utf8');
    const submitted = /^SUBMITTED=([0-9a-f]{40})$/m.exec(pin)?.[1];
    expect(await readFile(fileURLToPath(new URL('../upstream/README.md', import.meta.url)), 'utf8')).toContain(`commit \`${submitted}\``);
  });
});
