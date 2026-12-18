// The issuer definitions are consistent: valid IDs, one definition per test case and variant, the variant's profiles
// in the profile applicability, and every configuration reference declared by the reference Provider's ICS.
import { readFileSync } from 'node:fs';
import { DPOP_INTEGRITY_IDS, defineIssuerTestCase, GRANT_FAULTS, ISSUER_OUTPUT_CHECKS, isExecutable, parseIssuerTestCaseId, SESSION_FAULTS, variantOf } from '@eudi-pcaf/core';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { executableIssuerDefinitions, issuerDefinitions } from '../src/index';

const eudiploIcs = parse(readFileSync(new URL('../../../adapters/issuer-eudiplo/ics.yaml', import.meta.url), 'utf8')) as { items: Record<string, unknown> };

describe('issuer definitions', () => {
  it('has PP_WS_IA_MainInteraction_001 in SD+PA as an executable positive control', () => {
    const control = executableIssuerDefinitions.find((d) => d.id === 'PP_WS_IA_MainInteraction_001' && variantOf(d) === 'SD+PA');
    expect(control?.control).toBeUndefined();
    expect(control?.steps.map((s) => s.expect.codes)).toEqual([['ISS']]);
  });

  it('has one definition per test case and variant, each with a valid ID', () => {
    const keys = issuerDefinitions.map((d) => `${d.id} ${variantOf(d)}`);
    expect(new Set(keys).size).toBe(keys.length);
    for (const definition of issuerDefinitions) expect(() => parseIssuerTestCaseId(definition.id)).not.toThrow();
  });

  it('refuses a variant whose profile is missing, and an RP ID', () => {
    const [definition] = issuerDefinitions;
    expect(() => defineIssuerTestCase({ ...definition, profile: [] })).toThrow(/needs the profile P-SD/);
    expect(() => defineIssuerTestCase({ ...definition, id: 'RP_WS_IA_MainInteraction_001a' })).toThrow(/not an issuer test case ID/);
  });

  it('names only configurations the reference ICS declares, in the test cases that apply to it', () => {
    const profiles = new Set((eudiploIcs as { profiles?: string[] }).profiles ?? []);
    // A variant whose profile the ICS does not declare (`MD` without `P-MD`) is NOT APPLICABLE, so its configuration is never resolved.
    for (const definition of issuerDefinitions.filter((d) => isExecutable(d) && d.profile.every((c) => profiles.has(c.equals)))) {
      for (const step of definition.steps) {
        if (step.run?.kind !== 'issuance') continue;
        for (const configuration of step.run.configurations) expect(eudiploIcs.items[configuration], configuration).toEqual(expect.any(String));
      }
    }
  });

  it('defines the 23 objectives of SM_Validity and DM_* (issue 21, catalogue section 8.7), each with CONF and one named check', () => {
    const area = issuerDefinitions.filter((d) => /^PP_WS_(SM_Validity|DM_)/.test(d.id));
    expect(new Set(area.map((d) => d.id)).size).toBe(23);
    const named = new Set<string>([...ISSUER_OUTPUT_CHECKS, 'status-reference']);
    for (const definition of area) {
      expect(definition.control, definition.id).toBeUndefined();
      for (const step of definition.steps) {
        expect(step.expect.codes, definition.id).toEqual(['CONF']);
        expect(step.expect.checks?.length, definition.id).toBe(1);
        expect(named.has(step.expect.checks?.[0] as string), definition.id).toBe(true);
      }
    }
  });

  it('has the mdoc positive control and both formats with one access token', () => {
    expect(executableIssuerDefinitions.some((d) => d.id === 'PP_WS_IA_MainInteraction_001' && variantOf(d) === 'MD+PA')).toBe(true);
    const both = executableIssuerDefinitions.find((d) => d.id === 'PP_WS_IA_MainInteraction_003' && variantOf(d) === 'PA');
    expect(both?.steps[0].run).toMatchObject({ kind: 'issuance', configurations: ['ICS-02.SD', 'ICS-02.MD'] });
  });
});

// Issue 20: IA_PreAuthorized and IA_AuthorizationCode.
describe('issuer definitions: grants', () => {
  const area = (prefix: string) => issuerDefinitions.filter((d) => d.id.startsWith(prefix));

  it('has the 5 test cases of IA_PreAuthorized in SD+PA and the 12 of IA_AuthorizationCode in SD+AC, all executable', () => {
    expect(area('PP_WS_IA_PreAuthorized_').map((d) => `${d.id} ${variantOf(d)}`)).toEqual(
      ['001_UF', '002_UF', '003_UF', '004_UF', '005_UF'].map((n) => `PP_WS_IA_PreAuthorized_${n} SD+PA`),
    );
    expect(area('PP_WS_IA_AuthorizationCode_').map((d) => `${d.id} ${variantOf(d)}`)).toEqual(
      ['001_UF', '002_UF', '003_UF', '004_UF', '005_UF', '006_UF', '007', '008_UF', '009_UF', '010', '011', '012_UF'].map((n) => `PP_WS_IA_AuthorizationCode_${n} SD+AC`),
    );
    for (const definition of [...area('PP_WS_IA_PreAuthorized_'), ...area('PP_WS_IA_AuthorizationCode_')]) {
      expect(isExecutable(definition), definition.id).toBe(true);
      expect(definition.control).toBe('PP_WS_IA_MainInteraction_001');
    }
  });

  it('has the positive control in SD+AC, and every grant fault the definitions name is of the variant’s grant', async () => {
    expect(executableIssuerDefinitions.some((d) => d.id === 'PP_WS_IA_MainInteraction_001' && variantOf(d) === 'SD+AC')).toBe(true);
    const { GRANT_FAULTS, isGrantFault } = await import('@eudi-pcaf/core');
    for (const definition of issuerDefinitions) {
      for (const step of definition.steps) {
        if (step.run?.kind !== 'issuance') continue;
        for (const fault of step.run.faults.filter(isGrantFault)) expect(GRANT_FAULTS[fault].grant, `${definition.id} ${fault}`).toBe(step.run.grant);
      }
    }
  });
});

// Issue 27: the Attestation Provider (AP_*): category variants of the PP_* test cases and the objectives from 100.
describe('issuer definitions: Attestation Provider', () => {
  const ap = issuerDefinitions.filter((d) => d.id.startsWith('AP_'));
  const pp = issuerDefinitions.filter((d) => d.id.startsWith('PP_'));
  const ids = (list: typeof issuerDefinitions) => new Set(list.map((d) => d.id));

  it('derives Q, PB and E of every PP_* test case not marked PID only, and none of the PID only ones', async () => {
    const { isPidOnly } = await import('../src/index');
    for (const definition of pp) {
      const apId = definition.id.replace(/^PP_/, 'AP_');
      for (const category of ['Q', 'PB', 'E']) {
        const found = ap.some((d) => d.id === apId && variantOf(d) === [variantOf(definition), category].filter((v) => v !== 'default').join('+'));
        expect(found, `${apId} ${category}`).toBe(!isPidOnly(definition.id));
      }
    }
    expect([...ids(ap)].some((id) => id.startsWith('AP_WS_DM_Pid'))).toBe(false);
  });

  it('gates the derived _UF test cases on the AP_* form of the control of the PID Provider test case, and takes POLICY (ICS-18) where a PID Provider rejects', () => {
    // The plain issuance, or the positive test case of the feature a negative switches on (encryption, batch, attestation proof).
    for (const definition of ap.filter((d) => d.control && !/_1\d\d(_UF)?$/.test(d.id))) {
      const source = pp.find((d) => d.id === definition.id.replace(/^AP_/, 'PP_'));
      expect(definition.control, definition.id).toBe((source?.control as string).replace(/^PP_/, 'AP_'));
      expect(definition.control, definition.id).toMatch(/^AP_/);
    }
    const policy = ap.find((d) => d.id === 'AP_WS_SM_KeyAttestation_009_UF' && variantOf(d) === 'SD+PA+Q');
    const issuances = policy?.steps.filter((s) => s.run?.kind === 'issuance') ?? [];
    expect(issuances.length).toBeGreaterThan(0);
    // Every stimulus a specification has a Provider refuse is POLICY; the last one (an `iat` in the future) is recorded.
    for (const step of issuances.slice(0, -1)) expect(step.expect).toMatchObject({ codes: ['POLICY'], policy: 'ICS-18' });
    expect(issuances.at(-1)?.expect.codes).toEqual(['INFO']);
    expect(issuances.slice(0, -1).some((step) => step.expect.acceptRecorded)).toBe(false);
    const values = ap.find((d) => d.id === 'AP_WS_SM_Revocation_008' && variantOf(d) === 'SD+PA+E');
    expect(values?.steps.flatMap((s) => s.expect.checks ?? [])).toContain('attestation-values');
    // The texts written for the test case (not the ICS questions of the profile applicability) name no PID Provider.
    const texts = ap.flatMap((d) => [d.objective, ...d.preconditions, ...(d.comments ?? []), ...d.steps.flatMap((st) => [st.text, st.expect.text, ...(st.expect.checks ?? [])])]);
    expect(texts.filter((t) => /PID Provider|`PP-T`|pid-values/.test(t))).toEqual([]);
  });

  it('defines the 22 objectives from 100, in the categories their Var column allows', () => {
    const objectives = ap.filter((d) => /_1\d\d(_UF)?$/.test(d.id));
    expect([...ids(objectives)].sort()).toEqual(
      [
        ...['100', '101', '102', '103'].map((n) => `AP_WS_MS_Metadata_${n}`),
        ...['100', '101_UF', '102', '103', '104_UF', '105_UF'].map((n) => `AP_WS_SM_KeyAttestation_${n}`),
        ...['100', '101', '102', '103'].map((n) => `AP_WS_SM_Revocation_${n}`),
        ...['100', '101', '102', '103', '104', '105', '106', '107'].map((n) => `AP_WS_DM_Rulebook_${n}`),
      ].sort(),
    );
    const categories = (id: string) => [...new Set(objectives.filter((d) => d.id === id).map((d) => variantOf(d).split('+').at(-1)))].sort();
    expect(categories('AP_WS_MS_Metadata_103')).toEqual(['PB', 'Q']);
    expect(categories('AP_WS_SM_Revocation_103')).toEqual(['E']);
    expect(categories('AP_WS_DM_Rulebook_102')).toEqual(['Q']);
    expect(categories('AP_WS_DM_Rulebook_100')).toEqual(['E', 'PB', 'Q']);
  });

  // F-052a: a device-bound Attestation Provider gets the request without KA that `PP_WS_SM_KeyAttestation_002_UF` is for a PID.
  it('sends a device-bound Attestation Provider a credential request without KA, gated on the device-bound positive test case', () => {
    const missing = ap.filter((d) => d.id === 'AP_WS_SM_KeyAttestation_104_UF');
    expect(missing.map(variantOf).sort()).toEqual(['SD+PA+E', 'SD+PA+PB', 'SD+PA+Q']);
    for (const definition of missing) {
      expect(definition.control).toBe('AP_WS_SM_KeyAttestation_100');
      expect(definition.profile.map((c) => c.equals)).toContain('P-DB');
      expect(definition.steps.map((s) => [s.run?.kind === 'issuance' ? s.run.faults : [], s.expect.codes])).toEqual([[['ka.missing'], ['REJ:invalid_proof']]]);
      expect(ap.some((d) => d.id === definition.control && variantOf(d) === variantOf(definition) && !d.control)).toBe(true);
    }
    expect(ap.some((d) => d.id === 'AP_WS_SM_KeyAttestation_002_UF')).toBe(false);
  });

  it('runs type-metadata for an attestation in SD-JWT VC (AP_WS_DM_Rulebook_103)', () => {
    const typeMetadata = ap.filter((d) => d.id === 'AP_WS_DM_Rulebook_103');
    expect(typeMetadata.map(variantOf).sort()).toEqual(['SD+PA+E', 'SD+PA+PB', 'SD+PA+Q']);
    for (const definition of typeMetadata) expect(definition.steps.map((s) => [s.expect.codes, s.expect.checks])).toEqual([[['CONF'], ['type-metadata']]]);
  });

  it('names only configurations the reference ICS declares for the category', () => {
    const categories = (eudiploIcs as { categories?: Record<string, { profiles: string[]; items?: Record<string, unknown> }> }).categories ?? {};
    for (const definition of ap.filter(isExecutable)) {
      const category = variantOf(definition).split('+').at(-1) as string;
      const ics = categories[category];
      expect(ics, category).toBeDefined();
      if (!definition.profile.every((c) => ics.profiles.includes(c.equals))) continue;
      for (const step of definition.steps) {
        if (step.run?.kind !== 'issuance') continue;
        for (const configuration of step.run.configurations) expect({ ...eudiploIcs.items, ...ics.items }[configuration], `${definition.id} ${configuration}`).toEqual(expect.any(String));
      }
    }
  });
});

// F10 and F3 of the coverage audit: the control of a negative is the positive test of the same feature, in the same variant.
describe('issuer definitions: positive controls', () => {
  const pp = issuerDefinitions.filter((d) => d.id.startsWith('PP_'));
  const find = (id: string) => pp.filter((d) => d.id === id);

  it('gates a negative that switches on a second feature on the positive test case of that feature', () => {
    const expected: Record<string, string> = {
      PP_WS_SH_Encryption_002_UF: 'PP_WS_SH_Encryption_001',
      PP_WS_SH_Encryption_003_UF: 'PP_WS_SH_Encryption_001',
      PP_WS_IA_Batch_003_UF: 'PP_WS_IA_Batch_001',
      PP_WS_IA_Batch_004_UF: 'PP_WS_IA_Batch_001',
      PP_WS_IA_Batch_005_UF: 'PP_WS_IA_Batch_001',
      PP_WS_SM_KeyAttestation_007_UF: 'PP_WS_SM_KeyAttestation_001',
    };
    for (const [id, control] of Object.entries(expected)) {
      const definitions = find(id);
      expect(definitions.length, id).toBeGreaterThan(0);
      for (const definition of definitions) {
        expect(definition.control, id).toBe(control);
        // The control exists in the same variant, is itself not gated, and needs no profile the negative does not need.
        const positive = pp.find((d) => d.id === control && variantOf(d) === variantOf(definition));
        expect(positive, `${control} ${variantOf(definition)}`).toBeDefined();
        expect(positive?.control).toBeUndefined();
        const needed = new Set(definition.profile.map((c) => c.equals));
        expect(positive?.profile.every((c) => needed.has(c.equals)), id).toBe(true);
        expect(definition.preconditions.join(' ')).toContain(`positive control \`${control}\``);
      }
    }
  });

  it('every control named by a definition has an executable definition in the same variant', () => {
    for (const definition of issuerDefinitions.filter((d) => d.control)) {
      const controls = Array.isArray(definition.control) ? definition.control : [definition.control as string];
      for (const control of controls) {
        expect(executableIssuerDefinitions.some((d) => d.id === control && variantOf(d) === variantOf(definition)), `${definition.id} ${variantOf(definition)}: ${control}`).toBe(true);
      }
    }
  });

  it('refuses a control the preconditions do not name', () => {
    const [negative] = find('PP_WS_SH_Encryption_002_UF');
    expect(() => defineIssuerTestCase({ ...negative, control: 'PP_WS_IA_MainInteraction_001' })).toThrow(/differs from the controls the preconditions name/);
  });

  it('PP_WS_SM_TokenBinding_005_UF isolates the replay with a second request that differs in the DPoP proof only', () => {
    const [replay] = find('PP_WS_SM_TokenBinding_005_UF');
    expect(replay.steps.map((s) => [s.run, s.expect.codes])).toEqual([
      [expect.objectContaining({ kind: 'issuance', faults: [] }), ['ISS']],
      [{ kind: 'token-reuse', artifact: 'access-token', ofStep: 1 }, ['INFO']],
      // RFC 9449 section 11.1: servers "can" store the jti; no MUST, so the replay is recorded.
      [{ kind: 'token-reuse', artifact: 'dpop-proof', ofStep: 1, controlStep: 2 }, ['INFO']],
    ]);
  });

  it('the deferred negatives run a completed deferred issuance first', () => {
    for (const id of ['PP_WS_IA_Deferred_002_UF', 'PP_WS_IA_Deferred_003_UF']) {
      const [definition] = find(id);
      expect(definition.steps[0].run).toMatchObject({ kind: 'issuance', deferred: true, faults: [] });
      expect(definition.steps[0].expect.codes).toEqual(['ISS']);
    }
    expect(find('PP_WS_IA_Deferred_002_UF')[0].steps.slice(1).map((s) => s.expect.codes)).toEqual([['REJ:invalid_transaction_id'], ['REJ:invalid_transaction_id']]);
  });

  it('PP_WS_SH_Encryption_001 asserts that the response was encrypted as requested', () => {
    const [encrypted] = find('PP_WS_SH_Encryption_001');
    expect(encrypted.steps[0].expect).toMatchObject({ codes: ['ISS', 'CONF'], checks: ['response-encrypted'] });
  });
});

// Coverage audit, issuer catalogue section 8.5: wallet attestation, key attestation and proof negatives.
describe('issuer definitions: attestation and proof negatives (catalogue section 8.5)', () => {
  const pp = issuerDefinitions.filter((d) => d.id.startsWith('PP_'));
  const ap = issuerDefinitions.filter((d) => d.id.startsWith('AP_'));
  const of = (id: string, variant = 'SD+PA') => pp.find((d) => d.id === id && variantOf(d) === variant);
  const faultsOf = (definition: (typeof pp)[number] | undefined) => (definition?.steps ?? []).flatMap((s) => (s.run?.kind === 'issuance' ? s.run.faults : []));

  it('runs the client attestation negatives in the authorization code flow, gated on the positive control of that flow', () => {
    const ac = pp.filter((d) => d.id.startsWith('PP_WS_SM_ClientAttestation_') && variantOf(d) === 'SD+AC');
    expect(ac.length).toBe(26);
    for (const definition of ac) {
      expect(definition.profile.map((c) => c.equals), definition.id).toContain('P-AC');
      for (const step of definition.steps) if (step.run?.kind === 'issuance') expect(step.run.grant, definition.id).toBe('authorization_code');
      // The pre-authorized code variant stays, with the same steps and the same shared fields (one page per test case).
      const pa = of(definition.id);
      expect(pa?.steps.length, definition.id).toBe(definition.steps.length);
      expect(pa?.references, definition.id).toEqual(definition.references);
      if (definition.id.endsWith('_UF')) expect(pp.some((d) => d.id === definition.control && variantOf(d) === 'SD+AC' && !d.control), definition.id).toBe(true);
    }
    // A fault of the WIA or its PoP is expected to be refused by the pushed authorization request.
    const bitflip = of('PP_WS_SM_ClientAttestation_003_UF', 'SD+AC');
    expect(bitflip?.steps[0].expect.codes).toEqual(['REJ:invalid_client']);
    expect(bitflip?.steps[0].expect.text).toMatch(/refuses the pushed authorization request/);
    expect(bitflip?.objective).toMatch(/at the pushed authorization request endpoint/);
    expect(of('PP_WS_SM_ClientAttestation_003_UF')?.steps[0].expect.text).not.toMatch(/pushed authorization request/);
  });

  it('applies one fault per step, and gives every REJ step of these test cases an error code or the reason it has none', () => {
    const added = pp.filter((d) => /^PP_WS_SM_(ClientAttestation_0(1[7-9]|2\d)|KeyAttestation_0(1[4-9]|2[0-5])|ProofOfPossession_01[1-4])/.test(d.id));
    expect(new Set(added.map((d) => d.id)).size).toBe(29);
    for (const definition of added) {
      for (const step of definition.steps) if (step.run?.kind === 'issuance') expect(step.run.faults.length, definition.id).toBeLessThanOrEqual(1);
      expect(definition.references.length, definition.id).toBeGreaterThan(1);
    }
  });

  it('names the error code of a WIA or PoP fault only where one code describes it', () => {
    const outline = (id: string, variant: string) => of(id, variant)?.steps.map((s) => [s.run?.kind === 'issuance' ? s.run.faults[0] : undefined, s.expect.codes.join('|'), s.expect.oneOf === true]);
    for (const variant of ['SD+PA', 'SD+AC']) {
      // No JWT of three parts: `invalid_client` and `invalid_request` both describe it, so no code is named. The
      // default of `clientRejected` gave these steps `REJ:invalid_client` (issuer catalogue section 8.10).
      expect(outline('PP_WS_SM_ClientAttestation_023_UF', variant), variant).toEqual(['wia.two-part', 'wia.four-part', 'wia-pop.two-part', 'wia-pop.four-part'].map((fault) => [fault, 'REJ', false]));
      // The unsecured JWT has no signature part: a Provider may refuse the header value as malformed.
      expect(outline('PP_WS_SM_ClientAttestation_021_UF', variant), variant).toEqual([
        ['wia.alg-none', 'REJ:invalid_client|REJ:invalid_request', true],
        ['wia.rs256', 'INFO', false],
        ['wia-pop.alg-none', 'REJ:invalid_client|REJ:invalid_request', true],
        ['wia-pop.hs256', 'REJ:invalid_client', false],
        ['wia-pop.es256k', 'REJ:invalid_client', false],
      ]);
    }
    const text = (variant: string, step: number) => of('PP_WS_SM_ClientAttestation_021_UF', variant)?.steps[step].expect.text;
    expect(text('SD+PA', 0)).toMatch(/no credential and no token for the request.*`invalid_client` or `invalid_request`/);
    expect(text('SD+AC', 0)).toMatch(/refuses the pushed authorization request.*`invalid_client` or `invalid_request`/);
    expect(of('PP_WS_SM_ClientAttestation_023_UF', 'SD+AC')?.steps[0].expect.text).toMatch(/refuses the pushed authorization request.*OAuth error object: it issues no/);
    expect(of('PP_WS_SM_ClientAttestation_023_UF')?.steps[0].expect.text).not.toMatch(/`error`/);
  });

  it('records, without a verdict, what no specification has the Provider refuse', () => {
    const info = (id: string, fault: string) => of(id)?.steps.find((s) => s.run?.kind === 'issuance' && (s.run.faults as string[]).includes(fault))?.expect.codes;
    expect(info('PP_WS_SM_ClientAttestation_018_UF', 'wia.x5c-with-anchor')).toEqual(['INFO']);
    expect(info('PP_WS_SM_ClientAttestation_018_UF', 'wia.signer-cert-key-agreement')).toEqual(['INFO']);
    expect(info('PP_WS_SM_KeyAttestation_015_UF', 'ka.x5c-with-anchor')).toEqual(['INFO']);
    expect(info('PP_WS_SM_KeyAttestation_019_UF', 'ka.iat-future')).toEqual(['INFO']);
    expect(info('PP_WS_SM_ClientAttestation_029_UF', 'wia.exp-within-skew')).toEqual(['INFO']);
    // A WIA signed with RS256: TS3 section 2.6 binds the Wallet Provider that signs (issuer catalogue section 8.10).
    expect(info('PP_WS_SM_ClientAttestation_021_UF', 'wia.rs256')).toEqual(['INFO']);
    expect(info('PP_WS_SM_ClientAttestation_029_UF', 'wia.exp-beyond-skew')).toEqual(['REJ:invalid_client']);
    expect(info('PP_WS_SM_ProofOfPossession_014_UF', 'proof.iat-within-skew')).toEqual(['INFO']);
    // A suspended Wallet Instance or WSCD: TS3 defines revocation only.
    for (const id of ['PP_WS_SM_ClientAttestation_028_UF', 'PP_WS_SM_KeyAttestation_021_UF']) {
      expect(of(id)?.steps.map((s) => [s.run?.kind === 'wallet-event' ? s.run.event : s.run?.kind, s.expect.codes])).toEqual([
        [id.includes('Client') ? 'suspend-instance' : 'suspend-wscd', ['INFO']],
        ['issuance', ['INFO']],
      ]);
    }
  });

  it('gates the intermediate CA negatives on the positive test case of the same Wallet Unit', () => {
    for (const [negative, positive] of [
      ['PP_WS_SM_ClientAttestation_020_UF', 'PP_WS_SM_ClientAttestation_019'],
      ['PP_WS_SM_KeyAttestation_017_UF', 'PP_WS_SM_KeyAttestation_016'],
    ]) {
      const definition = of(negative);
      expect(definition?.control).toBe(positive);
      expect(definition?.steps.every((s) => s.run?.kind === 'issuance' && s.run.walletUnit === 'CW-I')).toBe(true);
      expect(of(positive)?.steps.map((s) => [s.run?.kind === 'issuance' ? s.run.walletUnit : undefined, s.expect.codes])).toEqual([['CW-I', ['ISS']]]);
      expect(of(positive)?.control).toBeUndefined();
    }
  });

  it('runs the KA negatives as the attestation proof type, gated on the test case that shows the Provider accepts it', () => {
    for (const id of ['PP_WS_SM_KeyAttestation_022_UF', 'PP_WS_SM_KeyAttestation_023_UF', 'PP_WS_SM_KeyAttestation_024_UF']) {
      const definition = of(id);
      expect(definition?.control, id).toBe('PP_WS_SM_KeyAttestation_001');
      const negatives = (definition?.steps ?? []).filter((s) => s.run?.kind === 'issuance' && s.expect.codes.some((c) => c.startsWith('REJ')));
      expect(negatives.length, id).toBeGreaterThan(0);
      for (const step of negatives) expect(step.run, id).toMatchObject({ kind: 'issuance', proofType: 'attestation' });
    }
    expect(faultsOf(of('PP_WS_SM_KeyAttestation_022_UF'))).toEqual([
      'ka.signature-bitflip',
      'ka.signer-ca-x',
      'ka.signer-pp-a',
      'ka.signer-wp-w',
      'ka.exp-past',
      'ka.iat-future',
      'ka.typ-jwt',
      'ka.alg-none',
      'ka.nonce-random',
      'ka.nonce-other-session',
      'ka.nonce-replayed',
    ]);
    // A nonce the Provider never issued is refused; one it issued, to another session or for an earlier request, is recorded.
    expect(
      of('PP_WS_SM_KeyAttestation_022_UF')
        ?.steps.slice(-3)
        .map((s) => s.expect.codes),
    ).toEqual([['REJ:invalid_nonce', 'REJ:invalid_proof'], ['INFO'], ['INFO']]);
    // The control accepts a KA as the attestation proof type in its second step.
    expect(of('PP_WS_SM_KeyAttestation_001')?.steps[1].run).toMatchObject({ proofType: 'attestation', faults: [] });
    // The Attestation Provider's level test with that proof type, gated on the AP form of the same control.
    const levels = ap.filter((d) => d.id === 'AP_WS_SM_KeyAttestation_105_UF');
    expect(levels.map(variantOf).sort()).toEqual(['SD+PA+E', 'SD+PA+PB', 'SD+PA+Q']);
    for (const definition of levels) {
      expect(definition.control).toBe('AP_WS_SM_KeyAttestation_001');
      for (const step of definition.steps) expect(step.run).toMatchObject({ kind: 'issuance', proofType: 'attestation' });
    }
    expect(ap.some((d) => d.id === 'AP_WS_SM_KeyAttestation_024_UF')).toBe(false);
  });

  it('gives an Attestation Provider POLICY (ICS-18) where the WIA or KA carries no status it can check', () => {
    for (const id of ['AP_WS_SM_ClientAttestation_027_UF', 'AP_WS_SM_KeyAttestation_020_UF']) {
      const definition = ap.find((d) => d.id === id && variantOf(d) === 'SD+PA+Q');
      expect(definition?.steps.map((s) => s.expect.codes), id).toEqual([['POLICY'], ['POLICY']]);
      // Review of 2026-12-18 (catalogue section 8.9): the attestation without the status claim is one no requirement has
      // an Attestation Provider issue for, so with `accept` its outcome is recorded; the index outside the list is a
      // status that cannot be obtained, and follows the policy in full.
      expect(definition?.steps.map((s) => s.expect.acceptRecorded === true), id).toEqual([true, false]);
    }
    // A status list that is a decompression bomb cannot be used either (decision 2).
    const bomb = ap.find((d) => d.id === 'AP_WS_SH_Encoding_005_UF' && variantOf(d) === 'SD+PA+Q');
    expect(bomb?.steps.map((s) => s.expect.codes)).toEqual([['INFO'], ['POLICY']]);
    expect(of('PP_WS_SH_Encoding_005_UF')?.steps.map((s) => s.expect.codes)).toEqual([['INFO'], ['REJ']]);
    expect(of('PP_WS_SM_ClientAttestation_027_UF')?.steps.map((s) => s.expect.codes)).toEqual([['REJ'], ['REJ']]);
  });

  it('sends the proofs faults one at a time, the two proof types with a KA that carries the c_nonce', () => {
    expect(faultsOf(of('PP_WS_SM_ProofOfPossession_011_UF'))).toEqual(['proof.proofs-missing', 'proof.proofs-jwt-empty']);
    expect(of('PP_WS_SM_ProofOfPossession_011_UF')?.steps.map((s) => s.expect.codes)).toEqual([['REJ:invalid_proof'], ['REJ:invalid_proof', 'REJ:invalid_credential_request']]);
    const both = of('PP_WS_SM_ProofOfPossession_012_UF')?.steps.at(-1);
    expect(both?.run).toMatchObject({ faults: ['proof.jwt-and-attestation'], keyAttestationNonce: true });
    expect(both?.expect).toMatchObject({ codes: ['REJ:invalid_proof', 'REJ:invalid_credential_request'], oneOf: true });
  });
});

// Coverage audit, issuer catalogue section 8.6: tokens, DPoP and grants.
describe('issuer definitions: tokens, DPoP and grants (catalogue section 8.6)', () => {
  const pp = issuerDefinitions.filter((d) => d.id.startsWith('PP_'));
  const ap = issuerDefinitions.filter((d) => d.id.startsWith('AP_'));
  const of = (id: string, variant = 'SD+PA') => pp.find((d) => d.id === id && variantOf(d) === variant);
  type Step = NonNullable<ReturnType<typeof of>>['steps'][number];
  const faultOf = (step: Step) => (step.run?.kind === 'issuance' ? step.run.faults[0] : step.run?.kind === 'notification' || step.run?.kind === 'token-reuse' ? step.run.faults?.[0] : undefined);
  const outline = (id: string, variant?: string) => (of(id, variant)?.steps ?? []).map((s) => [faultOf(s) ?? s.run?.kind, s.expect.codes.join('+')]);
  const ADDED = [
    'PP_WS_SM_TokenBinding_008_UF',
    'PP_WS_SM_TokenBinding_009_UF',
    'PP_WS_SM_TokenBinding_010_UF',
    'PP_WS_SM_TokenBinding_011_UF',
    'PP_WS_SM_TokenBinding_012_UF',
    'PP_WS_IA_Deferred_004_UF',
    'PP_WS_IA_Deferred_005_UF',
    'PP_WS_IA_Notification_004_UF',
    'PP_WS_IA_Notification_005_UF',
    'PP_WS_IA_Reissuance_006_UF',
    'PP_WS_IA_Reissuance_007_UF',
    'PP_WS_IA_Reissuance_008_UF',
    'PP_WS_IA_Reissuance_009_UF',
    'PP_WS_IA_AuthorizationCode_008_UF',
    'PP_WS_IA_AuthorizationCode_009_UF',
    'PP_WS_IA_AuthorizationCode_010',
    'PP_WS_IA_PreAuthorized_005_UF',
    'PP_WS_SM_ProofOfPossession_015_UF',
    'PP_WS_SH_Encryption_004_UF',
    'PP_WS_MS_Metadata_014',
    'PP_WS_MS_Offer_005',
  ];

  it('adds 21 objectives, each executable, with an Attestation Provider form, and one fault per step', async () => {
    const { isSessionFault, sessionFaultInfo } = await import('@eudi-pcaf/core');
    for (const id of ADDED) {
      const definitions = pp.filter((d) => d.id === id);
      expect(definitions.length, id).toBeGreaterThan(0);
      for (const definition of definitions) {
        expect(isExecutable(definition), id).toBe(true);
        expect(definition.references.length, id).toBeGreaterThan(0);
        // None is PID only: the Attestation Provider form exists in the three categories.
        expect(ap.filter((d) => d.id === id.replace(/^PP_/, 'AP_') && variantOf(d).startsWith(variantOf(definition) === 'default' ? '' : `${variantOf(definition)}+`)).length, id).toBe(3);
        for (const step of definition.steps) {
          const faults = step.run?.kind === 'issuance' ? step.run.faults : step.run?.kind === 'notification' || step.run?.kind === 'token-reuse' ? (step.run.faults ?? []) : [];
          expect(faults.length, id).toBeLessThanOrEqual(1);
          // A stimulus no specification has the Provider refuse is recorded, and nothing else is.
          const fault = faults[0];
          if (fault && isSessionFault(fault)) expect(step.expect.codes.includes('INFO'), `${id} ${fault}`).toBe(sessionFaultInfo(fault).recorded === true);
        }
      }
    }
  });

  it('sends each new session fault in the test case its registry entry names, at the request it names', async () => {
    const { SESSION_FAULTS } = await import('@eudi-pcaf/core');
    const used = new Map<string, string[]>();
    for (const definition of pp) for (const step of definition.steps) if (faultOf(step)) used.set(faultOf(step) as string, [...(used.get(faultOf(step) as string) ?? []), definition.id]);
    for (const [fault, info] of Object.entries(SESSION_FAULTS)) {
      expect(used.get(fault), fault).toBeDefined();
      for (const testCase of info.testCases) expect(used.get(fault), fault).toContain(testCase);
    }
  });

  it('the access token: absent, unknown, changed, foreign and expired, at the credential, deferred and notification endpoints', () => {
    expect(outline('PP_WS_SM_TokenBinding_008_UF')).toEqual([
      ['access-token.missing', 'REJ'],
      ['access-token.random', 'REJ'],
      ['access-token.tampered', 'REJ'],
      ['issuance', 'CONF'],
      ['access-token.foreign', 'REJ'],
      // Issuer catalogue section 8.8: the access token in the query of the request URL.
      ['access-token.in-query', 'REJ'],
    ]);
    expect(of('PP_WS_SM_TokenBinding_008_UF')?.steps[5].expect).toMatchObject({ codes: ['REJ'], errorObjectOptional: true });
    expect(of('PP_WS_SM_TokenBinding_008_UF')?.references).toContain('[FAPI 2.0 Security Profile] section 5.3.4');
    // `CW-2` stops after the token response: its access token is unused when `CW-1` presents it, so a Provider that
    // serves one credential request per access token has no second reason to refuse it.
    expect(of('PP_WS_SM_TokenBinding_008_UF')?.steps[3].run).toMatchObject({ kind: 'issuance', walletUnit: 'CW-2', stopAfterToken: true, faults: [] });
    // A request without authentication information needs no error object (RFC 6750 section 3.1).
    for (const [id, index] of [['PP_WS_SM_TokenBinding_008_UF', 0], ['PP_WS_IA_Deferred_004_UF', 1], ['PP_WS_IA_Notification_004_UF', 2]] as const) {
      expect(of(id)?.steps[index].expect, id).toMatchObject({ codes: ['REJ'], errorObjectOptional: true });
    }
    expect(outline('PP_WS_IA_Deferred_004_UF')).toEqual([
      ['issuance', 'ISS'],
      ['access-token.deferred-missing', 'REJ'],
      ['access-token.deferred-random', 'REJ'],
      ['access-token.deferred-tampered', 'REJ'],
      ['access-token.deferred-expired', 'REJ'],
    ]);
    expect(outline('PP_WS_IA_Notification_004_UF')).toEqual([
      ['issuance', 'ISS'],
      ['notification', 'CONF'],
      ['access-token.notification-missing', 'REJ'],
      ['access-token.notification-random', 'REJ'],
      ['access-token.notification-tampered', 'REJ'],
      ['issuance', 'ISS'],
      ['notification.id-foreign', 'INFO'],
      ['access-token.notification-expired', 'REJ'],
    ]);
  });

  it('the DPoP proof: its integrity at the credential endpoint, its binding at every other endpoint', () => {
    expect(outline('PP_WS_SM_TokenBinding_009_UF').map(([fault]) => fault)).toEqual(['dpop.signature-bitflip', 'dpop.alg-none', 'dpop.hs256', 'dpop.typ-jwt', 'dpop.jwk-private', 'dpop.jwk-missing']);
    expect(outline('PP_WS_SM_TokenBinding_010_UF').map(([fault]) => fault)).toEqual(['dpop.iat-future', 'dpop.iat-missing', 'dpop.jti-missing']);
    // RFC 9449 section 5 names invalid_dpop_proof at the token endpoint; no code is named for an absent proof.
    expect(outline('PP_WS_SM_TokenBinding_011_UF')).toEqual([
      ['dpop.token-missing', 'REJ'],
      ['dpop.token-htm-wrong', 'REJ:invalid_dpop_proof'],
      ['dpop.token-htu-wrong', 'REJ:invalid_dpop_proof'],
      ['issuance', 'ISS'],
      ['dpop.token-jti-replayed', 'INFO'],
    ]);
    // The pushed authorization request exists in the authorization code flow only.
    expect(pp.filter((d) => d.id === 'PP_WS_SM_TokenBinding_012_UF').map(variantOf)).toEqual(['SD+AC']);
    expect(outline('PP_WS_SM_TokenBinding_012_UF', 'SD+AC')).toEqual([
      ['dpop.par-htm-wrong', 'REJ'],
      ['dpop.par-htu-wrong', 'REJ'],
      ['dpop.token-other-key', 'REJ'],
    ]);
    expect(of('PP_WS_SM_TokenBinding_012_UF', 'SD+AC')?.control).toBe('PP_WS_IA_MainInteraction_001');
    const binding = ['missing', 'other-key', 'htm-wrong', 'htu-wrong', 'ath-missing', 'ath-wrong'];
    expect(outline('PP_WS_IA_Deferred_005_UF')).toEqual([['issuance', 'ISS'], ...binding.map((b) => [`dpop.deferred-${b}`, 'REJ'])]);
    expect(outline('PP_WS_IA_Notification_005_UF')).toEqual([['issuance', 'ISS'], ['notification', 'CONF'], ...binding.map((b) => [`dpop.notification-${b}`, 'REJ']), ['dpop.notification-jti-replayed', 'INFO']]);
    expect(outline('PP_WS_IA_Reissuance_009_UF')).toEqual([
      ['issuance', 'ISS'],
      ['dpop.refresh-missing', 'REJ'],
      ['dpop.refresh-htm-wrong', 'REJ:invalid_dpop_proof'],
      ['dpop.refresh-htu-wrong', 'REJ:invalid_dpop_proof'],
      ['token-reuse', 'ISS'],
      ['dpop.refresh-jti-replayed', 'INFO'],
    ]);
  });

  it('the refresh token: unknown, expired, replaced, and without client authentication; no variant with another DPoP key (catalogue section 8.3)', () => {
    expect(outline('PP_WS_IA_Reissuance_006_UF')).toEqual([
      ['issuance', 'ISS'],
      ['refresh.token-unknown', 'REJ:invalid_grant'],
      ['token-reuse', 'ISS'],
      ['issuance', 'ISS'],
      ['refresh.token-expired', 'REJ:invalid_grant'],
    ]);
    expect(of('PP_WS_IA_Reissuance_007_UF')?.steps.map((s) => [s.run, s.expect.codes])).toEqual([
      [expect.objectContaining({ kind: 'issuance', faults: [] }), ['ISS']],
      [{ kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 }, ['ISS']],
      // RFC 6749 section 6: the authorization server MAY revoke the old refresh token; recorded.
      [{ kind: 'token-reuse', artifact: 'refresh-token-rotated', ofStep: 1, controlStep: 2 }, ['INFO']],
    ]);
    expect(outline('PP_WS_IA_Reissuance_008_UF')).toEqual([
      ['issuance', 'ISS'],
      ['refresh.client-attestation-missing', 'REJ:invalid_client'],
      ['refresh.wia-pop-missing', 'REJ:invalid_client'],
      ['token-reuse', 'ISS'],
    ]);
    const faults = pp.flatMap((d) => d.steps.map(faultOf)).filter(Boolean) as string[];
    expect(faults.filter((f) => /refresh.*other-key/.test(f))).toEqual([]);
  });

  it('codes and PAR: unknown and expired codes, the request_uri and its client, PKCE without a method', () => {
    expect(outline('PP_WS_IA_AuthorizationCode_008_UF', 'SD+AC')).toEqual([
      ['token-request.authorization-code-unknown', 'REJ:invalid_grant'],
      ['token-request.authorization-code-expired', 'REJ:invalid_grant'],
    ]);
    expect(outline('PP_WS_IA_AuthorizationCode_009_UF', 'SD+AC')).toEqual([
      ['authorization.request-uri-forged', 'REJ'],
      ['authorization.client-id-other', 'REJ'],
      ['authorization.client-id-missing', 'REJ'],
    ]);
    expect(outline('PP_WS_IA_AuthorizationCode_002_UF', 'SD+AC').map(([fault]) => fault)).toEqual(['authorization.pkce-missing', 'authorization.pkce-plain', 'authorization.pkce-method-missing']);
    expect(outline('PP_WS_IA_PreAuthorized_005_UF')).toEqual([['token-request.pre-authorized-code-unknown', 'REJ:invalid_grant']]);
  });

  it('requests by scope in a valid flow, and checks that the metadata offers a scope', () => {
    const byScope = of('PP_WS_IA_AuthorizationCode_010', 'SD+AC');
    expect(byScope?.steps.map((s) => [s.run, s.expect.codes])).toEqual([[expect.objectContaining({ kind: 'issuance', grant: 'authorization_code', authorizationBy: 'scope', faults: [] }), ['ISS']]]);
    expect(of('PP_WS_MS_Metadata_014', 'default')?.steps[0].expect).toMatchObject({ codes: ['CONF'], checks: ['metadata-scope'] });
    for (const variant of ['SD+PA', 'SD+AC']) expect(of('PP_WS_MS_Offer_005', variant)?.steps.map((s) => s.expect.checks)).toEqual([['offer-link'], ['offer-link']]);
  });

  it('records what OpenID4VCI leaves to the Provider: an old c_nonce, and a request in the clear', () => {
    expect(outline('PP_WS_SM_ProofOfPossession_015_UF')).toEqual([['proof.nonce-expired', 'INFO']]);
    expect(outline('PP_WS_SH_Encryption_004_UF')).toEqual([
      ['encryption.request-jwe-corrupted', 'REJ'],
      ['encryption.request-in-clear', 'INFO'],
      ['encryption.request-not-encrypted', 'INFO'],
    ]);
    expect(of('PP_WS_SH_Encryption_004_UF')?.control).toBe('PP_WS_SH_Encryption_001');
    // The request in the clear to a Provider that requires encryption is the plain request: no encryption option.
    expect(of('PP_WS_SH_Encryption_004_UF')?.steps.map((s) => (s.run?.kind === 'issuance' ? (s.run.encryption ?? false) : undefined))).toEqual([true, true, false]);
  });
});

// Catalogue section 8.7: what the Provider emits.
describe('issuer definitions: what the Provider emits (catalogue section 8.7)', () => {
  const of = (id: string, variant = 'SD+PA') => issuerDefinitions.find((d) => d.id === id && variantOf(d) === variant);
  const variantsOf = (id: string) => issuerDefinitions.filter((d) => d.id === id).map((d) => variantOf(d));
  const expectations = (id: string, variant = 'SD+PA') => of(id, variant)?.steps.map((s) => [s.run?.kind === 'issuance' ? (s.run.faults[0] ?? null) : s.run?.kind, s.expect.codes.join('+'), s.expect.checks]);

  it('adds 9 PID Provider objectives and 4 Attestation Provider objectives from 100, and renumbers none', () => {
    const added = [
      'PP_WS_SM_TokenBinding_013',
      'PP_WS_SH_Encoding_006_UF',
      'PP_WS_SM_Validity_005',
      'PP_WS_SM_IssuerIntegrity_008',
      'PP_WS_DM_PidSdJwt_007',
      'PP_WS_DM_PidSdJwt_008',
      'PP_WS_DM_PidSdJwt_009',
      'PP_WS_DM_PidSdJwt_010',
      'PP_WS_DM_Portrait_002',
      'AP_WS_DM_Rulebook_104',
      'AP_WS_DM_Rulebook_105',
      'AP_WS_DM_Rulebook_106',
      'AP_WS_DM_Rulebook_107',
    ];
    for (const id of added) expect(issuerDefinitions.some((d) => d.id === id && isExecutable(d)), id).toBe(true);
  });

  it('judges the token response in both grants, with one named check and no fault', () => {
    expect(variantsOf('PP_WS_SM_TokenBinding_013')).toEqual(['SD+PA', 'SD+AC']);
    for (const variant of ['SD+PA', 'SD+AC']) {
      expect(expectations('PP_WS_SM_TokenBinding_013', variant)).toEqual([[null, 'CONF', ['token-response']]]);
      expect(of('PP_WS_SM_TokenBinding_013', variant)?.steps[0].run).toMatchObject({ stopAfterToken: true });
      expect(of('PP_WS_SM_TokenBinding_013', variant)?.control).toBeUndefined();
    }
  });

  it('judges the error response of one faulty request each at the token endpoint and the credential endpoint, gated on the positive control', () => {
    expect(of('PP_WS_SH_Encoding_006_UF')?.control).toBe('PP_WS_IA_MainInteraction_001');
    expect(expectations('PP_WS_SH_Encoding_006_UF')).toEqual([
      ['dpop.token-htm-wrong', 'CONF', ['error-response']],
      ['access-token.missing', 'CONF', ['error-response']],
      ['encoding.truncated-json', 'CONF', ['error-response']],
    ]);
  });

  it('adds the check of the redirect to the authorization response test case, and takes ten nonce samples', () => {
    expect(of('PP_WS_IA_AuthorizationCode_007', 'SD+AC')?.steps[0].expect.checks).toEqual(['authorization-response-state', 'authorization-response-iss', 'authorization-response-no-token']);
    const nonce = of('PP_WS_MS_Metadata_010', 'default');
    expect(nonce?.steps[0].text).toMatch(/sends ten requests to the nonce endpoint/);
    expect(nonce?.steps[0].expect.text).toMatch(/not all numbers in ascending or descending order within a range of 2\^32/);
  });

  it('runs the output checks of the credential in every format and grant they apply to', () => {
    expect(variantsOf('PP_WS_SM_Validity_005')).toEqual(['SD+PA', 'SD+AC', 'MD+PA', 'MD+AC']);
    expect(variantsOf('PP_WS_DM_Portrait_002')).toEqual(['SD+PA', 'SD+AC', 'MD+PA', 'MD+AC']);
    expect(variantsOf('PP_WS_SM_IssuerIntegrity_008')).toEqual(['SD+PA']);
    expect(expectations('PP_WS_SM_Validity_005', 'MD+AC')).toEqual([[null, 'CONF', ['validity-signer']]]);
    expect(expectations('PP_WS_SM_IssuerIntegrity_008')).toEqual([[null, 'CONF', ['issuer-identifier']]]);
    expect(expectations('PP_WS_DM_Portrait_002', 'MD+PA')).toEqual([[null, 'CONF', ['pid-picture']]]);
    // The portrait test case issues to the subject as seeded, without the opt-out of `_001`.
    expect(of('PP_WS_DM_Portrait_002')?.steps[0].run).not.toHaveProperty('portraitOptOut');
  });

  it('has one Type Metadata test case per check for the PID and for an attestation, each saying when it does not apply', () => {
    const checks = ['type-metadata-document', 'type-metadata-extends', 'type-metadata-claims', 'type-metadata-rendering'];
    for (const [i, check] of checks.entries()) {
      const pid = `PP_WS_DM_PidSdJwt_${String(7 + i).padStart(3, '0')}`;
      const ap = `AP_WS_DM_Rulebook_${104 + i}`;
      expect(variantsOf(pid)).toEqual(['SD+PA', 'SD+AC']);
      expect(variantsOf(ap)).toEqual(['SD+PA+Q', 'SD+PA+PB', 'SD+PA+E']);
      expect(expectations(pid)).toEqual([[null, 'CONF', [check]]]);
      expect(expectations(ap, 'SD+PA+Q')).toEqual([[null, 'CONF', [check]]]);
      for (const definition of [of(pid), of(ap, 'SD+PA+E')]) {
        expect(definition?.comments?.some((c) => /NOT APPLICABLE where the Provider publishes no Type Metadata/.test(c)), definition?.id).toBe(true);
        expect(definition?.relevancy, definition?.id).toMatchObject(of('PP_WS_DM_PidSdJwt_006')?.relevancy ?? {});
      }
      // The PID test cases are PID only; the attestation has its own.
      expect(issuerDefinitions.some((d) => d.id === pid.replace(/^PP_/, 'AP_'))).toBe(false);
    }
  });

  it('derives the Attestation Provider variants of the objectives that are not PID only', () => {
    for (const id of ['AP_WS_SM_TokenBinding_013', 'AP_WS_SH_Encoding_006_UF', 'AP_WS_SM_Validity_005', 'AP_WS_SM_IssuerIntegrity_008']) {
      expect(new Set(issuerDefinitions.filter((d) => d.id === id).map((d) => variantOf(d).split('+').at(-1))), id).toEqual(new Set(['Q', 'PB', 'E']));
    }
    expect(issuerDefinitions.find((d) => d.id === 'AP_WS_SH_Encoding_006_UF')?.control).toBe('AP_WS_IA_MainInteraction_001');
    expect(issuerDefinitions.some((d) => d.id === 'AP_WS_DM_Portrait_002')).toBe(false);
  });
});

// Issuer catalogue section 8.8: the open items of the coverage audit.
describe('issuer definitions: the open items of the coverage audit (catalogue section 8.8)', () => {
  const pp = issuerDefinitions.filter((d) => d.id.startsWith('PP_'));
  const of = (id: string, variant?: string) => pp.find((d) => d.id === id && (variant === undefined || variantOf(d) === variant));
  const faultOf = (step: (typeof pp)[number]['steps'][number]) => (step.run && 'faults' in step.run ? step.run.faults?.[0] : undefined);
  const outline = (id: string) => (of(id)?.steps ?? []).map((s) => [faultOf(s) ?? s.run?.kind, s.expect.codes.join('+')]);
  const INTEGRITY = ['signature-bitflip', 'alg-none', 'hs256', 'typ-jwt', 'jwk-private', 'jwk-missing', 'iat-future', 'iat-stale', 'iat-missing', 'jti-missing'];
  const ADDED = ['PP_WS_SM_TokenBinding_014_UF', 'PP_WS_SM_TokenBinding_015_UF', 'PP_WS_IA_Reissuance_010_UF', 'PP_WS_IA_Deferred_006_UF', 'PP_WS_IA_Notification_006_UF', 'PP_WS_IA_AuthorizationCode_011', 'PP_WS_IA_AuthorizationCode_012_UF'];

  it('adds 7 objectives, each executable, with its Attestation Provider variants', () => {
    for (const id of ADDED) {
      const definition = of(id);
      expect(definition, id).toBeDefined();
      expect(isExecutable(definition as (typeof pp)[number]), id).toBe(true);
      expect(definition?.references.length, id).toBeGreaterThan(1);
      const ap = issuerDefinitions.filter((d) => d.id === id.replace(/^PP_/, 'AP_'));
      expect(ap.map((d) => variantOf(d).split('+').at(-1)).sort(), id).toEqual(['E', 'PB', 'Q']);
      expect(ap.every((d) => d.steps.length === definition?.steps.length), id).toBe(true);
    }
    expect(DPOP_INTEGRITY_IDS).toEqual(INTEGRITY);
  });

  it('sends every fault of the DPoP proof itself to the token, refresh, pushed authorization request, deferred and notification endpoints', () => {
    // RFC 9449 section 5 names invalid_dpop_proof at the token endpoint (first grant and refresh).
    // The unsecured proof has no signature part: a Provider may refuse the header value as malformed (invalid_request).
    const code = (i: string) => (i === 'alg-none' ? 'REJ:invalid_dpop_proof|invalid_request' : 'REJ:invalid_dpop_proof');
    expect(outline('PP_WS_SM_TokenBinding_014_UF')).toEqual(INTEGRITY.map((i) => [`dpop.token-${i}`, code(i)]));
    expect(outline('PP_WS_IA_Reissuance_010_UF')).toEqual([['issuance', 'ISS'], ...INTEGRITY.map((i) => [`dpop.refresh-${i}`, code(i)]), ['token-reuse', 'ISS']]);
    for (const id of ['PP_WS_SM_TokenBinding_014_UF', 'PP_WS_IA_Reissuance_010_UF']) {
      const texts = of(id)?.steps.filter((s) => s.expect.codes[0].includes('|')).map((s) => s.expect.text);
      expect(texts, id).toEqual([expect.stringMatching(/no credential and no token for the request.*`invalid_dpop_proof` or `invalid_request`/)]);
    }
    // No code is named at the pushed authorization request and at a resource (RFC 9449 section 7.1: SHOULD).
    expect(outline('PP_WS_SM_TokenBinding_015_UF')).toEqual([...INTEGRITY.map((i) => [`dpop.par-${i}`, 'REJ']), ['issuance', 'CONF'], ['dpop.par-jkt-mismatch', 'REJ']]);
    expect(outline('PP_WS_IA_Deferred_006_UF')).toEqual([['issuance', 'ISS'], ...INTEGRITY.map((i) => [`dpop.deferred-${i}`, 'REJ'])]);
    expect(outline('PP_WS_IA_Notification_006_UF')).toEqual([['issuance', 'ISS'], ['notification', 'CONF'], ...INTEGRITY.map((i) => [`dpop.notification-${i}`, 'REJ'])]);
    // The pushed authorization request exists in the authorization code flow only.
    expect(variantOf(of('PP_WS_SM_TokenBinding_015_UF') as (typeof pp)[number])).toBe('SD+AC');
    // The steps that move iat out of the window apply only without a DPoP server nonce (RFC 9449 section 4.3, item 11).
    for (const request of ['token', 'par', 'refresh', 'deferred', 'notification']) {
      for (const integrity of INTEGRITY) {
        const info = SESSION_FAULTS[`dpop.${request}-${integrity}` as keyof typeof SESSION_FAULTS] as { target: string; timedByIat?: true };
        expect(info.target).toBe('dpop-proof');
        expect(info.timedByIat === true, `${request}-${integrity}`).toBe(integrity === 'iat-future' || integrity === 'iat-stale');
      }
    }
  });

  it('the positive control of the dpop_jkt mismatch is the step before it: dpop_jkt naming the key of the proof', () => {
    const steps = of('PP_WS_SM_TokenBinding_015_UF')?.steps ?? [];
    expect(steps.at(-2)?.run).toMatchObject({ kind: 'issuance', grant: 'authorization_code', dpopJkt: true, stopAfterToken: true, faults: [] });
    expect(steps.at(-1)?.run).toMatchObject({ kind: 'issuance', grant: 'authorization_code', faults: ['dpop.par-jkt-mismatch'] });
    expect(SESSION_FAULTS['dpop.par-jkt-mismatch']).toMatchObject({ request: 'par', target: 'dpop-binding', grant: 'authorization_code' });
  });

  it('the response to a pushed authorization request is a CONF check, and response_type token a fault of the pushed request', () => {
    expect(of('PP_WS_IA_AuthorizationCode_011')?.steps[0]).toMatchObject({ run: { kind: 'issuance', stopAfterAuthorization: true, faults: [] }, expect: { codes: ['CONF'], checks: ['par-response'] } });
    expect(of('PP_WS_IA_AuthorizationCode_012_UF')?.steps[0]).toMatchObject({ run: { kind: 'issuance', faults: ['authorization.response-type-token'] }, expect: { codes: ['REJ'] } });
    expect(GRANT_FAULTS['authorization.response-type-token']).toMatchObject({ point: 'authorization', target: 'par', testCases: ['PP_WS_IA_AuthorizationCode_012_UF'] });
  });
});
