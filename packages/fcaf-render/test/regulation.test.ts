// How both suites cite the Implementing Regulations (catalogues, section 0): the checks FC105 to FC108 of the FCAF
// lint, which CI enforces on the rendered pages, here on the definitions, so a definition that cites a regulation with
// its annex only fails `pnpm test` and not only the lint.
import { attestationProviderDefinitions, definitions } from '@eudi-pcaf/definitions';
import { issuerDefinitions, regulationItemsOf } from '@eudi-pcaf/issuer-definitions';
import { describe, expect, it } from 'vitest';

const CIR = /\[CIR (\d{4}\/\d+)(?: amended)?\]/;
/** The regulations whose articles state the functions of a Wallet (FC108). */
const FUNCTION_CIRS = ['2024/2977', '2024/2979', '2024/2982'];
/** The regulation whose annex applies a part of ETSI TS 119 472 (FC105). */
const PROFILES: [string, string][] = [
  ['119 472-1', '2024/2979'],
  ['119 472-2', '2024/2982'],
  ['119 472-3', '2024/2982'],
];
const REQUIREMENT = /(?<![A-Za-z0-9_/.-])[A-Z][A-Za-z0-9_/]*(?:-[A-Za-z0-9_/.]+)*?-\d+(?:\.\d+)*(?![A-Za-z0-9_/-]|\.\d)/g;

const all = [...definitions, ...attestationProviderDefinitions, ...issuerDefinitions].map((d) => ({ id: d.id, references: d.references }));

describe('references to the Implementing Regulations', () => {
  it('names the article of the main part wherever a regulation is cited (FC108)', () => {
    const without = all.filter(({ references }) =>
      FUNCTION_CIRS.some((cir) => {
        const lines = references.filter((r) => CIR.exec(r)?.[1] === cir);
        return lines.length > 0 && !lines.some((r) => /\bArticles? \d/.test(r));
      }),
    );
    expect(without.map((d) => d.id)).toEqual([]);
  });

  it('names the point of the annex or the clause the annex applies, with a requirement identifier', () => {
    const bare = all.flatMap(({ id, references }) => references.filter((r) => CIR.test(r) && /Annex (I|II|Ib)\b/.test(r) && !/(point \(?\d|clause \d)/.test(r)).map((r) => `${id}: ${r}`));
    expect(bare).toEqual([]);
  });

  it('cites an ETSI TS 119 472 item with its requirement identifiers, repeated on a line of the regulation (FC105 to FC107)', () => {
    const findings: string[] = [];
    for (const { id, references } of all) {
      const regulationText = references.filter((r) => CIR.test(r)).join('\n');
      for (const reference of references) {
        const profile = PROFILES.find(([part]) => reference.startsWith(`[ETSI TS ${part}]`));
        if (!profile) continue;
        const identifiers = reference.slice(reference.indexOf(']') + 1).match(REQUIREMENT) ?? [];
        if (!regulationText.includes(`[CIR ${profile[1]} amended]`)) findings.push(`${id}: ${reference} without [CIR ${profile[1]} amended]`);
        if (identifiers.length === 0) findings.push(`${id}: ${reference} without a requirement identifier`);
        for (const identifier of identifiers) if (!regulationText.includes(identifier)) findings.push(`${id}: ${identifier} on the ETSI line only`);
      }
    }
    expect(findings).toEqual([]);
  });

  it('gives an issuer test case the items of its area and number only', () => {
    expect(regulationItemsOf('PP_WS_SM_ClientAttestation_002_UF')).toHaveLength(2);
    expect(regulationItemsOf('AP_WS_MS_Metadata_013')[0]).toContain('ISO/IEC 18013-SUPPORT-01');
    // TR_KA-8 names a provider of person identification data only.
    expect(regulationItemsOf('PP_WS_SM_KeyAttestation_001').join('\n')).toContain('TR_KA-8');
    expect(regulationItemsOf('AP_WS_SM_KeyAttestation_001')).toHaveLength(2);
    expect(regulationItemsOf('AP_WS_SM_KeyAttestation_001').join('\n')).not.toContain('TR_KA-8');
    // No provision of the regulations states what these check; they keep the references of their definition.
    for (const id of ['PP_WS_SM_Revocation_005', 'PP_RP_SM_Revocation_003', 'PP_WS_DM_PidSdJwt_001', 'PP_Inf_SM_TrustMechanisms_003', 'AP_WS_SM_Revocation_100']) {
      expect(regulationItemsOf(id)).toEqual([]);
    }
  });

  it('does not cite a requirement on the registration certificate entry for the syntax of verifier_info', () => {
    // `RP_WS_SM_RpIntegrity_012` accepts `credential_ids` on every entry, which OIDFVP-HAIP-COMMON-REQ-RO-14 forbids for one.
    const syntax = definitions.find((d) => d.id === 'RP_WS_SM_RpIntegrity_012');
    expect(syntax?.references.join('\n')).toContain('OIDFVP-HAIP-COMMON-REQ-RO-01');
    expect(syntax?.references.join('\n')).not.toContain('OIDFVP-HAIP-COMMON-REQ-RO-14');
  });

  it('does not cite a regulation twice in an issuer test case that names its own item', () => {
    const metadata = issuerDefinitions.find((d) => d.id === 'PP_WS_MS_Metadata_004');
    expect(metadata?.references.filter((r) => r.startsWith('[CIR 2024/2982 amended]'))).toHaveLength(1);
  });
});
