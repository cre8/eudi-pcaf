import { definitions } from '@eudi-pcaf/definitions';
import { issuerDefinitions } from '@eudi-pcaf/issuer-definitions';
import { describe, expect, it } from 'vitest';
import { PCAF_SITE, testCaseUrl } from '../src/index';

describe('testCaseUrl', () => {
  it('links every RP and issuer test case to its page on the PCAF site', () => {
    const ids = [...new Set([...definitions.map((d) => d.id), ...issuerDefinitions.map((d) => d.id)])];
    expect(ids.length).toBeGreaterThan(400);
    for (const id of ids) {
      const url = testCaseUrl(id);
      expect(url, id).toBeDefined();
      expect(url!.startsWith(PCAF_SITE), id).toBe(true);
      expect(url!.endsWith(`/${id}/`), id).toBe(true);
    }
  });

  it('pins two examples', () => {
    expect(testCaseUrl('RP_WS_MS_CredentialFormats_001')).toBe('https://eudi-pcaf.eudi-wallet.dev/pcaf/suts/relying_party/wallet_solution/MessageStructure/CredentialFormats/RP_WS_MS_CredentialFormats_001/');
    expect(testCaseUrl('PP_WS_SM_ClientAttestation_002_UF')).toBe('https://eudi-pcaf.eudi-wallet.dev/pcaf/suts/pid_provider/wallet_solution/SecurityMechanisms/ClientAttestation/PP_WS_SM_ClientAttestation_002_UF/');
  });

  it('has no page for an unknown id', () => {
    expect(testCaseUrl('XX_WS_MS_Nothing_001')).toBeUndefined();
    expect(testCaseUrl('RP_ZZ_QQ_Nothing_001')).toBeUndefined();
  });
});
