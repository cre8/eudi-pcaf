// The items of the Implementing Regulations an issuer test case cites, by area and number (issuer catalogue section 0
// has the table and the reason for each). An item is the provision that states the interface or the object the test
// cases of an area exercise; it does not state every expected result of each of them (the catalogue names examples).
// A test case of an area or number without such a provision gets none and keeps the references its definition names
// (the FCAF lint reports it with FC100).
import { coreFunctions, issuanceProtocol, type IssuerTestCaseDefinition } from '@eudi-pcaf/core';

/** The numbers of an area an item applies to; `all` for every test case of the area. `provider`: for that kind of Provider only. */
type Rule = { numbers: number[] | 'all'; items: string[]; provider?: 'PP' | 'AP' };

const RULES: Record<string, Rule[]> = {
  WS_IA_MainInteraction: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_IA_AuthorizationCode: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_IA_PreAuthorized: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_IA_Batch: [{ numbers: 'all', items: [issuanceProtocol.batch] }],
  WS_IA_Deferred: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_IA_Notification: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_IA_Reissuance: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_MS_Metadata: [
    { numbers: [1, 2, 3], items: [issuanceProtocol.metadata] },
    { numbers: [5], items: [issuanceProtocol.registrationCertificate] },
    { numbers: [13], items: [issuanceProtocol.noServerRetrieval] },
    { numbers: [6, 7, 8, 10, 11, 12, 14], items: [issuanceProtocol.protocol] },
    { numbers: [8, 100, 101], items: [coreFunctions.keyAttestationMetadata] },
    { numbers: [103], items: [coreFunctions.issuedCredential] },
  ],
  WS_MS_Offer: [{ numbers: 'all', items: [issuanceProtocol.offer] }],
  WS_MS_CredentialEndpoint: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_SH_Encoding: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  WS_SH_Encryption: [{ numbers: 'all', items: [issuanceProtocol.encryption] }],
  WS_SM_ClientAttestation: [{ numbers: 'all', items: [issuanceProtocol.walletAttestation, coreFunctions.walletInstanceAttestation] }],
  // TR_KA-8 names a provider of person identification data only.
  WS_SM_KeyAttestation: [
    { numbers: 'all', items: [issuanceProtocol.keyAttestation] },
    { numbers: 'all', provider: 'PP', items: [coreFunctions.pidKeyAttestation] },
    { numbers: 'all', provider: 'AP', items: [coreFunctions.keyAttestation] },
  ],
  WS_SM_ProofOfPossession: [{ numbers: 'all', items: [issuanceProtocol.proof] }],
  WS_SM_TokenBinding: [{ numbers: 'all', items: [issuanceProtocol.protocol] }],
  // The format, the certificate chain and the selective disclosure of the issued credential. Not `_003` (certificate
  // profile), `_004` (access certificate), `_007` (advertised algorithm) and `_008` (`iss`): no point of the annex.
  WS_SM_IssuerIntegrity: [{ numbers: [1, 2, 5, 6], items: [coreFunctions.issuedCredential] }],
  // Not `_004` (the period the ICS declares) and `_005` (the period of the signing certificate).
  WS_SM_Validity: [{ numbers: [1, 2, 3], items: [coreFunctions.issuedValidity] }],
  // Not `_005` (suspension, which point (2) of the annex excludes for a PID, a QEAA and a PuB-EAA) and `_006` to `_010`
  // (revocation chaining and the events that revoke: the ARF, not the regulation).
  WS_SM_Revocation: [{ numbers: [1, 2, 3, 4], items: [coreFunctions.revocation] }],
  // Not `_002` (the anchor of the list), `_003` (`bits`) and `_004` (herd privacy): see the catalogue.
  RP_SM_Revocation: [
    { numbers: [1, 5, 6, 8], items: [coreFunctions.revocation] },
    { numbers: [7], items: [coreFunctions.identifierList] },
  ],
  RP_IA_Supportive: [{ numbers: [1, 2, 3], items: [coreFunctions.statusListMechanism] }],
};

const ID = /^(PP|AP)_((?:WS|RP|Inf)_[A-Z]+_[A-Za-z]+)_(\d+)/;
const KEY = /^\[CIR \d{4}\/\d+ amended\]/;

/** The items of the Implementing Regulations for a test case ID; none where no provision states what it checks. */
export function regulationItemsOf(id: string): string[] {
  const match = ID.exec(id);
  if (!match) return [];
  const [, provider, area] = match;
  const number = Number(match[3]);
  return (RULES[area] ?? [])
    .filter((rule) => (rule.provider === undefined || rule.provider === provider) && (rule.numbers === 'all' || rule.numbers.includes(number)))
    .flatMap((rule) => rule.items);
}

/** The definition with the items of its area appended; a regulation the definition cites itself is not cited twice. */
export function withRegulation(definition: IssuerTestCaseDefinition): IssuerTestCaseDefinition {
  const cited = new Set(definition.references.flatMap((reference) => KEY.exec(reference)?.[0] ?? []));
  const items = regulationItemsOf(definition.id).filter((item) => !cited.has(KEY.exec(item)?.[0] ?? ''));
  return items.length ? { ...definition, references: [...definition.references, ...items] } : definition;
}
