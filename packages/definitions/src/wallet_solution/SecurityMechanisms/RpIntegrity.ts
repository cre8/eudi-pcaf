// RP_WS_SM_RpIntegrity: the Relying Party authenticates its requests with its access certificate and carries its
// registration certificate. Not written: `_008` (several services; no ICS item and no second service in
// `default_configuration_rp_1`), `_009` (intermediaries), `_010` and `_011` (ISO/IEC 18013-5 proximity, which the harness
// does not cover).
import { protocols, relevancy } from '@eudi-pcaf/core';
import { requestTestCase } from '../requests';

const rpIntegrity = (testCase: Omit<Parameters<typeof requestTestCase>[0], 'layer' | 'area'>) => requestTestCase({ layer: 'SM', area: 'RpIntegrity', ...testCase });

export const definitions = [
  rpIntegrity({
    number: 1,
    objective: 'Verify that the request object of the Relying Party is a JWS of type `oauth-authz-req+jwt` with an agreed algorithm that verifies with the leaf certificate it carries.',
    references: ['[OpenID4VP] section 5', '[HAIP] section 5, 7', '[RFC9101] section 10.8', '[RFC7518] section 3.4', '[ARF] Annex 2, OIA_03'],
    checks: ['request-signature'],
    rule: 'The request object has `typ` `oauth-authz-req+jwt` and `alg` `ES256`, `ES384` or `ES512`, and its signature verifies with the first certificate in `x5c`, whose key is on the curve of that algorithm (P-256, P-384 or P-521). In a multi-signed request through the W3C Digital Credentials API, every signature whose protected header carries `x5c` verifies with the first certificate of that `x5c`; a signature without `x5c`, for another Client Identifier Prefix, is recorded in the check detail.',
    comments: [
      '[OpenID4VP] section 5 requires the `typ` header parameter with the value `oauth-authz-req+jwt` and forbids a Wallet to process a request object whose `typ` does not have that value. The long form `application/oauth-authz-req+jwt` names the same media type ([RFC7515] section 4.1.9) but is not that value, so it does not pass.',
    ],
  }),
  rpIntegrity({
    number: 2,
    objective: 'Verify that the Client Identifier of the Relying Party is the `x509_hash` of its access certificate.',
    references: ['[HAIP] section 5', '[OpenID4VP] section 5.9.3', '[ARF] Annex 2, RPA_02'],
    checks: ['client-id'],
    rule: '`client_id` is `x509_hash:` followed by the base64url SHA-256 hash of the DER encoding of the first certificate in `x5c`.',
  }),
  rpIntegrity({
    number: 3,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the certificate chain of the Relying Party\'s request validates to an anchor of the list of Access Certificate Authorities.',
    references: ['[HAIP] section 5', '[ARF] Annex 2, RPA_02, RPA_04, Reg_10b'],
    checks: ['access-certificate-chain'],
    rule: '`x5c` holds the access certificate and any intermediate certificates, no trust anchor and no self-signed certificate, and validates to an anchor in `TL-AC`.',
  }),
  rpIntegrity({
    number: 4,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the Relying Party signs its request with a valid access certificate that carries its identity.',
    references: ['[ETSI TS 119 411-8] section 6.6.1', '[ARF] Annex 2, RPA_02, Reg_32, Reg_33, Reg_34'],
    checks: ['access-certificate'],
    rule: 'The first certificate in `x5c` is valid at the time of the request and follows the access certificate profile, including its policy, its contact information and an entity identifier in its subject.',
  }),
  rpIntegrity({
    number: 5,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the request of the Relying Party carries its registration certificate, issued for the entity of its access certificate.',
    references: ['[ETSI TS 119 475]', '[ETSI TS 119 472-2] clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01, OIDFVP-HAIP-COMMON-REQ-RO-15, OIDFVP-HAIP-COMMON-REQ-RO-16', '[ARF] Annex 2, RPRC_07a, RPRC_10, RPRC_19, RPRC_20'],
    anchor: protocols.registrationCertificate,
    checks: ['registration-certificate'],
    rule: '`verifier_info` carries exactly one registration certificate, by value, whose signature verifies, which validates to an anchor in `TL-RC`, has not expired and names the entity identifier of the access certificate.',
  }),
  rpIntegrity({
    number: 6,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the Relying Party never sends an unsigned request.',
    references: ['[HAIP] section 5.1', '[ARF] Annex 2, RPA_01, RPA_03'],
    checks: ['signed-request'],
    rule: 'Via redirects the request object is signed; via the W3C Digital Credentials API the request uses the protocol `openid4vp-v1-signed` or `openid4vp-v1-multisigned`.',
  }),
  rpIntegrity({
    number: 7,
    flow: 'dc-api',
    objective: 'Verify that the signed request of the Relying Party through the W3C Digital Credentials API names only its own Origin in `expected_origins`.',
    references: ['[OpenID4VP] section A.2, A.3.2'],
    anchor: protocols.request('dc-api'),
    checks: ['expected-origins'],
    rule: '`expected_origins` names the Origin of the Relying Party\'s page and no other.',
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.10). `_008` to `_011` stay reserved (see above).
  rpIntegrity({
    number: 12,
    objective: 'Verify that the `verifier_info` of the Relying Party\'s request is well-formed, and that the `credential_ids` of its entries name credential queries of the request.',
    references: ['[OpenID4VP] section 5.1, 5.11', '[ETSI TS 119 472-2] clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01'],
    anchor: protocols.verifierInfo,
    checks: ['verifier-info'],
    rule: '`verifier_info`, where present, is a non-empty array of objects, each with a `format` (a non-empty string) and `data` (a string or an object); `credential_ids`, where an entry carries it, is a non-empty array of strings, each the `id` of a credential query of the DCQL query.',
    comments: [
      '[OpenID4VP] section 5.1: `credential_ids` is "A non-empty array of strings each referencing a Credential requested by the Verifier for which the attestation is relevant. Each string matches the id field in a DCQL Credential Query. If omitted, the attestation is relevant to all requested Credentials." A request without `verifier_info` passes this check and fails `RP_WS_SM_RpIntegrity_005`.',
      'Not checked here: OIDFVP-HAIP-COMMON-REQ-RO-14 of ETSI TS 119 472-2, clause 6.3.2.2, by which the entry that encloses the registration certificate "shall not contain the `credential_ids` member". This test case accepts a well-formed `credential_ids` on every entry, as [OpenID4VP] section 5.1 defines it.',
    ],
  }),
];
