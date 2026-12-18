// PP_WS_SM_ClientAttestation: the WIA as OAuth client attestation and its PoP, issuer catalogue section 5.1.3. One
// definition per test case and variant: `SD` × `PA`, where the token request carries them, and `SD` × `AC`, where the
// pushed authorization request carries them first and is the request that must be refused (RFC 9126 section 2.1). The
// positive control is `PP_WS_IA_MainInteraction_001` in the same variant.
import { type FormatVariant, type GrantVariant, type IssuerTestCaseDefinition, relevancy } from '@eudi-pcaf/core';
import { FORMAT_NAMES, GRANT_NAMES } from '../../wording';
import {
  clientRejected,
  CW_I,
  faultStep,
  issuanceStep,
  maintenanceConf,
  recordedOutcome,
  rejForState,
  revocationStep,
  STATUS_LIST_FAULTS,
  STATUS_LIST_RECORDED,
  STATUS_LIST_HTTP,
  statusListSteps,
  suspensionStep,
  validStep,
  securityTestCase,
} from './attestations';

/** draft-ietf-oauth-attestation-based-client-auth-12 (issuer catalogue section 8.12): the Client Attestation JWT and its PoP. */
const ACBA = '[Attestation-Based Client Auth draft-12] sections 4 and 5.1';
const DRAFT = '[Attestation-Based Client Auth draft-12]';
const OPENID4VCI = '[OpenID4VCI] Appendix E';
/**
 * draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2: the checks "the receiving server MUST ensure",
 * also for a pushed authorization request, where RFC 9126 section 2.1 has the client authenticated "in the same way as at
 * the token endpoint" (draft 07 section 6.4 said so itself; draft 08 dropped that section).
 */
const ACBA_CHECKS = '[Attestation-Based Client Auth draft-12] sections 7.1 and 7.2';
const PAR = '[RFC 9126] section 2.1';
const PATH = '[RFC 5280] section 6.1';
/** The test cases whose result does not depend on the request that carries the WIA: they run in the pre-authorized code flow only. */
const PA_ONLY = new Set(['013_UF', '015', '016_UF']);

const testCase = securityTestCase({ relevancy: relevancy.specificRequired, technology: ['Attestation-Based Client Authentication'] });

function clientAttestation(format: FormatVariant, grant: GrantVariant): IssuerTestCaseDefinition[] {
  const id = (n: string) => `PP_WS_SM_ClientAttestation_${n}`;
  const where = `at the ${grant === 'AC' ? 'pushed authorization request endpoint' : 'token endpoint'} in the ${GRANT_NAMES[grant]}`;
  const invalidClient = clientRejected(grant);
  /**
   * `PP_WS_SM_ClientAttestation_021_UF` step 2: a WIA that the Wallet Provider signed with `RS256`. The rule it breaks
   * binds the Wallet Provider; none has the Provider refuse an asymmetric algorithm it is able to verify.
   */
  const rs256Info = recordedOutcome(
    'TS3 section 2.6 has the Wallet Provider sign a WIA with `ES256`, `ES384` or `ES512` ("No other curve-algorithm combinations are allowed for these purposes") and the Provider "support all of these". For the Provider, draft-ietf-oauth-attestation-based-client-auth-12 section 7.1, item 3, requires that the `alg` of the Client Attestation JWT "contains a registered algorithm [IANA.JOSE.ALGS], is not none, is supported by the application, and is acceptable per local policy" (draft 07 section 9, item 4, asked for "a registered asymmetric digital signature algorithm"): `RS256` is such an algorithm, and what the application supports is its own choice. Rejecting a WIA signed with an algorithm outside the `client_attestation_signing_alg_values_supported` the Provider publishes (`invalid_client`) is the hardened behaviour, and what the reference validator does.',
  );
  /** A PoP without `iss`, or with another `iss`: draft 07 refuses it, draft 12 defines no `iss` of the PoP (issuer catalogue section 8.12). */
  const popIssInfo = recordedOutcome(
    'draft-ietf-oauth-attestation-based-client-auth-12 defines no `iss` claim of the Client Attestation PoP JWT (section 5.1: `aud`, `jti`, `iat`, `challenge`; "All claims that are not understood by implementations MUST be ignored") and compares the `client_id` with the `sub` of the Client Attestation JWT only (section 7.1, item 7). Draft 07, which OpenID4VCI 1.0 names, required `iss` and its match with the `client_id` (sections 5.2 and 9, items 3 and 13). A rejection conforms to draft 07, an issuance to draft 12; both are recorded.',
  );
  /** `REJ` without an error code, at the same request: for a WIA or PoP that the Provider may refuse as malformed (`invalid_request`) or as failed client authentication (`invalid_client`). */
  const anyCode = clientRejected(grant, null);
  /** For a WIA or PoP with `alg` `none`: `invalid_client`, or `invalid_request` from a Provider that finds no signature part and refuses the header value as malformed (as `rejInvalidDpopProof` for the unsecured DPoP proof). */
  const unsecured = clientRejected(grant, ['invalid_client', 'invalid_request']);
  const all = [
    testCase(format, grant, {
      id: id('001'),
      objective: `Verify that the PID Provider accepts a valid WIA and its PoP from the Wallet Provider \`WP-A\` ${where} and issues the PID in ${FORMAT_NAMES[format]} format.`,
      references: ['[ARF] Annex 2, WUA_25, ISSU_21, ISSU_30a', OPENID4VCI, ACBA],
      steps: [validStep(format, grant)],
      comments: ['The valid half of every `PP_WS_SM_ClientAttestation_*_UF` test case of the same variant.'],
    }),
    testCase(format, grant, {
      id: id('002_UF'),
      objective: `Verify that the PID Provider rejects a request without WIA, or with a WIA but without its PoP, ${where}.`,
      references: ['[ARF] Annex 2, WUA_25, ISSU_21, ISSU_30a', ACBA],
      steps: [faultStep(format, grant, 'wia.missing', invalidClient), faultStep(format, grant, 'wia-pop.missing', invalidClient)],
      comments: [
        'Step 2 under draft-ietf-oauth-attestation-based-client-auth-12: the request carries the WIA and a DPoP proof but no `OAuth-Client-Attestation-PoP`, which section 7 reads as the DPoP combined mode ("the receiving server MUST apply the validation rules of Section 7.3"). The DPoP key of the Conformance Wallet is not the key in the WIA\'s `cnf` claim, so a Provider that supports `attest_jwt_client_auth_dpop` refuses it by section 7.3, item 4, and one that does not "MUST reject the request" (section 7). Either way the request is refused; `invalid_client` is the code section 7.4 keeps as "the more general" one beside the optional `invalid_client_attestation`, which it names for keys that "do not match" and a proof of possession that "is not supported" (issuer catalogue section 8.12).',
      ],
    }),
    testCase(format, grant, {
      id: id('003_UF'),
      objective: `Verify that the PID Provider rejects a WIA with an invalid signature ${where}.`,
      references: ['[ARF] Annex 2, WUA_25', ACBA],
      steps: [faultStep(format, grant, 'wia.signature-bitflip', invalidClient)],
    }),
    testCase(format, grant, {
      id: id('004_UF'),
      objective: `Verify that the PID Provider rejects a WIA signed under an anchor that \`TL-WP\` does not publish ${where}: \`CA-X\`, \`PP-A\`'s issuance CA in \`TL-PID\`, \`AC-A\`.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_28, ISSU_30a, WPNot_04', '[ETSI TS 119 602]'],
      steps: (['wia.signer-ca-x', 'wia.signer-pp-a', 'wia.signer-ac-a'] as const).map((fault) => faultStep(format, grant, fault, invalidClient)),
    }),
    testCase(format, grant, {
      id: id('005_UF'),
      objective: `Verify that the PID Provider rejects a WIA of the Wallet Provider \`WP-W\`, whose issuance services are withdrawn and therefore not on \`TL-WP\`, ${where}.`,
      references: ['[ARF] Annex 2, ISSU_30a, WPNot_04', '[ETSI TS 119 602]'],
      steps: [faultStep(format, grant, 'wia.signer-wp-w', invalidClient)],
      comments: [
        'ETSI TS 119 602 Annex D has no status value for a withdrawn service of a Wallet Provider: `TL-WP` publishes the withdrawal by leaving the issuance services of `WP-W` out, while the entity stays on the list with its revocation service. For the Provider the stimulus is therefore an anchor `TL-WP` does not list, as in `PP_WS_SM_ClientAttestation_004_UF`; what differs is that the list still names the Wallet Provider. No status "withdrawn" is read, and none is the reason for the rejection.',
      ],
    }),
    testCase(format, grant, {
      id: id('006_UF'),
      objective: `Record how the PID Provider treats a WIA signed under \`WP-A\`'s KA CA, an anchor \`TL-WP\` publishes for another service of the same Wallet Provider, ${where}.`,
      references: ['[ARF] Annex 2, ISSU_28, ISSU_30a', '[TS3] sections 2.2.1.2 and 3.2', '[ETSI TS 119 602]'],
      relevancy: relevancy.specificOptional,
      steps: [
        faultStep(format, grant, 'wia.signer-ka-ca', {
          codes: ['INFO'],
          text: 'Whether the Provider rejects the WIA or issues the PID is recorded; HTTP 5xx fails. Both conform: TS3 section 2.2.1.2 requires a chain to "a trust anchor found on the Trusted List for Wallet Providers", which the KA CA of `WP-A` is.',
        }),
      ],
      comments: [
        'Informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): TS3 sections 2.2.1.2 and 2.2.2.2 and ARF ISSU_28 and ISSU_30a bind the trust anchors to the Wallet Provider, not to one of its services; the mapping of TS3 section 3.2 is informative, and maps no KA field at all. Rejecting such a WIA is a stricter local policy.',
      ],
    }),
    testCase(format, grant, {
      id: id('007_UF'),
      objective: `Verify that the PID Provider rejects an expired WIA, and a WIA that is not yet valid beyond \`T_skew\`, ${where}.`,
      references: [OPENID4VCI, `${DRAFT} section 4`, '[RFC7519] sections 4.1.4 and 4.1.5'],
      relevancy: relevancy.genericRequired,
      steps: [faultStep(format, grant, 'wia.exp-past', invalidClient), faultStep(format, grant, 'wia.nbf-future', invalidClient)],
      comments: [
        'draft-ietf-oauth-attestation-based-client-auth-12 section 4: "The Authorization Server or Resource Server MUST reject any JWT with an expiration time that has passed, subject to allowable clock skew between systems." Draft 12 no longer lists `nbf` (draft 07 section 5.1 did, OPTIONAL); step 2 rests on the rule of the same section, "The Authorization Server or Resource Server MUST reject a JWT that is not valid in all other respects per "JSON Web Token (JWT)" [RFC7519]", and RFC 7519 section 4.1.5: before `nbf` the JWT "MUST NOT be accepted for processing" (issuer catalogue section 8.12).',
      ],
    }),
    testCase(format, grant, {
      id: id('008_UF'),
      objective: `Verify that the PID Provider rejects a PoP signed with a key other than the WIA's \`cnf\` key ${where}.`,
      references: [ACBA, `${DRAFT} section 7.2`],
      relevancy: relevancy.genericRequired,
      steps: [faultStep(format, grant, 'wia-pop.other-key', invalidClient)],
    }),
    testCase(format, grant, {
      id: id('009_UF'),
      objective: `Verify that the PID Provider rejects a PoP with a wrong \`aud\` or a stale \`iat\` ${where}, and record whether it detects a \`jti\` it has seen before.`,
      references: [ACBA, `${DRAFT} sections 7.2 and 12.1`],
      relevancy: relevancy.genericRequired,
      steps: [
        validStep(format, grant, { why: 'its PoP `jti` is replayed in the last step' }),
        faultStep(format, grant, 'wia-pop.aud-other', invalidClient),
        faultStep(format, grant, 'wia-pop.iat-stale', invalidClient),
        faultStep(format, grant, 'wia-pop.jti-replayed', {
          codes: ['INFO'],
          text: 'Whether the Provider rejects the replayed PoP is recorded; HTTP 5xx fails. draft-ietf-oauth-attestation-based-client-auth-12 section 12.1: "An Authorization Server or Resource Server SHOULD implement measures to detect replay attacks", with a list of witnessed `jti` values as one RECOMMENDED option; no MUST (section 7.2, item 8: additional replay checks "might need to be applied").',
        }),
      ],
      comments: [
        'Step 4 is informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): replay detection of the Client Attestation PoP is a SHOULD, and a short `iat` window (step 3) is an alternative measure. A Provider that rejects the replay is the hardened behaviour.',
      ],
    }),
    testCase(format, grant, {
      id: id('010_UF'),
      objective: `Verify that the PID Provider rejects a WIA whose \`sub\` differs from the \`client_id\` of the request ${where}.`,
      references: [ACBA, `${DRAFT} sections 7.1 and 7.5`],
      relevancy: relevancy.genericRequired,
      steps: [faultStep(format, grant, 'wia.sub-other', invalidClient)],
    }),
    testCase(format, grant, {
      id: id('011_UF'),
      objective: `Verify that the PID Provider rejects a WIA or a PoP whose \`typ\` is \`JWT\` ${where}.`,
      references: [ACBA, `${DRAFT} sections 7.1 and 7.2`],
      relevancy: relevancy.genericRequired,
      steps: [faultStep(format, grant, 'wia.typ-jwt', invalidClient), faultStep(format, grant, 'wia-pop.typ-jwt', invalidClient)],
    }),
    testCase(format, grant, {
      id: id('012_UF'),
      objective: `Verify that the PID Provider rejects the WIA of a revoked Wallet Instance ${where}.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30a, WUA_25, WUA_26', '[Token Status List]', '[TS3] section 2.5'],
      steps: [revocationStep('wia'), issuanceStep(format, grant, 'all valid; its WIA refers to the revoked entry', rejForState())],
    }),
    testCase(format, grant, {
      id: id('013_UF'),
      objective: `Verify that the PID Provider issues no PID ${where} when the status of the WIA cannot be obtained: the list is unreachable, or it is a Status List Token with a bad signature, expired, malformed or signed under a wrong anchor.`,
      references: ['[ARF] Annex 2, ISSU_21, WUA_25', '[Token Status List] sections 5.1 and 8.3', '[TS3] section 2.5', PATH, '[RFC7519] section 2'],
      steps: [
        ...STATUS_LIST_HTTP.flatMap((status) => statusListSteps(format, grant, 'wia', status)),
        ...STATUS_LIST_FAULTS.flatMap((fault) => statusListSteps(format, grant, 'wia', fault)),
        ...STATUS_LIST_RECORDED.flatMap((fault) => statusListSteps(format, grant, 'wia', fault, recordedOutcome('Token Status List section 8.3 has the Provider check `exp` and `ttl` of a Status List Token; neither it nor RFC 7519 section 4.1.6 has a recipient refuse a token whose `iat` lies in the future.'))),
      ],
      comments: [
        'The stimuli are the Status List Token faults (JWT) of the RP catalogue\'s `RP_PP_SM_Revocation`, served for `SL-WP-A`, and two HTTP errors for the list\'s URL. `status-list.signer-wp-a-revocation` is not one: `WP-A`\'s revocation signer is the valid signer of `SL-WP-A`.',
        'A forged list would let a revoked Wallet Instance pass as valid, so the token is also sent signed by a key its certificate chain does not certify (with and without that key in a `jwk` header), without a signature, and with a signer certificate the listed anchor did not sign (its certificate signature broken, or issued by a CA that only carries the name of the anchor): Token Status List section 8.3 has the Status List Token validated, its signature and its claims as section 5.1 defines them; its signer is trusted through the revocation anchor `TL-WP` publishes for `WP-A`, as in the steps with a signer under another anchor, and RFC 5280 section 6.1.3 (a)(1) verifies the signature on every certificate of the path. `exp` or `iat` as a string are no NumericDate (RFC 7519 section 2; Token Status List section 5.1), and an `exp` before `iat` lies in the past.',
        'The last pair of steps is informational: the token has an `iat` in the future, which no specification has a Provider refuse; a Provider that issues relies on a list that claims to be issued later than now.',
        'A PID Provider rejects (decision 2); an Attestation Provider follows its ICS-18 policy (`POLICY`).',
      ],
    }),
    testCase(format, grant, {
      id: id('014_UF'),
      objective: `Verify that the PID Provider rejects a WIA signed with an algorithm outside the ECCG agreed cryptographic mechanisms (\`ES256K\`, \`HS256\`) ${where}.`,
      references: ['[ARF] Annex 2, WUA_04, OIA_03', '[ECCG ACM]', '[RFC8725] section 3.1'],
      steps: [faultStep(format, grant, 'wia.es256k', invalidClient), faultStep(format, grant, 'wia.hs256', invalidClient)],
    }),
    testCase(format, grant, {
      id: id('015'),
      objective: `Verify that the PID Provider issues the PID in ${FORMAT_NAMES[format]} format with an expiry no later than the end of the WIA's revocation maintenance period, when that period ends in 31 days.`,
      references: ['[ARF] Annex 2, ISSU_12c, WUA_30', '[TS3] sections 2.4.1, 2.4.2 and 2.4.3'],
      steps: [faultStep(format, grant, 'wia.maintenance-31-days', maintenanceConf(format, 'WIA'))],
      comments: [
        'PID only. The KA keeps its maintenance period of more than a year, so only the WIA bounds the expiry.',
        'An EUDI/TS3 requirement (TS3 section 2.4.3, ARF ISSU_12c), not one of OpenID4VCI. The stimulus is 31 days, the remaining period TS3 section 2.4.2 guarantees a Wallet Unit can always present ("at least 31 days in the future"); before the spec review of 2026-11-20 it was 30 days, below that guarantee, which a Provider with a 30-day PID could not meet with any validity it declares.',
      ],
    }),
    testCase(format, grant, {
      id: id('016_UF'),
      objective: `Verify that the PID Provider rejects a WIA whose revocation maintenance period ends tomorrow, below the minimum remaining period it requires, or issues a PID that expires no later than that end.`,
      references: ['[ARF] Annex 2, ISSU_12c', '[TS3] sections 2.4.1 and 2.4.3'],
      steps: [
        faultStep(format, grant, 'wia.maintenance-tomorrow', {
          codes: ['REJ', 'CONF'],
          oneOf: true,
          checks: ['maintenance-period'],
          text: 'Either the Provider issues no credential and no token and answers with HTTP 4xx and an OAuth error object, or it issues a PID that passes every check of `ISS` and whose `exp` is no later than the `exp` of the WIA\'s `client_status` claim (`maintenance-period`); never HTTP 5xx.',
        }),
      ],
      comments: [
        'An EUDI/TS3 requirement: TS3 section 2.4.3 "The technical validity period of a PID SHALL end before the `client_status.exp` of the WIA" and ARF ISSU_12c. WUA_32 (communicating a minimum remaining period) is not the rule tested here.',
      ],
    }),
    // Coverage audit of 2026-12-17 (issuer catalogue section 8.5).
    testCase(format, grant, {
      id: id('017_UF'),
      objective: `Verify that the PID Provider rejects a WIA ${where} whose signing certificate, issued under the anchor \`TL-WP\` publishes for \`WP-A\`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30a, WPNot_04', '[TS3] section 2.2.1.2', PATH, PAR],
      steps: (['wia.signer-cert-expired', 'wia.signer-cert-not-yet-valid', 'wia.signer-cert-bitflip', 'wia.signer-lookalike-ca'] as const).map((fault) => faultStep(format, grant, fault, invalidClient)),
      comments: [
        'In the last step the signing certificate names the listed anchor as its issuer and has a valid signature, made by another key: a Provider that matches the issuer name or the key identifier and does not verify the signature with the key of the anchor accepts a WIA anybody can make (RFC 5280 section 6.1.3 (a)(1)).',
        'The anchor is the right one and the WIA itself is valid and correctly signed: only the certification path fails (RFC 5280 section 6.1.3 (a): the signature and the validity period of every certificate of the path). In `PP_WS_SM_ClientAttestation_004_UF` the anchor is not on `TL-WP`; here it is.',
      ],
    }),
    testCase(format, grant, {
      id: id('018_UF'),
      objective: `Verify that the PID Provider rejects a WIA ${where} that carries no \`x5c\`, and a WIA whose \`x5c\` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose \`x5c\` also carries the trust anchor, and one whose signing certificate does not assert \`digitalSignature\`.`,
      references: ['[TS3] section 2.2.1.2', '[HAIP] section 4.4.1', '[RFC 5280] section 4.2.1.3', ACBA_CHECKS, PAR],
      steps: [
        faultStep(format, grant, 'wia.x5c-missing', invalidClient),
        faultStep(format, grant, 'wia.x5c-other-certificate', invalidClient),
        faultStep(
          format,
          grant,
          'wia.x5c-with-anchor',
          recordedOutcome('HAIP 1.0 section 4.4.1 has the wallet send the signing certificate and optionally "a trust certificate chain excluding the trust anchor"; no rule has the Authorization Server refuse a chain that also carries the anchor, and the path validates without it.'),
        ),
        faultStep(
          format,
          grant,
          'wia.signer-cert-key-agreement',
          recordedOutcome('RFC 5280 section 4.2.1.3 defines `digitalSignature` as the bit for keys that verify signatures other than on certificates and CRLs; it states no rule that the verifier of a JWS refuse a key without it. Rejecting is the hardened behaviour, and what the reference validator does.'),
        ),
      ],
      comments: [
        'Step 2 is the forgery a Provider must not fall for: the certificate in `x5c` is `WP-A`\'s own and chains to `TL-WP`, but the WIA was signed with another key. Only the signature check tells.',
        'Steps 3 and 4 are informational: the rule broken binds the party that builds the WIA, and no specification names the rejection (the rule of issuer catalogue section 8.3).',
      ],
    }),
    testCase(format, grant, {
      id: id('019'),
      objective: `Verify that the PID Provider accepts the WIA and the KA of \`CW-I\` ${where}: their signing certificate is issued by an intermediate CA under the anchor that \`TL-WP\` publishes for \`WP-I\`, and \`x5c\` carries the signing certificate and the intermediate CA certificate.`,
      references: ['[ARF] Annex 2, ISSU_19, ISSU_28, ISSU_30a', '[TS3] sections 2.2.1.2 and 2.2.2.2', '[HAIP] sections 4.4.1 and 4.5.1', PATH],
      also: [CW_I],
      steps: [validStep(format, grant, { unit: 'CW-I', why: 'its WIA and KA are signed under the intermediate CA `CA-WP-I-INT` of `WP-I`' })],
      comments: [
        'HAIP 1.0 section 4.4.1 lets the `x5c` of the WIA carry "a trust certificate chain excluding the trust anchor"; TS3 section 2.2.1.2 requires that the signing certificate "can be verified with a trust anchor found on the Trusted List for Wallet Providers", which a path through an intermediate CA is. ISSU_28: every Wallet Provider on the list is accepted.',
        'The valid half of `PP_WS_SM_ClientAttestation_020_UF` and `PP_WS_SM_KeyAttestation_017_UF` of the same variant.',
      ],
    }),
    testCase(format, grant, {
      id: id('020_UF'),
      objective: `Verify that the PID Provider rejects a WIA of \`CW-I\` ${where} whose \`x5c\` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert \`keyCertSign\`, or stands in a path longer than a \`pathLenConstraint\` allows.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30a', '[TS3] section 2.2.1.2', '[HAIP] section 4.4.1', '[RFC7515] section 4.1.6', PATH, PAR],
      also: [CW_I],
      control: id('019'),
      steps: (
        [
          'wia.intermediate-missing',
          'wia.intermediate-expired',
          'wia.intermediate-not-yet-valid',
          'wia.intermediate-bitflip',
          'wia.intermediate-lookalike-ca',
          'wia.intermediate-not-ca',
          'wia.intermediate-no-cert-sign',
          'wia.path-length-exceeded',
        ] as const
      ).map((fault) => faultStep(format, grant, fault, invalidClient, { walletUnit: 'CW-I' })),
      comments: [
        'The positive control is `PP_WS_SM_ClientAttestation_019`: a Provider that accepts no WIA under an intermediate CA at all would pass these steps by refusing every WIA of `CW-I`.',
        'Without the intermediate CA certificate no path leads from the signing certificate to an anchor of `TL-WP`: the list publishes `CA-WP-I`, not `CA-WP-I-INT`. With an expired one the path exists and fails RFC 5280 section 6.1.3 (a) (2).',
        'RFC 7515 section 4.1.6 on `x5c`: "The recipient MUST validate the certificate chain according to RFC 5280 [RFC5280] and consider the certificate or certificate chain to be invalid if any validation failure occurs."',
        'Steps 3 to 8 are the other checks RFC 5280 makes on a CA certificate of the path: its validity period (section 6.1.3 (a)(2)); the signature of its issuer on it (section 6.1.3 (a)(1)), with the valid certificate broken and with a certificate that a CA with the name of the anchor and another key signed; `cA` true (section 6.1.4 (k)); `keyCertSign` (section 6.1.4 (n)); and the path length (section 6.1.4 (l)). In each the signing certificate verifies under the certificate above it, so a Provider that checks the WIA against `x5c[0]` and `x5c[0]` against `x5c[1]` without validating `x5c[1]` up to the listed anchor accepts a forged chain.',
      ],
    }),
    testCase(format, grant, {
      id: id('021_UF'),
      objective: `Verify that the PID Provider rejects ${where} a WIA with \`alg\` \`none\`, and a PoP with \`alg\` \`none\`, protected with \`HS256\` keyed with the \`cnf\` public key, or signed with \`ES256K\`; and record how it treats a WIA that its Wallet Provider signed with \`RS256\`.`,
      references: ['[ARF] Annex 2, WUA_04, OIA_03', '[TS3] section 2.6', ACBA_CHECKS, '[RFC 8725] sections 3.1 and 3.2', PAR],
      steps: (['wia.alg-none', 'wia.rs256', 'wia-pop.alg-none', 'wia-pop.hs256', 'wia-pop.es256k'] as const).map((fault) =>
        faultStep(format, grant, fault, fault.endsWith('.alg-none') ? unsecured : fault === 'wia.rs256' ? rs256Info : invalidClient),
      ),
      comments: [
        'The two steps with `alg` `none` also pass with `invalid_request`, as the unsecured DPoP proof of `PP_WS_SM_TokenBinding_014_UF` does: the JWT has an empty signature part, a Provider that reads the header as a signed compact JWS refuses the value before it reads `alg`, and RFC 6749 section 5.2 has `invalid_request` for a request that is "otherwise malformed". draft-ietf-oauth-attestation-based-client-auth-12 section 7.4 names `invalid_client` as "the more general" code without requiring it (issuer catalogue sections 8.10 and 8.12).',
        'Complements `PP_WS_SM_ClientAttestation_014_UF` (`ES256K` and `HS256` on the WIA). draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2, item 3: the `alg` of each JWT "is not none"; section 5.1: the PoP "MUST be digitally signed using an asymmetric cryptographic algorithm", so `HS256` fails it; TS3 section 2.6 allows `ES256`, `ES384` and `ES512` only.',
        'In the `ES256K` step the WIA is valid and names the secp256k1 key in `cnf`, so the algorithm of the PoP is the only difference; in the `RS256` step the RSA certificate is issued under the anchor of `WP-A`.',
        'Step 2 is informational (the rule of issuer catalogue section 8.3, as `PP_WS_SM_KeyAttestation_018_UF` step 3 for the KA): the WIA is validly signed with `RS256`, a registered asymmetric algorithm, by an RSA certificate under the listed anchor. TS3 section 2.6 binds the Wallet Provider that signs; item 3 of section 7.1 of the draft leaves the choice of algorithm to the Provider.',
      ],
    }),
    testCase(format, grant, {
      id: id('022_UF'),
      objective: `Verify that the PID Provider rejects ${where} a WIA whose payload was changed after signing, a PoP whose signature or payload was changed after signing, and a PoP signed with a key it names itself in a \`jwk\` header instead of the WIA's \`cnf\` key.`,
      references: [ACBA_CHECKS, '[RFC7515] section 5.2', PAR],
      relevancy: relevancy.genericRequired,
      steps: (['wia.payload-modified', 'wia-pop.signature-bitflip', 'wia-pop.payload-modified', 'wia-pop.jwk-header'] as const).map((fault) => faultStep(format, grant, fault, invalidClient)),
      comments: [
        'Complements `PP_WS_SM_ClientAttestation_003_UF` (signature of the WIA corrupted) and `_008_UF` (PoP signed with another key). The changed payloads stay valid in every claim, so the signature is the only check that fails.',
        'Last step: the key that verifies the PoP is the one in the WIA\'s `cnf` claim (draft-ietf-oauth-attestation-based-client-auth-12 section 7.2, item 4: "The signature of the Client Attestation PoP JWT verifies with the public key contained in the cnf claim of the Client Attestation JWT"), never a key the PoP brings along.',
      ],
    }),
    testCase(format, grant, {
      id: id('023_UF'),
      objective: `Verify that the PID Provider rejects ${where} a WIA and a PoP that are not a JWT in compact serialization of three parts: two parts, and four parts.`,
      references: [ACBA_CHECKS, '[RFC7515] section 7.1', PAR],
      relevancy: relevancy.genericRequired,
      steps: (['wia.two-part', 'wia.four-part', 'wia-pop.two-part', 'wia-pop.four-part'] as const).map((fault) => faultStep(format, grant, fault, anyCode)),
      comments: [
        'draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2, item 1: "There is precisely one OAuth-Client-Attestation HTTP request header field containing a Client Attestation JWT", and one `OAuth-Client-Attestation-PoP` "containing a Client Attestation PoP JWT"; sections 4 and 5.1 carry the JWT "in compact serialization" (draft 07 section 6.2: "a single well-formed JWT"). The expected result names no error code (issuer catalogue decision 1): `invalid_client` and `invalid_request` both describe a header that is no JWT.',
        '`PP_WS_SH_Encoding_001_UF` sends the two-part WIA at the token endpoint of the pre-authorized code flow; this test case adds the PoP, the four-part form and the pushed authorization request.',
      ],
    }),
    testCase(format, grant, {
      id: id('024_UF'),
      objective: `Verify that the PID Provider rejects ${where} a WIA that lacks a required claim or header parameter (\`cnf\`, \`exp\`, \`sub\`, \`typ\`, \`iat\`, one per step), and a WIA whose \`exp\` is a string.`,
      references: [`${DRAFT} sections 4 and 7.1`, '[RFC7519] section 2', PAR],
      relevancy: relevancy.genericRequired,
      steps: (['wia.cnf-missing', 'wia.exp-missing', 'wia.sub-missing', 'wia.typ-missing', 'wia.exp-string', 'wia.iat-missing'] as const).map((fault) => faultStep(format, grant, fault, invalidClient)),
      comments: [
        'draft-ietf-oauth-attestation-based-client-auth-12 section 7.1, item 2: "The Client Attestation JWT contains all required claims and header parameters as per Section 4", which makes `typ`, `alg`, `sub`, `exp`, `cnf` and `iat` REQUIRED. RFC 7519 section 2: a NumericDate is a JSON numeric value.',
        'Step 6 (no `iat`) since issuer catalogue section 8.12: draft 12 made `iat` REQUIRED ("make iat claim of Client Attestation JWT REQUIRED", document history -12); draft 07 section 5.1 had it OPTIONAL, so a Provider that implements draft 07 may accept the WIA and fails the step. The valid WIA carries `iat`, so the positive control is the same under both drafts.',
        'No step removes `iss`: draft 12 defines no `iss` for the Client Attestation JWT (removed in draft 08), TS3 section 2.3.2 says "`iss` is not required in either the WIA or KA", and the valid WIA of the suite carries none. Draft 07 section 5.1 required it; a Provider that implements draft 07 refuses the positive control.',
      ],
    }),
    testCase(format, grant, {
      id: id('025_UF'),
      objective: `Verify that the PID Provider rejects ${where} a PoP that lacks a required claim or header parameter (\`aud\`, \`jti\`, \`iat\`, \`typ\`, one per step), and a PoP whose \`iat\` is a string; and record how it treats a PoP without \`iss\`.`,
      references: [`${DRAFT} sections 5.1 and 7.2`, '[RFC7519] section 2', PAR],
      relevancy: relevancy.genericRequired,
      steps: (['wia-pop.aud-missing', 'wia-pop.jti-missing', 'wia-pop.iat-missing', 'wia-pop.iss-missing', 'wia-pop.typ-missing', 'wia-pop.iat-string'] as const).map((fault) =>
        faultStep(format, grant, fault, fault === 'wia-pop.iss-missing' ? popIssInfo : invalidClient),
      ),
      comments: [
        'draft-ietf-oauth-attestation-based-client-auth-12 section 7.2, item 2: "The Client Attestation PoP JWT contains all required claims and header parameters as per Section 5.1": `typ`, `alg`, `aud`, `jti` and `iat` are REQUIRED; `exp` is not a claim of the PoP since draft 06.',
        'Step 4 is informational since issuer catalogue section 8.12. Draft 12 defines no `iss` for the PoP (document history -08: "remove iss from Client Attestation JWT and Client Attestation PoP JWT"), and section 5.1 says "All claims that are not understood by implementations MUST be ignored". Draft 07, which OpenID4VCI 1.0 names, required it (sections 5.2 and 9, item 3), so a Provider that refuses the PoP conforms to draft 07 and one that accepts it to draft 12. Until the catalogue followed draft 12 the step expected the rejection (EUDIPLO/eudiplo#1950).',
      ],
    }),
    testCase(format, grant, {
      id: id('026_UF'),
      objective: `Verify that the PID Provider rejects ${where} a PoP whose \`iat\` lies in the future beyond \`T_skew\`, and record how it treats a PoP whose \`iss\` is not the \`client_id\` of the request.`,
      references: [`${DRAFT} sections 5.1, 7.2 and 10.7`, PAR],
      relevancy: relevancy.genericRequired,
      steps: [faultStep(format, grant, 'wia-pop.iss-other', popIssInfo), faultStep(format, grant, 'wia-pop.iat-future', invalidClient)],
      comments: [
        'draft-ietf-oauth-attestation-based-client-auth-12 section 7.2, item 6: the creation time of the PoP "is within an acceptable window per local policy"; section 10.7: the server "MUST first evaluate the iat of the Client Attestation PoP and reject any Client Attestation PoP whose iat falls outside this time window". `PP_WS_SM_ClientAttestation_009_UF` has the stale `iat`; this is the other side of the window.',
        'Step 1 is informational since issuer catalogue section 8.12: draft 12 compares the `client_id` of the request with the `sub` of the Client Attestation JWT only (section 7.1, item 7: a `client_id` in the request "matches the sub claim of the Client Attestation JWT"; section 7.5) and defines no `iss` of the PoP. Draft 07 section 9, item 13, also compared it with "the iss claim of the Client Attestation PoP JWT", so a Provider that implements draft 07 refuses the PoP.',
      ],
    }),
    testCase(format, grant, {
      id: id('027_UF'),
      objective: `Verify that the PID Provider issues no PID ${where} when the WIA gives it no status it can check: the WIA has no \`client_status\` claim, or its status index lies beyond the end of \`SL-WP-A\`.`,
      references: ['[ARF] Annex 2, ISSU_21, WUA_25', '[TS3] sections 2.4.2 and 2.4.3', '[Token Status List] section 8.3'],
      steps: [faultStep(format, grant, 'wia.client-status-missing', rejForState()), faultStep(format, grant, 'wia.status-idx-out-of-range', rejForState())],
      comments: [
        'TS3 section 2.4.2: "A Wallet Provider SHALL include a `client_status` object in every WIA it issues"; section 2.4.3 and ISSU_21 have a PID Provider check the revocation status of the WIA it receives during issuance, which it cannot do without a status reference; Token Status List section 8.3 fails the validation of an index outside the list. As for `PP_WS_SM_ClientAttestation_013_UF`, no specification names the request at which the Provider refuses.',
        'A PID Provider rejects (decision 2); an Attestation Provider follows its ICS-18 policy (`POLICY`).',
      ],
    }),
    testCase(format, grant, {
      id: id('028_UF'),
      objective: `Record how the PID Provider treats the WIA of a suspended Wallet Instance ${where}: its entry in \`SL-WP-A\` is 0x02 (\`SUSPENDED\`).`,
      references: ['[Token Status List] section 7.1', '[TS3] sections 2.4 and 2.5', '[ARF] Annex 2, ISSU_21'],
      relevancy: relevancy.specificOptional,
      steps: [
        suspensionStep('wia'),
        issuanceStep(
          format,
          grant,
          'all valid; its WIA refers to the suspended entry',
          recordedOutcome('Token Status List section 7.1 defines 0x02 as `SUSPENDED`, "temporarily invalid"; TS3 sections 2.4 and 2.5 define revocation only for a WIA and no suspension, and ISSU_21 speaks of a revoked Wallet Unit.'),
        ),
      ],
      comments: [
        'Informational: no requirement of the EUDI profile makes a Wallet Provider suspend a Wallet Instance or a Provider refuse a suspended one. A Provider that treats every status other than 0x00 as not valid rejects, which is the hardened behaviour and what the reference validator does. `PP_WS_SM_ClientAttestation_012_UF` is the revoked entry.',
      ],
    }),
    testCase(format, grant, {
      id: id('029_UF'),
      objective: `Verify that the PID Provider rejects ${where} a WIA that has expired by one minute more than the clock tolerance \`T_skew\` it declares, and record how it treats one that has expired by half of that tolerance.`,
      references: [`${DRAFT} section 4`, '[RFC7519] section 4.1.4', PAR],
      relevancy: relevancy.genericRequired,
      steps: [
        faultStep(
          format,
          grant,
          'wia.exp-within-skew',
          recordedOutcome('RFC 7519 section 4.1.4 lets an implementation "provide for some small leeway"; how much of the tolerance it declares the Provider applies is its own choice.'),
        ),
        faultStep(format, grant, 'wia.exp-beyond-skew', invalidClient),
      ],
      comments: [
        '`PP_WS_SM_ClientAttestation_007_UF` places `exp` one hour beyond `T_skew`; this test case places it at the boundary. draft-ietf-oauth-attestation-based-client-auth-12 section 4: "The Authorization Server or Resource Server MUST reject any JWT with an expiration time that has passed, subject to allowable clock skew between systems".',
        'Step 1 needs a declared `T_skew` of at least four seconds (ICS-14) and is NOT APPLICABLE below that; `T_skew` is capped at 5 minutes (issuer catalogue section 3.5).',
      ],
    }),
  ];
  return grant === 'PA' ? all : all.filter((d) => !PA_ONLY.has(d.id.replace('PP_WS_SM_ClientAttestation_', '')));
}

export const definitions = [...clientAttestation('SD', 'PA'), ...clientAttestation('SD', 'AC')];
