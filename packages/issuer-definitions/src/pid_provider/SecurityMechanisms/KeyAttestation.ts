// PP_WS_SM_KeyAttestation: the KA at the credential endpoint, in the `key_attestation` header of the key proof and as
// the `attestation` proof type, issuer catalogue section 5.1.3. One definition per test case and variant; the variants
// run so far are `SD` × `PA`, as for the positive control `PP_WS_IA_MainInteraction_001`.
import { type FormatVariant, type GrantVariant, type IssuerExpectation, type IssuerTestCaseDefinition, issuerProfiles, relevancy } from '@eudi-pcaf/core';
import { FORMAT_NAMES, GRANT_NAMES, iss, pidProfile } from '../../wording';
import {
  attestationFaultStep,
  attestationProofStep,
  CW_I,
  faultStep,
  issuanceStep,
  maintenanceConf,
  recordedOutcome,
  rejected,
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

const OPENID4VCI = '[OpenID4VCI] Appendix D';
const D1 = '[OpenID4VCI] Appendix D.1';
const F4 = '[OpenID4VCI] Appendix F.4';
const PATH = '[RFC 5280] section 6.1';
const LEVEL_FAULTS = [
  'ka.key-storage-moderate',
  'ka.key-storage-basic',
  'ka.key-storage-absent',
  'ka.user-authentication-moderate',
  'ka.user-authentication-basic',
  'ka.user-authentication-absent',
] as const;

const testCase = securityTestCase({ relevancy: relevancy.specificRequired });

const invalidProof = rejected('invalid_proof');

/** `PP_WS_SM_KeyAttestation_007_UF` steps 3 and 4: the `nonce` of a KA in a `jwt` proof is not checked by a rule of the Credential Issuer. */
const jwtNonceInfo: IssuerExpectation = {
  codes: ['INFO'],
  text: 'Whether the Provider rejects the request or issues the PID is recorded; HTTP 5xx fails. OpenID4VCI 1.0 Appendix F.4 and TS3 section 2.2.2.2 require the `c_nonce` in the `jwt` proof, which carries it, not in its KA.',
};

/**
 * `PP_WS_SM_KeyAttestation_018_UF` step 3: a KA in the `key_attestation` header of a `jwt` proof that the Wallet Provider
 * signed with `RS256`. The rules it breaks bind the Wallet Provider and the wallet; ARF WUA_04, which binds the Provider
 * too, depends on a deadline of ECCG ACM v2.0 that may be set nationally. `ka.es256k` (`_012_UF`) is the algorithm that
 * document does not hold at all.
 */
const rs256Info = recordedOutcome(
  'TS3 section 2.6 has the Wallet Provider sign a KA with `ES256`, `ES384` or `ES512` ("No other curve-algorithm combinations are allowed for these purposes") and the Provider "support all of these"; OpenID4VCI 1.0 Appendix F.1 has the `alg` of a `key_attestation` header "match one of the values listed in the `proof_signing_alg_values_supported` metadata parameter", a rule for the wallet. For the Provider, Appendix D.1 forbids `none` and symmetric algorithms only, and Appendix F.4 leaves the algorithm of the key proof, which is the `jwt` proof here, to what is "supported by the application" and "acceptable per local policy". ARF WUA_04 has the Provider "only use cryptographic algorithms included in the [ECCG Agreed Cryptographic Mechanisms v2.0]" when it verifies a KA: RSA with PKCS#1 v1.5 is one of them (legacy), and for a modulus between 1900 and 3000 bits section 4.1 of that document ends the acceptability on 31 December 2025 but lets "a later acceptability deadline for user/data authentication" be "set on a national level", so it does not decide the step for every Provider. Rejecting a KA signed with an algorithm outside the Provider\'s own metadata (`invalid_proof`) is the hardened behaviour, and what the reference validator does.',
);

/**
 * `PP_WS_SM_KeyAttestation_022_UF`, last two steps: a `c_nonce` the Provider issued itself, to another session or for an
 * earlier credential request, is not one a specification has it refuse.
 */
const issuedNonceInfo = recordedOutcome(
  'OpenID4VCI 1.0 Appendix F.4 has the nonce of the key proof match "the server-provided `c_nonce` value", which this value is; section 13.8: "A Wallet can continue using a given nonce until it is rejected by the Credential Issuer. The Credential Issuer determines for how long a particular nonce can be used." Rejecting it (`invalid_nonce`) is the hardened behaviour.',
);

function keyAttestation(format: FormatVariant, grant: GrantVariant): IssuerTestCaseDefinition[] {
  const id = (n: string) => `PP_WS_SM_KeyAttestation_${n}`;
  const where = `at the credential endpoint in the ${GRANT_NAMES[grant]}`;
  return [
    testCase(format, grant, {
      id: id('001'),
      objective: `Verify that the PID Provider accepts a valid KA from the Wallet Provider \`WP-A\` ${where}, in the key proof's \`key_attestation\` header and as the \`attestation\` proof type, and binds every credential to one of its \`attested_keys\`.`,
      references: ['[ARF] Annex 2, WUA_09a, WUA_11a, WUA_12', '[OpenID4VCI] Appendix D, Appendix F.1 and F.3'],
      steps: [
        validStep(format, grant),
        issuanceStep(
          format,
          grant,
          'all valid except that the credential request carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof',
          { ...iss(format), text: `${iss(format).text} The credential is bound to the key the KA attests.` },
          { proofType: 'attestation' },
        ),
      ],
      comments: [
        'The `attestation` proof type is run where the Provider\'s metadata lists it in `proof_types_supported` of the configuration; EUDIPLO does.',
        'The valid half of every `PP_WS_SM_KeyAttestation_*_UF` test case of the same variant; `holder-binding` of `ISS` checks the binding to an attested key.',
      ],
    }),
    testCase(format, grant, {
      id: id('002_UF'),
      objective: `Verify that the PID Provider rejects a PID request without KA ${where}.`,
      references: ['[ARF] Annex 2, WUA_05, WUA_11a, ISSU_21', OPENID4VCI],
      steps: [faultStep(format, grant, 'ka.missing', invalidProof)],
      comments: ['PID only.'],
    }),
    testCase(format, grant, {
      id: id('003_UF'),
      objective: `Verify that the PID Provider rejects a KA with an invalid signature ${where}.`,
      references: ['[ARF] Annex 2, WUA_11a', '[OpenID4VCI] Appendix D and F.4'],
      steps: [faultStep(format, grant, 'ka.signature-bitflip', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('004_UF'),
      objective: `Verify that the PID Provider rejects a KA signed under an anchor that \`TL-WP\` does not publish ${where}: \`CA-X\`, \`PP-A\`, the withdrawn \`WP-W\`; and record how it treats a KA under \`WP-A\`'s WIA CA.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_28, ISSU_30', '[TS3] section 2.2.2.2', '[ETSI TS 119 602]'],
      steps: [
        ...(['ka.signer-ca-x', 'ka.signer-pp-a', 'ka.signer-wp-w'] as const).map((fault) => faultStep(format, grant, fault, invalidProof)),
        faultStep(format, grant, 'ka.signer-wia-ca', {
          codes: ['INFO'],
          text: 'Whether the Provider rejects the KA or issues the PID is recorded; HTTP 5xx fails. Both conform: TS3 section 2.2.2.2 requires a chain to "a trust anchor found on the Trusted List for Wallet Providers", which the WIA CA of `WP-A` is.',
        }),
      ],
      comments: [
        'Stimulus (c): `TL-WP` publishes the withdrawal of `WP-W` by leaving its issuance services out (ETSI TS 119 602 Annex D has no status value for it), so for the Provider it is an anchor the list does not publish, like (a) and (b), under an entity the list still names.',
        'Stimulus (d) is informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): TS3 and ARF ISSU_28 and ISSU_30 bind the anchors to the Wallet Provider, not to one of its services, and TS3 section 3.2, which is informative, maps no KA field to a service.',
      ],
    }),
    testCase(format, grant, {
      id: id('005_UF'),
      objective: `Verify that the PID Provider rejects an expired KA ${where}.`,
      references: [OPENID4VCI, '[RFC7519] section 4.1.4'],
      relevancy: relevancy.genericRequired,
      steps: [faultStep(format, grant, 'ka.exp-past', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('006_UF'),
      objective: `Verify that the PID Provider rejects a key proof signed with a key that the KA does not list in \`attested_keys\` ${where}.`,
      references: ['[ARF] Annex 2, WUA_09a, WUA_12', '[OpenID4VCI] Appendix D and F.1'],
      steps: [faultStep(format, grant, 'proof.key-not-attested', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('007_UF'),
      objective: `Verify that the PID Provider, which offers a nonce endpoint, rejects a KA without \`nonce\` sent as the \`attestation\` proof type ${where}, and record how it treats the \`nonce\` of a KA in the \`key_attestation\` header of a \`jwt\` proof.`,
      references: ['[ARF] Annex 2, WUA_10b', '[OpenID4VCI] Appendix D.1, F.1, F.3 and F.4', '[TS3] section 2.2.2.2'],
      profile: [...pidProfile(format, grant), issuerProfiles['P-DPN']],
      // Step 5 switches on the `attestation` proof type: its control is the test case that shows the Provider accepts it.
      control: id('001'),
      steps: [
        validStep(format, grant, { unit: 'CW-2', why: 'another session; the nonce of the next step is a `c_nonce` fetched outside the issuance of that step and not used before' }),
        validStep(format, grant, { why: 'the KA carries the `c_nonce` of this request in its `nonce` claim', action: { keyAttestationNonce: true } }),
        faultStep(format, grant, 'ka.nonce-other-session', jwtNonceInfo, { keyAttestationNonce: true }),
        faultStep(format, grant, 'ka.nonce-missing', jwtNonceInfo, { keyAttestationNonce: true }),
        faultStep(format, grant, 'ka.nonce-missing', rejected(['invalid_nonce', 'invalid_proof']), { proofType: 'attestation' }),
      ],
      comments: [
        'The positive control is `PP_WS_SM_KeyAttestation_001`, whose second step shows that the Provider accepts a valid KA as the `attestation` proof type: without it, a Provider that does not support that proof type would pass step 5 by rejecting it.',
        'As the `attestation` proof type the KA is the key proof, so OpenID4VCI 1.0 Appendix F.4 ("if the server has a Nonce Endpoint, the nonce in the key proof matches the server-provided `c_nonce` value") and TS3 section 2.2.2.2 require its `c_nonce`: step 5 expects the rejection.',
        'In a `jwt` proof (steps 3 and 4) the nonce that F.4 and TS3 section 2.2.2.2 ("the `jwt` element includes a valid `c_nonce`") require is the proof\'s own, which is valid. Appendix F.1 says the KA\'s `nonce` "MUST be set to a server-provided `c_nonce`", a rule for the wallet that F.4 does not turn into a check of the Credential Issuer; step 4 is the same request as the valid baseline of the area. Both steps are informational since the spec review of 2026-11-20 (issuer catalogue section 8.3).',
      ],
    }),
    testCase(format, grant, {
      id: id('008_UF'),
      objective: `Verify that the PID Provider rejects the KA of a revoked WSCD ${where}.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30, WUA_11a', '[Token Status List]', '[TS3] section 2.5'],
      steps: [revocationStep('ka'), issuanceStep(format, grant, 'all valid; its KA refers to the revoked entry', rejForState())],
    }),
    testCase(format, grant, {
      id: id('009_UF'),
      objective: `Verify that the PID Provider issues no PID ${where} when the status of the KA cannot be obtained: the list is unreachable, or it is a Status List Token with a bad signature, expired, malformed or signed under a wrong anchor.`,
      references: ['[ARF] Annex 2, ISSU_21, WUA_11a', '[Token Status List] sections 5.1 and 8.3', '[TS3] section 2.5', PATH, '[RFC7519] section 2'],
      steps: [
        ...STATUS_LIST_HTTP.flatMap((status) => statusListSteps(format, grant, 'ka', status)),
        ...STATUS_LIST_FAULTS.flatMap((fault) => statusListSteps(format, grant, 'ka', fault)),
        ...STATUS_LIST_RECORDED.flatMap((fault) => statusListSteps(format, grant, 'ka', fault, recordedOutcome('Token Status List section 8.3 has the Provider check `exp` and `ttl` of a Status List Token; neither it nor RFC 7519 section 4.1.6 has a recipient refuse a token whose `iat` lies in the future.'))),
      ],
      comments: [
        'The stimuli of `PP_WS_SM_ClientAttestation_013_UF`, applied to the status reference of the KA; the last pair of steps (an `iat` in the future) is informational there and here.',
        'A PID Provider rejects (decision 2); an Attestation Provider follows its ICS-18 policy (`POLICY`).',
      ],
    }),
    testCase(format, grant, {
      id: id('010_UF'),
      objective: `Verify that the PID Provider rejects a KA whose \`key_storage\` or \`user_authentication\` is below \`iso_18045_high\` or absent ${where}.`,
      references: ['[ARF] Annex 2, WUA_34, ISSU_27d, WIAM_14b', OPENID4VCI],
      steps: LEVEL_FAULTS.map((fault) => faultStep(format, grant, fault, invalidProof)),
      comments: ['PID only.'],
    }),
    testCase(format, grant, {
      id: id('011'),
      objective: `Verify that the PID Provider issues the PID in ${FORMAT_NAMES[format]} format with an expiry no later than the end of the KA's revocation maintenance period, when that period ends in 31 days.`,
      references: ['[ARF] Annex 2, ISSU_12c, WUA_30', '[TS3] sections 2.4.1, 2.4.2 and 2.4.3'],
      steps: [faultStep(format, grant, 'ka.maintenance-31-days', maintenanceConf(format, 'KA'))],
      comments: [
        'PID only. The WIA keeps its maintenance period of more than a year, so only the KA bounds the expiry.',
        'An EUDI/TS3 requirement (TS3 section 2.4.3, ARF ISSU_12c). The stimulus is 31 days, the remaining period TS3 section 2.4.2 guarantees; it was 30 days before the spec review of 2026-11-20.',
      ],
    }),
    testCase(format, grant, {
      id: id('012_UF'),
      objective: `Verify that the PID Provider rejects a KA whose \`typ\` is \`JWT\`, and a KA signed with \`ES256K\`, ${where}.`,
      references: ['[OpenID4VCI] Appendix D.1', '[ARF] Annex 2, WUA_04', '[ECCG ACM]'],
      steps: [faultStep(format, grant, 'ka.typ-jwt', invalidProof), faultStep(format, grant, 'ka.es256k', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('013_UF'),
      objective: `Verify how the PID Provider treats a KA of another Wallet Unit, valid in itself, sent with this Wallet Unit's WIA ${where}: it rejects the request, or the outcome is recorded.`,
      references: ['[ARF] Annex 2, WUA_10b', '[TS3] section 2.2'],
      relevancy: relevancy.specificOptional,
      steps: [
        faultStep(format, grant, 'ka.other-unit', {
          codes: ['REJ', 'INFO'],
          oneOf: true,
          text: 'The Provider rejects the request with HTTP 4xx and an OAuth or OpenID4VCI error object, or the outcome (a PID bound to a key of `CW-2`) is recorded in the report; never HTTP 5xx.',
        }),
      ],
      comments: ['Nothing in the request links the KA to the WIA, so a Provider cannot tell the two Wallet Units apart; the catalogue records the behaviour.'],
    }),
    // Coverage audit of 2026-12-17 (issuer catalogue section 8.5).
    testCase(format, grant, {
      id: id('014_UF'),
      objective: `Verify that the PID Provider rejects a KA ${where} whose signing certificate, issued under the anchor \`TL-WP\` publishes for the key attestations of \`WP-A\`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30', '[TS3] section 2.2.2.2', PATH],
      steps: (['ka.signer-cert-expired', 'ka.signer-cert-not-yet-valid', 'ka.signer-cert-bitflip', 'ka.signer-lookalike-ca'] as const).map((fault) => faultStep(format, grant, fault, invalidProof)),
      comments: [
        'In the last step the signing certificate names the listed anchor as its issuer and has a valid signature, made by another key (RFC 5280 section 6.1.3 (a)(1)), as in `PP_WS_SM_ClientAttestation_017_UF` for the WIA.',
        'The anchor is the right one and the KA itself is valid and correctly signed: only the certification path fails (RFC 5280 section 6.1.3 (a)). In `PP_WS_SM_KeyAttestation_004_UF` the anchor is not on `TL-WP`; here it is.',
      ],
    }),
    testCase(format, grant, {
      id: id('015_UF'),
      objective: `Verify that the PID Provider rejects a KA ${where} that carries no \`x5c\`, and a KA whose \`x5c\` holds a trusted certificate of another key than the one that signed it; and record how it treats a KA whose \`x5c\` also carries the trust anchor, and one whose signing certificate does not assert \`digitalSignature\`.`,
      references: ['[TS3] section 2.2.2.2', '[HAIP] section 4.5.1', '[RFC 5280] section 4.2.1.3', F4],
      steps: [
        faultStep(format, grant, 'ka.x5c-missing', invalidProof),
        faultStep(format, grant, 'ka.x5c-other-certificate', invalidProof),
        faultStep(
          format,
          grant,
          'ka.x5c-with-anchor',
          recordedOutcome('HAIP 1.0 section 4.5.1 forbids the wallet to include the trust anchor in the `x5c` of the key attestation; no rule has the Credential Issuer refuse a chain that carries it, and the path validates without it.'),
        ),
        faultStep(
          format,
          grant,
          'ka.signer-cert-key-agreement',
          recordedOutcome('RFC 5280 section 4.2.1.3 defines `digitalSignature` as the bit for keys that verify signatures other than on certificates and CRLs; it states no rule that the verifier of a JWS refuse a key without it. Rejecting is the hardened behaviour, and what the reference validator does.'),
        ),
      ],
      comments: [
        'Step 2 is the forgery a Provider must not fall for: the certificate in `x5c` is `WP-A`\'s own and chains to `TL-WP`, but the KA was signed with another key.',
        'Steps 3 and 4 are informational: the rule broken binds the party that builds the KA, and no specification names the rejection (the rule of issuer catalogue section 8.3).',
      ],
    }),
    testCase(format, grant, {
      id: id('016'),
      objective: `Verify that the PID Provider accepts the KA of \`CW-I\` ${where}: its signing certificate is issued by an intermediate CA under the anchor that \`TL-WP\` publishes for \`WP-I\`, and \`x5c\` carries the signing certificate and the intermediate CA certificate.`,
      references: ['[ARF] Annex 2, ISSU_19, ISSU_28, ISSU_30', '[TS3] section 2.2.2.2', '[HAIP] section 4.5.1', PATH],
      also: [CW_I],
      steps: [validStep(format, grant, { unit: 'CW-I', why: 'its WIA and KA are signed under the intermediate CA `CA-WP-I-INT` of `WP-I`' })],
      comments: [
        'The same issuance as `PP_WS_SM_ClientAttestation_019`, as the valid half of `PP_WS_SM_KeyAttestation_017_UF`: TS3 section 2.2.2.2 requires that the signing certificate of the KA "can be verified with a trust anchor found on the Trusted List for Wallet Providers", which a path through an intermediate CA is.',
      ],
    }),
    testCase(format, grant, {
      id: id('017_UF'),
      objective: `Verify that the PID Provider rejects a KA of \`CW-I\` ${where} whose \`x5c\` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert \`keyCertSign\`, or stands in a path longer than a \`pathLenConstraint\` allows.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30', '[TS3] section 2.2.2.2', '[HAIP] section 4.5.1', PATH],
      also: [CW_I],
      control: id('016'),
      steps: (
        [
          'ka.intermediate-missing',
          'ka.intermediate-expired',
          'ka.intermediate-not-yet-valid',
          'ka.intermediate-bitflip',
          'ka.intermediate-lookalike-ca',
          'ka.intermediate-not-ca',
          'ka.intermediate-no-cert-sign',
          'ka.path-length-exceeded',
        ] as const
      ).map((fault) => faultStep(format, grant, fault, invalidProof, { walletUnit: 'CW-I' })),
      comments: [
        'The positive control is `PP_WS_SM_KeyAttestation_016`: a Provider that accepts no KA under an intermediate CA at all would pass these steps by refusing every KA of `CW-I`.',
        'The WIA of the token request is the valid one of `CW-I`, with its full chain.',
        'Steps 3 to 8 are the checks of RFC 5280 section 6.1 on the intermediate CA certificate, as in `PP_WS_SM_ClientAttestation_020_UF`: validity period, the signature of the anchor on it (broken, or made by a CA with the name of the anchor), `cA`, `keyCertSign` and the path length.',
      ],
    }),
    testCase(format, grant, {
      id: id('018_UF'),
      objective: `Verify that the PID Provider rejects ${where} a KA with \`alg\` \`none\` or protected with \`HS256\` keyed with the public key of its certificate; a KA whose payload was changed after signing; a KA of two or of four parts; and a KA without \`typ\`; and record how it treats a KA that its Wallet Provider signed with \`RS256\`.`,
      references: [D1, F4, '[ARF] Annex 2, WUA_04', '[TS3] sections 2.2.2.2 and 2.6', '[RFC 8725] sections 3.1 and 3.2'],
      steps: (['ka.alg-none', 'ka.hs256', 'ka.rs256', 'ka.payload-modified', 'ka.two-part', 'ka.four-part', 'ka.typ-missing'] as const).map((fault) => faultStep(format, grant, fault, fault === 'ka.rs256' ? rs256Info : invalidProof)),
      comments: [
        'Complements `PP_WS_SM_KeyAttestation_003_UF` (signature corrupted) and `_012_UF` (`typ` `JWT`, `ES256K`). OpenID4VCI 1.0 Appendix D.1: the `alg` of a key attestation "MUST NOT be `none` or an identifier for a symmetric algorithm (MAC)", and its `typ` "MUST be `key-attestation+jwt`".',
        'Step 3 is informational (the rule of issuer catalogue section 8.3): the KA is validly signed with `RS256`, an asymmetric algorithm that Appendix D.1 allows, by a certificate under the listed anchor. TS3 section 2.6 and Appendix F.1 bind the party that builds the KA; neither has the Provider refuse it, and ARF WUA_04 (algorithms of ECCG ACM v2.0 only, also when verifying) leaves the acceptability of an RSA key of 2048 bits after 2025 to a national decision. `PP_WS_SM_KeyAttestation_012_UF` has the algorithm that document does not hold (`ES256K`).',
      ],
    }),
    testCase(format, grant, {
      id: id('019_UF'),
      objective: `Verify that the PID Provider rejects ${where} a KA that lacks a required claim (\`iat\`, \`exp\`, \`attested_keys\`, one per step) and a KA whose \`exp\` or \`iat\` is a string; and record how it treats a KA whose \`iat\` lies in the future, in the \`key_attestation\` header of a \`jwt\` proof.`,
      references: [D1, F4, '[TS3] sections 2.2.2.1 and 2.2.2.2', '[RFC7519] section 2'],
      steps: [
        ...(['ka.iat-missing', 'ka.exp-missing', 'ka.attested-keys-missing', 'ka.exp-string', 'ka.iat-string'] as const).map((fault) => faultStep(format, grant, fault, invalidProof)),
        faultStep(
          format,
          grant,
          'ka.iat-future',
          recordedOutcome('OpenID4VCI 1.0 Appendix F.4 requires the creation time of the key proof to be within an acceptable window; in a `jwt` proof that is the proof\'s own `iat`, which is valid here. No rule bounds the `iat` of a KA carried in its header.'),
        ),
      ],
      comments: [
        'OpenID4VCI 1.0 Appendix D.1: `iat` and `attested_keys` are REQUIRED, and `exp` "MUST be present if the attestation is used with the JWT proof type"; TS3 section 2.2.2.1: `attested_keys` "SHALL contain at least one key"; TS3 section 2.2.2.2 has the Provider verify the KA "in accordance with [OpenID4VCI] Appendix F.4", whose first check is that "all required claims" are contained. A requirement of OpenID4VCI as TS3 applies it.',
        'Last step: informational. As the `attestation` proof type the KA is the key proof and its `iat` is bounded: `PP_WS_SM_KeyAttestation_022_UF`.',
      ],
    }),
    testCase(format, grant, {
      id: id('020_UF'),
      objective: `Verify that the PID Provider issues no PID ${where} when the KA gives it no status it can check: the KA has no \`key_storage_status\` claim, or its status index lies beyond the end of \`SL-WP-A\`.`,
      references: ['[ARF] Annex 2, ISSU_21, WUA_11a', '[TS3] sections 2.4.2 and 2.4.3', '[Token Status List] section 8.3'],
      steps: [faultStep(format, grant, 'ka.key-storage-status-missing', rejForState()), faultStep(format, grant, 'ka.status-idx-out-of-range', rejForState())],
      comments: [
        'TS3 section 2.4.2 has the Wallet Provider include a `key_storage_status` object in every KA; section 2.4.3: "A PID Provider SHALL check the revocation status of both the WIA and the KA received during issuance", which it cannot do without a status reference; Token Status List section 8.3 fails the validation of an index outside the list.',
        'A PID Provider rejects (decision 2); an Attestation Provider follows its ICS-18 policy (`POLICY`).',
      ],
    }),
    testCase(format, grant, {
      id: id('021_UF'),
      objective: `Record how the PID Provider treats the KA of a suspended WSCD ${where}: its entry in \`SL-WP-A\` is 0x02 (\`SUSPENDED\`).`,
      references: ['[Token Status List] section 7.1', '[TS3] sections 2.4 and 2.5', '[ARF] Annex 2, ISSU_21'],
      relevancy: relevancy.specificOptional,
      steps: [
        suspensionStep('ka'),
        issuanceStep(
          format,
          grant,
          'all valid; its KA refers to the suspended entry',
          recordedOutcome('Token Status List section 7.1 defines 0x02 as `SUSPENDED`, "temporarily invalid"; TS3 sections 2.4 and 2.5 define revocation only for a KA and no suspension.'),
        ),
      ],
      comments: [
        'Informational, as `PP_WS_SM_ClientAttestation_028_UF` for the WIA: no requirement of the EUDI profile makes a Wallet Provider suspend a WSCD or a Provider refuse a suspended one. `PP_WS_SM_KeyAttestation_008_UF` is the revoked entry.',
      ],
    }),
    testCase(format, grant, {
      id: id('022_UF'),
      objective: `Verify that the PID Provider rejects ${where} a KA sent as the \`attestation\` proof type that has an invalid signature, is signed under an anchor \`TL-WP\` does not publish, has expired, lies in the future, has a wrong \`typ\` or \`alg\` \`none\`, or carries a \`nonce\` the Provider never issued; and record how it treats a KA whose \`nonce\` is a \`c_nonce\` it issued to another session, or one already used.`,
      references: ['[ARF] Annex 2, WUA_10b, WUA_11a, ISSU_21, ISSU_30', '[OpenID4VCI] Appendix D.1, F.3 and F.4', '[OpenID4VCI] sections 7, 8.3.1.2 and 13.8', '[TS3] section 2.2.2.2'],
      profile: [...pidProfile(format, grant), issuerProfiles['P-DPN']],
      // The steps switch on the `attestation` proof type: the control is the test case that shows the Provider accepts it.
      control: id('001'),
      steps: [
        validStep(format, grant, { unit: 'CW-2', why: 'another session; the nonce of another session in a later step is a `c_nonce` fetched outside the issuance of that step and not used before' }),
        attestationProofStep(format, grant, 'all valid (its `c_nonce` is replayed in the last step)', { ...iss(format), text: `${iss(format).text} The credential is bound to the key the KA attests.` }),
        ...(['ka.signature-bitflip', 'ka.signer-ca-x', 'ka.signer-pp-a', 'ka.signer-wp-w', 'ka.exp-past', 'ka.iat-future', 'ka.typ-jwt', 'ka.alg-none'] as const).map((fault) =>
          attestationFaultStep(format, grant, fault, invalidProof),
        ),
        attestationFaultStep(format, grant, 'ka.nonce-random', rejected(['invalid_nonce', 'invalid_proof'])),
        ...(['ka.nonce-other-session', 'ka.nonce-replayed'] as const).map((fault) => attestationFaultStep(format, grant, fault, issuedNonceInfo)),
      ],
      comments: [
        'The positive control is `PP_WS_SM_KeyAttestation_001`, whose second step shows that the Provider accepts a valid KA as the `attestation` proof type; step 2 repeats it in this test case. Without it, a Provider that does not support that proof type would pass every step by rejecting it.',
        'As the `attestation` proof type the KA is the key proof (OpenID4VCI 1.0 Appendix F.3), so every check of Appendix F.4 applies to it: explicit typing, an asymmetric algorithm that is not `none`, the signature, the `c_nonce` and the creation time within an acceptable window. No `jwt` proof stands beside it whose own signature or nonce would protect the request. Until this test case, the suite sent these faults in a `jwt` proof only.',
        'The step with a `nonce` the Provider never issued accepts `invalid_nonce` or `invalid_proof`, as step 5 of `PP_WS_SM_KeyAttestation_007_UF` does: OpenID4VCI 1.0 section 8.3.1.2 names `invalid_nonce` for a key proof with an invalid `c_nonce`.',
        'The last two steps are informational (the rule of issuer catalogue section 8.3). Both values are `c_nonce` values the Provider issued itself: the Nonce Endpoint (OpenID4VCI 1.0 section 7) binds a `c_nonce` to no session or access token, and section 13.8 leaves its lifetime and its reuse to the Credential Issuer. A Provider that makes every `c_nonce` single use rejects both, which is the hardened behaviour.',
      ],
    }),
    testCase(format, grant, {
      id: id('023_UF'),
      objective: `Verify that the PID Provider rejects the KA of a revoked WSCD ${where} when it is sent as the \`attestation\` proof type.`,
      references: ['[ARF] Annex 2, ISSU_21, ISSU_30, WUA_11a', '[Token Status List]', '[TS3] sections 2.4.3 and 2.5', '[OpenID4VCI] Appendix F.3'],
      control: id('001'),
      steps: [revocationStep('ka'), attestationProofStep(format, grant, 'all valid; the KA refers to the revoked entry', rejForState())],
      comments: ['`PP_WS_SM_KeyAttestation_008_UF` with the `attestation` proof type; the positive control `PP_WS_SM_KeyAttestation_001` shows that the Provider accepts that proof type.'],
    }),
    testCase(format, grant, {
      id: id('024_UF'),
      objective: `Verify that the PID Provider rejects ${where} a KA sent as the \`attestation\` proof type whose \`key_storage\` or \`user_authentication\` is below \`iso_18045_high\` or absent.`,
      references: ['[ARF] Annex 2, WUA_34, ISSU_27d, WIAM_14b', OPENID4VCI, '[OpenID4VCI] Appendix F.3'],
      control: id('001'),
      steps: LEVEL_FAULTS.map((fault) => attestationFaultStep(format, grant, fault, invalidProof)),
      comments: ['PID only. `PP_WS_SM_KeyAttestation_010_UF` with the `attestation` proof type; the positive control `PP_WS_SM_KeyAttestation_001` shows that the Provider accepts that proof type.'],
    }),
    testCase(format, grant, {
      id: id('025_UF'),
      objective: `Verify that the PID Provider rejects ${where} a KA that has expired by one minute more than the clock tolerance \`T_skew\` it declares, and record how it treats one that has expired by half of that tolerance.`,
      references: [D1, '[RFC7519] section 4.1.4'],
      relevancy: relevancy.genericRequired,
      steps: [
        faultStep(
          format,
          grant,
          'ka.exp-within-skew',
          recordedOutcome('RFC 7519 section 4.1.4 lets an implementation "provide for some small leeway"; how much of the tolerance it declares the Provider applies is its own choice.'),
        ),
        faultStep(format, grant, 'ka.exp-beyond-skew', invalidProof),
      ],
      comments: [
        '`PP_WS_SM_KeyAttestation_005_UF` places `exp` one hour beyond `T_skew`; this test case places it at the boundary.',
        'Step 1 needs a declared `T_skew` of at least four seconds (ICS-14) and is NOT APPLICABLE below that; `T_skew` is capped at 5 minutes (issuer catalogue section 3.5).',
      ],
    }),
  ];
}

export const definitions = keyAttestation('SD', 'PA');
