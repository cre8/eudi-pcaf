// PP_WS_SM_ProofOfPossession: the key proofs (`openid4vci-proof+jwt`) at the credential endpoint, issuer catalogue
// section 5.1.3. One definition per test case and variant; the variants run so far are `SD` × `PA`, as for the
// positive control `PP_WS_IA_MainInteraction_001`, and `SD` × `AC` for `_007_UF`, which the catalogue restricts to the
// authorization code flow.
import { type FormatVariant, type GrantVariant, type IssuerTestCaseDefinition, issuerProfiles, relevancy } from '@eudi-pcaf/core';
import { FORMAT_NAMES, GRANT_NAMES, iss, pidProfile } from '../../wording';
import { faultStep, recordedOutcome, rejected, validStep, securityTestCase } from './attestations';
import { faultStep as sessionFaultStep, recorded } from '../session';

const F1 = '[OpenID4VCI] Appendix F.1';

const testCase = securityTestCase({ relevancy: relevancy.genericRequired });

const invalidProof = rejected('invalid_proof');
/** A `proofs` member that is malformed: OpenID4VCI 1.0 section 8.3.1.2 has `invalid_proof` for an invalid `proofs` parameter and `invalid_credential_request` for a malformed request. */
const invalidProofs = rejected(['invalid_proof', 'invalid_credential_request']);

/**
 * `REJ:<code>, then ISS`: the faulty request is refused, the same request with a fresh `c_nonce` succeeds. A proof
 * without `nonce` is `invalid_proof`, a proof with a wrong one `invalid_nonce` (OpenID4VCI 1.0 section 8.3.1.2).
 */
const refusedThenIssued = (format: FormatVariant, code: 'invalid_nonce' | 'invalid_proof') => ({
  codes: [`REJ:${code}` as const, 'ISS' as const],
  text: `The Provider refuses the credential request with HTTP 4xx and \`error\` \`${code}\`, never HTTP 5xx. The Conformance Wallet then fetches a fresh \`c_nonce\` from the nonce endpoint and sends the request again with a valid proof over it, with the same access token: ${iss(format).text}`,
});

function proofOfPossession(format: FormatVariant, grant: GrantVariant): IssuerTestCaseDefinition[] {
  const id = (n: string) => `PP_WS_SM_ProofOfPossession_${n}`;
  const where = `at the credential endpoint in the ${GRANT_NAMES[grant]}`;
  return [
    testCase(format, grant, {
      id: id('001_UF'),
      objective: `Verify that the PID Provider rejects a key proof with an invalid signature ${where}.`,
      references: [F1, '[OpenID4VCI] Appendix F.4'],
      steps: [faultStep(format, grant, 'proof.signature-bitflip', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('002_UF'),
      objective: `Verify that the PID Provider rejects a key proof with \`alg\` \`none\`, a MAC algorithm, or an algorithm outside the ECCG agreed cryptographic mechanisms ${where}.`,
      references: [F1, '[ARF] Annex 2, OIA_03', '[RFC8725] section 3.1'],
      relevancy: relevancy.specificRequired,
      steps: (['proof.alg-none', 'proof.hs256', 'proof.es256k'] as const).map((fault) => faultStep(format, grant, fault, invalidProof)),
    }),
    testCase(format, grant, {
      id: id('003_UF'),
      objective: `Verify that the PID Provider rejects a key proof whose \`typ\` is not \`openid4vci-proof+jwt\` ${where}.`,
      references: [F1],
      steps: [faultStep(format, grant, 'proof.typ-jwt', invalidProof), faultStep(format, grant, 'proof.typ-missing', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('004_UF'),
      objective: `Verify that the PID Provider rejects a key proof whose \`aud\` is not its Credential Issuer identifier ${where}.`,
      references: [F1],
      steps: [faultStep(format, grant, 'proof.aud-other', invalidProof), faultStep(format, grant, 'proof.aud-missing', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('005_UF'),
      objective: `Verify that the PID Provider rejects a key proof with a missing, unknown or already used \`nonce\` with \`invalid_nonce\` ${where}, and issues when the request is sent again with a fresh \`c_nonce\`.`,
      references: ['[OpenID4VCI] sections 7 and 8.3.1.2', F1],
      profile: [...pidProfile(format, grant), issuerProfiles['P-DPN']],
      steps: [
        validStep(format, grant, { why: 'its `c_nonce` is replayed in the last step' }),
        faultStep(format, grant, 'proof.nonce-missing', refusedThenIssued(format, 'invalid_proof'), { retryWithFreshNonce: true }),
        ...(['proof.nonce-random', 'proof.nonce-replayed'] as const).map((fault) =>
          faultStep(format, grant, fault, refusedThenIssued(format, 'invalid_nonce'), { retryWithFreshNonce: true }),
        ),
      ],
      comments: [
        'The catalogue names `invalid_nonce` for all three stimuli. OpenID4VCI 1.0 section 8.3.1.2 makes a key proof without a `c_nonce` an `invalid_proof` and only a proof with an invalid `c_nonce` an `invalid_nonce`; the step without `nonce` follows the specification.',
      ],
    }),
    testCase(format, grant, {
      id: id('006_UF'),
      objective: `Verify that the PID Provider rejects a key proof whose \`iat\` is outside \`T_proof\` ${where}: one hour too old, or one hour in the future.`,
      references: [F1],
      steps: [faultStep(format, grant, 'proof.iat-past', invalidProof), faultStep(format, grant, 'proof.iat-future', invalidProof)],
      comments: ['`T_proof` and `T_skew` are those the Provider declares (ICS-14), capped at 5 minutes each (catalogue section 3.5).'],
    }),
    ...(grant === 'AC'
      ? [
          testCase(format, grant, {
            id: id('007_UF'),
            objective: `Record how the PID Provider treats a key proof whose \`iss\` differs from the \`client_id\` ${where}.`,
            references: [F1, '[OpenID4VCI] Appendix F.4'],
            relevancy: relevancy.genericOptional,
            steps: [
              faultStep(format, grant, 'proof.iss-other', {
                codes: ['INFO'],
                text: 'Whether the Provider rejects the request (`invalid_proof`) or issues the PID is recorded; HTTP 5xx fails. The proof violates Appendix F.1 ("The value of this claim MUST be the `client_id` of the Client making the Credential request"), but the checks a Credential Issuer MUST make in Appendix F.4 do not include `iss`.',
              }),
            ],
            comments: [
              'Informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): F.1 binds the wallet, and F.4 lists no `iss` check. Rejecting the proof is the hardened behaviour.',
            ],
          }),
        ]
      : []),
    testCase(format, grant, {
      id: id('008_UF'),
      objective: `Verify that the PID Provider rejects a key proof whose \`jwk\` header carries a private key, or which carries more than one of \`jwk\`, \`kid\` and \`x5c\`, ${where}.`,
      references: [F1, '[RFC7517] section 4'],
      steps: [faultStep(format, grant, 'proof.jwk-private', invalidProof), faultStep(format, grant, 'proof.jwk-and-x5c', invalidProof)],
    }),
    testCase(format, grant, {
      id: id('009_UF'),
      objective: `Verify that the PID Provider rejects a key proof whose key is not a point on its curve, or is on a curve the Provider does not advertise (P-521), ${where}.`,
      references: [F1, '[RFC8725] section 3.4'],
      steps: [faultStep(format, grant, 'proof.off-curve', invalidProof), faultStep(format, grant, 'proof.p521', invalidProof)],
      comments: [
        'The P-521 step applies where the credential configuration does not list `ES512` in `proof_signing_alg_values_supported` of the `jwt` proof type; otherwise the harness records it as NOT APPLICABLE and the test case is judged on its other step.',
      ],
    }),
    testCase(format, grant, {
      id: id('010'),
      objective: `Verify that the PID Provider binds the PID in ${FORMAT_NAMES[format]} format to the key of the key proof: ${format === 'SD' ? '`cnf.jwk`' : '`deviceKeyInfo`'} equals the proof key.`,
      references: ['[ARF] Annex 2, ISSU_17, WUA_09a', F1],
      relevancy: relevancy.specificRequired,
      steps: [
        {
          ...validStep(format, grant),
          expect: {
            codes: ['CONF'],
            checks: ['holder-binding'],
            text: `The Provider issues the PID; it passes every check of \`ISS\`, and its ${format === 'SD' ? '`cnf.jwk`' : '`deviceKeyInfo`'} is the public key of the key proof (\`holder-binding\`).`,
          },
        },
      ],
    }),
    // Coverage audit of 2026-12-17 (issuer catalogue section 8.5).
    testCase(format, grant, {
      id: id('011_UF'),
      objective: `Verify that the PID Provider rejects ${where} a credential request without key proof for a configuration that requires one: no \`proofs\` member, and an empty \`proofs.jwt\` array.`,
      references: ['[OpenID4VCI] sections 8.2 and 8.3.1.2', '[ARF] Annex 2, ISSU_17, WUA_09a'],
      steps: [faultStep(format, grant, 'proof.proofs-missing', invalidProof), faultStep(format, grant, 'proof.proofs-jwt-empty', invalidProofs)],
      comments: [
        'OpenID4VCI 1.0 section 8.2: "The `proofs` parameter MUST be present if the `proof_types_supported` parameter is present" for the requested configuration, and its value "is a non-empty array"; section 8.3.1.2: `invalid_proof` when "the field is missing". Without a key proof the Provider has no key to bind the PID to (ISSU_17).',
        'Step 1 requires `invalid_proof`, the code section 8.3.1.2 names for a missing `proofs`. Step 2 accepts `invalid_proof` or `invalid_credential_request`: the member is present and its array is empty, which is none of the three cases the section lists for `invalid_proof` (the field missing, a key proof invalid, a key proof without `c_nonce`), and a request that is "otherwise malformed" is `invalid_credential_request` (issuer catalogue decision 1: a code is required only where a specification names it for the stimulus). `PP_WS_SM_ProofOfPossession_012_UF` accepts the same two codes for the other malformed shapes of `proofs`.',
      ],
    }),
    testCase(format, grant, {
      id: id('012_UF'),
      objective: `Verify that the PID Provider rejects ${where} a credential request whose \`proofs\` member is malformed: not an object, \`jwt\` not an array, an element that is not a string, a proof type OpenID4VCI does not define, a proof type the configuration does not list, and two proof types at once.`,
      references: ['[OpenID4VCI] sections 8.2, 8.3.1.2 and 12.2.4', '[OpenID4VCI] Appendix F'],
      steps: [
        ...(['proof.proofs-not-object', 'proof.proofs-jwt-not-array', 'proof.proofs-jwt-element-not-string', 'proof.type-unknown', 'proof.type-unadvertised'] as const).map((fault) =>
          faultStep(format, grant, fault, invalidProofs),
        ),
        faultStep(format, grant, 'proof.jwt-and-attestation', invalidProofs, { keyAttestationNonce: true }),
      ],
      comments: [
        'OpenID4VCI 1.0 section 8.2: "The `proofs` parameter contains exactly one parameter named as the proof type in Appendix F, the value set for this parameter is a non-empty array containing parameters as defined by the corresponding proof type." The expected result accepts `invalid_proof` ("The `proofs` parameter in the Credential Request is invalid") or `invalid_credential_request` ("otherwise malformed").',
        'Step 5 (`di_vp`) applies where the credential configuration does not list `di_vp` in `proof_types_supported`; otherwise the harness records it as NOT APPLICABLE. Its `di_vp` array holds the key proofs of the valid request (JWT strings), not the W3C Verifiable Presentations OpenID4VCI 1.0 Appendix F.2 defines for that proof type: the suite builds no Data Integrity proof. Both properties make the request invalid, so the Provider must refuse it either way; the step does not tell a Provider that refuses the unlisted proof type from one that implements `di_vp` without listing it and refuses the malformed elements. In the last step both proofs are valid on their own, the key proof and the KA with the `c_nonce`, so the number of proof types is the only defect.',
      ],
    }),
    testCase(format, grant, {
      id: id('013_UF'),
      objective: `Verify that the PID Provider rejects ${where} a key proof that is not a JWT of three parts (two parts, four parts), a key proof whose payload was changed after signing, and a key proof whose \`jwk\` header names the attested key while another key signed it.`,
      references: [F1, '[OpenID4VCI] Appendix F.4', '[RFC7515] sections 5.2 and 7.1'],
      steps: (['proof.two-part', 'proof.four-part', 'proof.payload-modified', 'proof.jwk-not-signing-key'] as const).map((fault) => faultStep(format, grant, fault, invalidProof)),
      comments: [
        'Complements `PP_WS_SM_ProofOfPossession_001_UF` (signature corrupted) and `PP_WS_SM_KeyAttestation_006_UF` (a key the KA does not attest). In the last step the `jwk` header is the attested key, so `attested_keys` matches, and only the signature shows that the sender does not hold that key: OpenID4VCI 1.0 Appendix F.4, "the signature on the key proof verifies with the public key contained in the header parameter".',
      ],
    }),
    testCase(format, grant, {
      id: id('014_UF'),
      objective: `Verify that the PID Provider rejects ${where} a key proof without \`iat\`, one whose \`iat\` is a string, and one whose \`iat\` lies in the future by one minute more than the clock tolerance \`T_skew\` it declares; and record how it treats one that lies ahead by half of that tolerance.`,
      references: [F1, '[OpenID4VCI] Appendix F.4', '[RFC7519] section 2'],
      steps: [
        faultStep(format, grant, 'proof.iat-missing', invalidProof),
        faultStep(format, grant, 'proof.iat-string', invalidProof),
        faultStep(
          format,
          grant,
          'proof.iat-within-skew',
          recordedOutcome('OpenID4VCI 1.0 Appendix F.4 requires the creation time of the key proof to be within an acceptable window and leaves the window to the Provider; how much of the tolerance it declares it applies is its own choice.'),
        ),
        faultStep(format, grant, 'proof.iat-beyond-skew', invalidProof),
      ],
      comments: [
        'OpenID4VCI 1.0 Appendix F.1: `iat` is REQUIRED and a number; Appendix F.4: "all required claims for that proof type are contained". `PP_WS_SM_ProofOfPossession_006_UF` places `iat` one hour outside the window; this test case places it at the boundary.',
        'Step 3 needs a declared `T_skew` of at least four seconds (ICS-14) and is NOT APPLICABLE below that; `T_skew` is capped at 5 minutes (issuer catalogue section 3.5).',
      ],
    }),
    // Catalogue section 8.6: the lifetime of a `c_nonce`. The step waits between the nonce request and the token
    // request, which the session client does (packages/controller/src/issuer/session.ts).
    testCase(format, grant, {
      id: id('015_UF'),
      relevancy: relevancy.genericOptional,
      objective: `Record whether the PID Provider refuses ${where} a key proof over a \`c_nonce\` that is older than the lifetime of a \`c_nonce\` it declares.`,
      references: ['[OpenID4VCI] sections 7.2 and 13.8', '[OpenID4VCI] Appendix F.4', '[OpenID4VCI] section 8.3.1.2'],
      steps: [
        sessionFaultStep(
          format,
          grant,
          'proof.nonce-expired',
          recorded(
            'OpenID4VCI 1.0 section 13.8: "A Wallet can continue using a given nonce until it is rejected by the Credential Issuer. The Credential Issuer determines for how long a particular nonce can be used." No specification sets a lifetime or has the Provider refuse a `c_nonce` it issued; the lifetime is the one the Provider declares (ICS-14.c_nonce), and whether it enforces it is recorded. A refusal is expected to carry `invalid_nonce` (section 8.3.1.2).',
          ),
        ),
      ],
      comments: [
        'Informational by the rule of issuer catalogue section 8.3, as the used `c_nonce` and the one of another session of `PP_WS_SM_KeyAttestation_022_UF` are.',
        'The Conformance Wallet fetches the `c_nonce` first, waits the declared lifetime, plus the `T_skew` the Provider declares, plus one minute, and only then sends the token request, so the access token is fresh when the credential request with the old `c_nonce` is sent; the `iat` of the key proof is the time of that request. The step is NOT APPLICABLE where the ICS declares no lifetime of a `c_nonce`, or where the wait exceeds what the run allows (`ISSUER_MAX_WAIT_SECONDS`, default 600).',
      ],
    }),
  ];
}

export const definitions = [...proofOfPossession('SD', 'PA'), ...proofOfPossession('SD', 'AC').filter((d) => d.id.endsWith('_007_UF'))];
