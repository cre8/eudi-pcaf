// PP_WS_SH_Encryption (`P-ENC`, issuer catalogue section 5.1.5): credential request and response encryption. The
// request is a JWE (`ECDH-ES`) to the key in `credential_request_encryption`; `credential_response_encryption` carries
// an ephemeral P-256 key of the Conformance Wallet.
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, relevancy } from '@eudi-pcaf/core';
import { iss, issuance, preconditions, rej, technologyOf } from '../../wording';
import { both, conf, FORMAT, faultStep, GRANT, profileOf, recorded, ufPreconditionsOf } from '../session';

const VCI = '[OpenID4VCI]';
/** The positive control of the encryption negatives: it shows the Provider encrypts the response as asked. */
const ENCRYPTED = 'PP_WS_SH_Encryption_001';
const CONTROL_COMMENT =
  'The positive control is `PP_WS_SH_Encryption_001` in the same variant: it shows that the Provider reads `credential_response_encryption` and encrypts the response, so the rejection here is of the one changed parameter and not of encryption as such.';

const encryption001 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SH_Encryption_001',
    variants: [format, grant],
    objective: 'Verify that with `credential_response_encryption` the PID Provider answers with a JWE to the key of the Wallet Unit, with an advertised `alg` and `enc`.',
    references: [`${VCI} section 8.2`, `${VCI} section 8.3`, `${VCI} section 10`],
    profile: profileOf(format, grant, 'P-ENC'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [
      {
        text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation, except that the credential request is a JWE (`ECDH-ES`, the first advertised `enc`) to the key of `credential_request_encryption`, and carries `credential_response_encryption` with an ephemeral P-256 key (`alg` `ECDH-ES`) and the first advertised `enc`.',
        run: issuance(format, grant, { encryption: true }),
        expect: both(
          iss(format),
          conf(
            ['response-encrypted'],
            'The credential response is a compact JWE with media type `application/jwt`; its `alg` is the `alg` of the `jwk` of the request (`ECDH-ES`), its `enc` the `enc` of the request and its `kid` the `kid` of that `jwk`; it has no `zip` header, since the request named none; and `CW-1` decrypts it with its ephemeral key (`response-encrypted`).',
          ),
        ),
      },
    ],
    comments: [
      'A response in the clear fails the test case, although the credential in it may be valid: OpenID4VCI 1.0 section 8.3 has the Credential Issuer encode the response as section 10 says when the request carries `credential_response_encryption`, and section 10 fixes the media type, the `alg` of the chosen JWK, and its `kid`.',
      'The positive control of `PP_WS_SH_Encryption_002_UF` and `_003_UF`.',
    ],
  });

const encryption002 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SH_Encryption_002_UF',
    variants: [format, grant],
    control: ENCRYPTED,
    objective: 'Verify that the PID Provider rejects credential response encryption with an `alg` or `enc` it does not advertise.',
    references: [`${VCI} section 8.3.1.2`],
    profile: profileOf(format, grant, 'P-ENC'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditionsOf(ENCRYPTED),
    steps: (['encryption.alg-unsupported', 'encryption.enc-unsupported'] as const).map((fault) => faultStep(format, grant, fault, rej('invalid_encryption_parameters'), { encryption: true }, ENCRYPTED)),
    comments: [CONTROL_COMMENT],
  });

const encryption003 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SH_Encryption_003_UF',
    variants: [format, grant],
    control: ENCRYPTED,
    objective: 'Verify that the PID Provider rejects a JWK for response encryption whose point is not on its curve.',
    references: ['[RFC 8725] section 3.4'],
    profile: profileOf(format, grant, 'P-ENC'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditionsOf(ENCRYPTED),
    steps: [faultStep(format, grant, 'encryption.off-curve-jwk', rej(), { encryption: true }, ENCRYPTED)],
    comments: [
      CONTROL_COMMENT,
      'The expected result names no error code (issuer catalogue decision 1): OpenID4VCI 1.0 section 8.3.1.2 defines `invalid_encryption_parameters` for invalid encryption parameters, but lists its codes with SHOULD; the code the Provider answers with is recorded.',
    ],
  });

// Catalogue section 8.6: the encryption of the credential request itself.
const encryption004 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SH_Encryption_004_UF',
    variants: [format, grant],
    control: ENCRYPTED,
    objective:
      'Verify that the PID Provider rejects an encrypted credential request whose JWE does not decrypt; and record how it answers a credential request in the clear that asks for an encrypted response, and one in the clear where its metadata requires encrypted requests.',
    references: [`${VCI} section 8.2`, `${VCI} section 10`, `${VCI} section 8.3.1.2`, '[RFC 7516] section 5.2'],
    profile: profileOf(format, grant, 'P-ENC'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditionsOf(ENCRYPTED),
    steps: [
      faultStep(format, grant, 'encryption.request-jwe-corrupted', rej(), { encryption: true }, ENCRYPTED),
      faultStep(
        format,
        grant,
        'encryption.request-in-clear',
        recorded(
          'OpenID4VCI 1.0 section 8.2: "Credential Request encryption MUST be used if the `credential_response_encryption` parameter is included", a rule for the Wallet; no rule has the Credential Issuer refuse the request. Refusing it is the hardened behaviour: the key for the response then travels unprotected.',
        ),
        { encryption: true },
        ENCRYPTED,
      ),
      faultStep(
        format,
        grant,
        'encryption.request-not-encrypted',
        recorded('OpenID4VCI 1.0 section 10: "When encryption of a message was required but the received message is unencrypted, it SHOULD be rejected": a SHOULD, so the outcome is recorded.'),
        {},
        ENCRYPTED,
      ),
    ],
    comments: [
      'Step 1: the request is the valid encrypted request of the positive control with one bit of the JWE authentication tag flipped. RFC 7516 section 5.2 has the recipient validate the tag, "rejecting the input without emitting any decrypted output if the JWE Authentication Tag is incorrect", so the Provider has no credential request to serve. The expected result names no error code (issuer catalogue decision 1): OpenID4VCI 1.0 section 8.3.1.2 offers `invalid_credential_request` and `invalid_encryption_parameters`, both as SHOULD.',
      'Steps 2 and 3 are informational by the rule of issuer catalogue section 8.3. Step 3 applies only where the Credential Issuer metadata says `credential_request_encryption.encryption_required` true and is NOT APPLICABLE otherwise; against such a Provider the request in the clear is the plain request of `PP_WS_IA_MainInteraction_001`.',
      CONTROL_COMMENT.replace('reads `credential_response_encryption` and encrypts the response', 'decrypts an encrypted credential request and encrypts the response').replace('of the one changed parameter', 'of the one changed property'),
    ],
  });

export const definitions = [encryption001, encryption002, encryption003, encryption004].map((d) => d(FORMAT, GRANT));
