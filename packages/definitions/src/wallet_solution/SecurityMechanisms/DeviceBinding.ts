// RP_WS_SM_DeviceBinding: the presentation proves possession of the key the credential is bound to, with a KB-JWT
// (SD-JWT VC) or a device signature (mdoc) that the Relying Party verifies with that key. `RP_WS_SM_DeviceBinding_012_UF`
// (proximity, DeviceMac) is not written: the harness has no ISO/IEC 18013-5 proximity flow.
import {
  acc,
  all,
  type FaultId,
  type FormatWording,
  formats,
  ics,
  keyFetchRecorded,
  PID,
  presentationStep,
  recorded,
  rej,
  rejOrAcc,
  relevancy,
  step,
} from '@eudi-pcaf/core';
import { bindingTestCase, oidf, rejected } from './binding';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;
const deviceBinding = (testCase: Parameters<typeof bindingTestCase>[1]) => bindingTestCase('DeviceBinding', testCase);

const KB_JWT = ['[RFC9901] section 7.3'];
const DEVICE_AUTH = ['[ISO/IEC 18013-5] section 9.1.3', '[OpenID4VP] section B.2.6'];

const byFormat = <T,>(format: FormatWording, sdJwtVcValue: T, mdocValue: T) => (format === sdJwtVc ? sdJwtVcValue : mdocValue);

/** DeviceBinding_007: a PID that is bound to no key, presented with the Conformance Wallet's own proof. */
const unbound = (format: FormatWording) =>
  deviceBinding({
    number: 7,
    variant: format.letter,
    format,
    relevancy: relevancy.specificRequired,
    objective: `Verify that the Relying Party rejects a PID in ${format.name} format that is not bound to a key of the Wallet Unit.`,
    references: ['[OpenID4VP] section 6.1, 8.6', '[ARF] section 6.6.3.8', ...byFormat(format, KB_JWT, DEVICE_AUTH)],
    steps: [
      step({
        ...presentationStep.credentialFault(byFormat<FaultId>(format, 'credential.no-cnf', 'mdoc.no-device-key')),
        expect: rej(),
      }),
    ],
    comments: [
      `The Conformance Wallet still ${byFormat(format, 'appends a KB-JWT signed', 'adds a device signature made')} with its own key, so the missing binding in the credential is the only difference from a valid presentation.`,
    ],
  });

/** DeviceBinding_013: device authentication with ES256K, by a key on secp256k1 the credential is bound to. */
const es256k = (format: FormatWording) =>
  deviceBinding({
    number: 13,
    variant: format.letter,
    format,
    relevancy: relevancy.specificRequired,
    objective: `Verify that the Relying Party rejects device authentication in ${format.name} format with an algorithm outside the agreed cryptographic mechanisms.`,
    references: ['[ECCG ACM]', '[HAIP] section 7', '[ARF] Annex 2, OIA_03', ...byFormat(format, KB_JWT, DEVICE_AUTH)],
    steps: [rejected(byFormat<FaultId>(format, 'presentation.kb-es256k', 'presentation.device-signature-es256k'))],
    comments: [
      'The credential is bound to the key that makes the device authentication, so the algorithm and its curve are the only difference from a valid presentation.',
    ],
  });

const KEY_REFERENCE_COMMENT =
  'The URL of the key reference is one of the Test Status Provider, which serves nothing there and logs every request. Whether the Relying Party requested it is recorded without a verdict: [SD-JWT VC draft-28] section 8.3 advises Verifiers not to follow remote references to key material in `cnf`, [RFC8725] section 3.10 warns that blindly following `jku` or `x5u` can lead to server-side request forgery, and no specification forbids the request.';

/** DeviceBinding_019: device authentication whose signature is missing while the algorithm is kept. */
const emptySignature = (format: FormatWording) =>
  deviceBinding({
    number: 19,
    variant: format.letter,
    format,
    objective: `Verify that the Relying Party rejects a presentation in ${format.name} format whose ${byFormat(format, 'KB-JWT has an empty signature while its header', 'device signature is empty or `nil` while its protected header')} keeps the signature algorithm.`,
    references: byFormat(format, [...KB_JWT, '[RFC7515] section 5.2, 7.1'], [...DEVICE_AUTH, '[RFC9052] section 4.2, 4.4']),
    steps: byFormat<FaultId[]>(format, ['presentation.kb-signature-empty'], ['presentation.device-signature-empty', 'presentation.device-signature-nil']).map((fault) => rejected(fault)),
    comments: [
      byFormat(
        format,
        '`DeviceBinding_006_UF` covers the empty signature of an unsecured KB-JWT (`alg` `none`), `DeviceBinding_003_UF` a presentation without KB-JWT; here the header is that of a valid KB-JWT.',
        '`DeviceBinding_010_UF` covers a document without `deviceAuth` or without a `deviceSignature`; here the `deviceSignature` is present with the header of a valid one.',
      ),
    ],
  });

/** The test cases of the coverage audit of 2026-12-17 (catalogue section 8.6). */
const auditCases = [
  deviceBinding({
    number: 17,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is signed with a key that its own header offers or points to, instead of the key the credential is bound to.',
    references: ['[RFC9901] section 4.3.2, 7.3', '[SD-JWT VC draft-28] section 2.4', '[RFC7515] section 4.1.2, 4.1.3, 4.1.4, 4.1.5', '[RFC8725] section 3.10'],
    steps: [
      rejected('presentation.kb-other-key-jwk'),
      ...(['presentation.kb-other-key-kid', 'presentation.kb-other-key-jku', 'presentation.kb-other-key-x5u'] as const).map((fault) =>
        step({ ...presentationStep.presentationFault(fault), expect: all(rej(), keyFetchRecorded()) }),
      ),
    ],
    comments: [
      '[RFC9901] section 4.3.2: "the Verifier MUST ensure that the key with which it validates the signature on the Key Binding JWT is the key specified in the SD-JWT as the Holder\'s public key"; [SD-JWT VC draft-28] section 2.4: "To verify the KB-JWT, the `cnf` claim of the SD-JWT MUST be used." The signature is a valid `ES256` signature, so a Relying Party that takes the key from the header of the KB-JWT accepts a presentation anyone can make of a credential they do not hold. `DeviceBinding_002_UF` presents the same signature without an offer in the header.',
      KEY_REFERENCE_COMMENT,
    ],
  }),
  deviceBinding({
    number: 18,
    format: sdJwtVc,
    relevancy: relevancy.genericOptional,
    objective:
      'Record whether the Relying Party accepts a credential in SD-JWT VC format whose `cnf` claim carries, besides the key, a remote reference to key material, and whether it follows that reference.',
    references: ['[SD-JWT VC draft-28] section 8.3', '[RFC7517] section 4.6', '[RFC7800] section 3.2, 3.5', '[ETSI TS 119 472-1] clause 5.5 EAA-5.5-02, EAA-5.5-03', '[CIR 2024/2979 amended] Article 8, Annex II clause 5.5 EAA-5.5-02, EAA-5.5-03'],
    steps: (['credential.cnf-jwk-x5u', 'credential.cnf-jku'] as const).map((fault) =>
      step({ ...presentationStep.credentialFault(fault), expect: all(recorded(), keyFetchRecorded()) }),
    ),
    comments: [
      'Informational (catalogue section 8.6): the KB-JWT is valid and signed with the key in `cnf.jwk`. [SD-JWT VC draft-28] section 8.3 advises Verifiers "not to follow or resolve remote references for key material in the `cnf` claim" and says that only confirmation methods without remote retrieval "should be supported", in lower case; it requires neither a rejection nor an acceptance of a `cnf` that carries such a reference besides the key. The FCAF test case `WS_RP_SM_PrivacyMechanisms_002` checks the same recommendation for a Wallet Unit.',
      KEY_REFERENCE_COMMENT,
    ],
  }),
  emptySignature(sdJwtVc),
  emptySignature(mdoc),
  deviceBinding({
    number: 20,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is not a well-formed JWS in compact serialization: a padded signature segment, two or four segments, or a header without `alg`.',
    references: ['[RFC7515] section 2, 4.1.1, 5.2, 7.1', ...KB_JWT],
    steps: [
      rejected('presentation.kb-signature-padded'),
      rejected('presentation.kb-two-segments'),
      rejected('presentation.kb-four-segments'),
      rejected('presentation.kb-alg-missing'),
    ],
    comments: [
      '[RFC9901] section 7.3 step 5c validates the signature of the KB-JWT "per Section 5.2 of [RFC7515]", which decodes each segment as base64url without padding or other additional characters; [RFC7515] section 7.1 defines the compact serialization as three segments, and section 4.1.1 requires `alg`. In steps 1 and 4 the signature itself is valid, so a Relying Party that decodes leniently, or assumes `ES256`, accepts.',
    ],
  }),
  deviceBinding({
    number: 21,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose `cnf` claim gives it no usable key: no `jwk` member, or a `jwk` that is not a point on its curve.',
    references: ['[RFC7800] section 3.2', '[HAIP] section 6.1', '[RFC9901] section 7.3', '[SD-JWT VC draft-28] section 2.4'],
    steps: (['credential.cnf-no-jwk', 'credential.cnf-jwk-off-curve'] as const).map((fault) => step({ ...presentationStep.credentialFault(fault), expect: rej() })),
    comments: [
      'The Conformance Wallet appends a KB-JWT signed with its own key, as for a valid credential. [RFC9901] section 7.3 step 5a determines the public key of the Holder from the SD-JWT; with a `kid` alone ([HAIP] section 6.1 puts the key in `cnf.jwk`) or with coordinates that are no point on P-256 there is no key the KB-JWT can be verified with. `DeviceBinding_007a_UF` covers a credential without `cnf`.',
    ],
  }),
  deviceBinding({
    number: 22,
    format: sdJwtVc,
    relevancy: relevancy.genericOptional,
    objective: 'Record whether the Relying Party accepts a credential in SD-JWT VC format whose `cnf.jwk` carries a private key member.',
    references: ['[RFC7800] section 3.2', '[RFC7517] section 4', '[RFC7518] section 6.2.2'],
    steps: [step({ ...presentationStep.credentialFault('credential.cnf-jwk-private'), expect: recorded() })],
    comments: [
      'Informational (catalogue section 8.6): [RFC7800] section 3.2 says the `jwk` member represents the public key and binds the issuer; no sentence found requires a Relying Party to refuse a `cnf.jwk` that also carries `d`. The public members are those of the key of the Conformance Wallet, which signs the KB-JWT, and the value of `d` is not its private key.',
    ],
  }),
  deviceBinding({
    number: 23,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT lacks the `iat` claim or the `sd_hash` claim.',
    references: ['[RFC9901] section 4.3, 7.3'],
    steps: [rejected('presentation.kb-iat-missing'), rejected('presentation.kb-sd-hash-missing')],
    comments: [
      '[RFC9901] section 4.3 requires both claims in the payload of a KB-JWT, and section 7.3 steps 5e and 5g check them. Without `sd_hash` the KB-JWT is not bound to the presented SD-JWT; without `iat` its age is unknown. `SessionBinding_001_UF` and `_002_UF` cover a KB-JWT without `nonce` or `aud`.',
    ],
  }),
  deviceBinding({
    number: 24,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT `sd_hash` is computed with a hash algorithm other than the one the `_sd_alg` claim of the credential names.',
    references: ['[RFC9901] section 4.1.1, 4.3.1, 7.3'],
    steps: [rejected('presentation.kb-sd-hash-sha384')],
    comments: [
      '[RFC9901] section 4.3.1: "The same hash algorithm as for the Disclosures MUST be used". The digest covers the presented SD-JWT, so a Relying Party that picks the hash algorithm by the length of `sd_hash` accepts. `IssuerIntegrity_054` presents a credential whose `_sd_alg` is `sha-384` with a matching `sd_hash`.',
    ],
  }),
  deviceBinding({
    number: 25,
    format: mdoc,
    unhappyFlow: false,
    relevancy: relevancy.genericOptional,
    profile: [ics.acceptsEsp256],
    objective: 'Verify that the Relying Party accepts a presentation in mdoc format whose device signature declares the COSE algorithm -9 (`ESP256`).',
    references: ['[HAIP] section 7', '[RFC9864] section 2.1', ...DEVICE_AUTH],
    steps: [step({ ...presentationStep.presentationFault('presentation.device-signature-esp256'), expect: acc({ credential: PID }) })],
    comments: [
      '[HAIP] section 7 requires ECDSA with P-256 and SHA-256 as "COSE algorithm identifier -7 or -9, as applicable"; which of the two applies to the device signature of an mdoc is not stated, so the test case applies to a Relying Party that declares -9 (ICS RP.P.16). `IssuerIntegrity_064` presents an IssuerAuth under -9.',
    ],
  }),
];

export const definitions = [
  deviceBinding({
    number: 1,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT signature is invalid.',
    references: [...KB_JWT, '[ARF] Annex 2, OIA_17'],
    steps: [rejected('presentation.kb-signature-bitflip')],
    comments: [oidf('invalid-kb-jwt-signature')],
  }),
  deviceBinding({
    number: 2,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is validly signed with a key other than the one the credential is bound to.',
    references: ['[SD-JWT VC draft-28] section 2.4', ...KB_JWT],
    steps: [rejected('presentation.kb-other-key')],
  }),
  deviceBinding({
    number: 3,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format without a KB-JWT when the credential is bound to a key and the request requires holder binding.',
    references: [...KB_JWT, '[OpenID4VP] section 8.6', '[HAIP] section 6.1'],
    steps: [rejected('presentation.no-kb-jwt')],
  }),
  deviceBinding({
    number: 4,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is not of type `kb+jwt`.',
    references: ['[RFC9901] section 4.3, 7.3'],
    steps: [rejected('presentation.kb-typ-missing'), rejected('presentation.kb-typ-jwt')],
  }),
  deviceBinding({
    number: 5,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT `sd_hash` does not match the presented SD-JWT.',
    references: ['[RFC9901] section 4.3, 7.3'],
    steps: [rejected('presentation.kb-sd-hash-other')],
    comments: [oidf('invalid-sd-hash')],
  }),
  deviceBinding({
    number: 6,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is unsecured or protected with a symmetric algorithm keyed with the public key of the holder.',
    references: [...KB_JWT, '[RFC8725] section 3.1, 3.2'],
    steps: [rejected('presentation.kb-alg-none'), rejected('presentation.kb-hs256-public-key')],
  }),
  unbound(sdJwtVc),
  unbound(mdoc),
  deviceBinding({
    number: 8,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a presentation in mdoc format whose device signature is invalid.',
    references: DEVICE_AUTH,
    steps: [rejected('presentation.device-signature-bitflip'), rejected('presentation.device-signature-doctype-other')],
  }),
  deviceBinding({
    number: 9,
    format: mdoc,
    objective:
      'Verify that the Relying Party rejects a presentation in mdoc format whose device signature is made with a key other than the device key in its MSO.',
    references: DEVICE_AUTH,
    steps: [rejected('presentation.device-signature-other-key')],
  }),
  deviceBinding({
    number: 10,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a presentation in mdoc format without device authentication.',
    references: DEVICE_AUTH,
    steps: [rejected('presentation.no-device-auth'), rejected('presentation.device-signature-missing')],
  }),
  deviceBinding({
    number: 11,
    format: mdoc,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the Relying Party does not take a device-signed data element of a presentation in mdoc format as a PID attribute.',
    references: ['[ISO/IEC 18013-5] section 9.1.3', '[ARF] section 6.6.3.6'],
    steps: [
      step({
        ...presentationStep.presentationFault('presentation.device-signed-element'),
        expect: rejOrAcc({ credential: PID, extra: 'In neither case does it release the device-signed value `Musterfrau`.' }),
      }),
    ],
    comments: [
      'Data elements in `DeviceNameSpaces` are signed by the Wallet Unit, not by the PID Provider. The MSO of `default_credential_pid` carries no `keyAuthorizations`, so it authorises none of them.',
    ],
  }),
  es256k(sdJwtVc),
  es256k(mdoc),
  deviceBinding({
    number: 14,
    format: sdJwtVc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party accepts a credential in SD-JWT VC format whose `cnf.jwk` carries only the required JWK members.',
    references: ['[RFC7800] section 3.2', '[SD-JWT VC draft-28] section 2.2.2.3', '[HAIP] section 6.1'],
    steps: [step({ ...presentationStep.credentialFault('credential.minimal-cnf-jwk'), expect: acc({ credential: PID }) })],
    comments: [oidf('minimal-cnf-jwk')],
  }),
  // Issue 10: a critical header parameter of the KB-JWT, and a device key whose key type does not fit its curve.
  deviceBinding({
    number: 15,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT marks as critical a header parameter that the Relying Party does not understand.',
    references: ['[RFC7515] section 4.1.11', ...KB_JWT],
    steps: [rejected('presentation.kb-crit-unknown')],
  }),
  deviceBinding({
    number: 16,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose device key in the MSO has a key type that does not fit its curve.',
    references: ['[RFC9053] section 7.1', '[ISO/IEC 18013-5] section 9.1.3'],
    steps: [step({ ...presentationStep.credentialFault('mdoc.device-key-okp-p256'), expect: rej() })],
  }),
  ...auditCases,
];
