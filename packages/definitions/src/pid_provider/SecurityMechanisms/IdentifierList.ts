// RP_PP_SM_Revocation_043 to _049 and RP_PP_IA_Supportive_007: the identifier list of an mdoc (ISO/IEC 18013-5 second
// edition) with the signer, signature and content variations the Status List Token has (coverage audit of 2026-12-17,
// catalogue section 8.8). An identifier list that cannot be used leaves no revocation status, as a Status List Token
// that cannot be used does: `NOSTAT`. Where the property is one only ISO/IEC 18013-5 second edition could require
// (the type header, `sub`, `iat`), and that text could not be read, the outcome is recorded (`INFO`).
import {
  comments,
  coreFunctions,
  defineTestCase,
  type FaultId,
  formats,
  ics,
  identifierListToken,
  nostat,
  PID,
  pid,
  preconditions,
  presentation,
  presentationStep,
  QUERY_PID,
  recorded,
  type Relevancy,
  relevancy,
  type StatusEndpoint,
  type StepDefinition,
  step,
  technology,
  testCaseId,
} from '@eudi-pcaf/core';
import { IDENTIFIER_LIST_CONTROL, IDENTIFIER_LIST_REFERENCES } from './Revocation';

const mdoc = formats.mdoc;
const PATH = '[RFC5280] section 6.1';
const COSE = '[RFC9052] section 4.4';

interface IdentifierListCase {
  number: number;
  objective: string;
  references: string[];
  relevancy?: Relevancy;
  steps: StepDefinition[];
  comments?: string[];
}

const base = {
  profile: [mdoc.profile, ics.checksPidRevocation],
  technology: [mdoc.technology, technology.identifierListCwt],
  preconditions: [
    ...preconditions.base,
    preconditions.control(IDENTIFIER_LIST_CONTROL),
    preconditions.freshStatusList,
    preconditions.identifierList,
    preconditions.identifierListOmits,
  ],
  control: IDENTIFIER_LIST_CONTROL,
};

const identifierList = (testCase: IdentifierListCase) =>
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', testCase.number, '', true),
    relevancy: testCase.relevancy ?? relevancy.specificRequired,
    objective: testCase.objective,
    references: testCase.references,
    ...base,
    steps: testCase.steps,
    comments: [...(testCase.comments ?? []), comments.nostat, comments.flow],
  });

const noStatus = (...faults: FaultId[]) => faults.map((fault) => step({ ...presentationStep.identifierListFault(fault), expect: nostat() }));
const record = (...faults: FaultId[]) => faults.map((fault) => step({ ...presentationStep.identifierListFault(fault), expect: recorded() }));

/** A step whose identifier list endpoint fails as `endpoint` says, with the text of that failure. */
const failingEndpoint = (endpoint: StatusEndpoint, difference: string): StepDefinition =>
  step({
    text: `Perform a presentation for ${QUERY_PID} in which the Conformance Wallet presents ${PID} in a valid Authorization Response, while ${difference}.`,
    run: presentation({ query: 'default_query_pid_mdoc', credential: pid.mdoc(), identifierList: identifierListToken.cwt({ contains: false, endpoint }) }),
    expect: nostat(),
  });

const SAME_LIST = 'The identifier list of each step is the valid one, which does not contain the identifier of the credential: a Relying Party that uses it accepts the presentation.';

export const definitions = [
  identifierList({
    number: 43,
    objective:
      'Verify that the Relying Party does not use an identifier list in CWT format whose signer is not under the revocation anchor of the entity that issued the credential: the signer of another PID Provider or of an entity of another list, a self-signed signer, a signer under an unknown root that the list carries, or no signer certificate at all.',
    references: [...IDENTIFIER_LIST_REFERENCES, PATH],
    steps: noStatus(
      'identifier-list.signer-pp-b-revocation',
      'identifier-list.signer-wp-a-revocation',
      'identifier-list.signer-self-signed',
      'identifier-list.embedded-root',
      'identifier-list.no-x5chain',
    ),
    comments: [SAME_LIST, '`RP_PP_SM_Revocation_030_UF` presents the list signed by a certificate of `CA-X`.'],
  }),
  identifierList({
    number: 44,
    objective:
      'Verify that the Relying Party does not use an identifier list in CWT format whose signer chains only to the PID/Issuance anchor of the PID Provider: the certificate that signed the credential, or another certificate under that anchor.',
    references: [...IDENTIFIER_LIST_REFERENCES, PATH],
    steps: noStatus('identifier-list.signer-credential-certificate', 'identifier-list.signer-other-issuance-certificate'),
    comments: [
      SAME_LIST,
      '`TL-PID` publishes the anchor `CA-PP-A-REV` for the PID/Revocation service of `PP-A` and `CA-PP-A` for its PID/Issuance service. As for `RP_PP_SM_Revocation_011_UF`, no attestation category separates the two anchors, so this test case has no `RP_AP` counterpart.',
    ],
  }),
  identifierList({
    number: 45,
    objective:
      'Verify that the Relying Party does not use an identifier list in CWT format whose signer certificate has expired or is not yet valid, by a day or by just more than the declared clock tolerance.',
    references: [...IDENTIFIER_LIST_REFERENCES, '[RFC5280] section 6.1.3'],
    steps: noStatus('identifier-list.signer-expired', 'identifier-list.signer-not-yet-valid', 'identifier-list.signer-expired-just', 'identifier-list.signer-not-yet-valid-just'),
    comments: [
      SAME_LIST,
      '[RFC5280] section 6.1.3 (a)(2): "The certificate validity period includes the current time." Steps 3 and 4 are the counterpart of `RP_PP_SM_Revocation_039b_UF` for the identifier list: the certificate is outside its validity period by just more than the tolerance, which a Relying Party that applies its clock tolerance to certificates and one that applies none both refuse.',
      comments.boundaryMargin,
    ],
  }),
  identifierList({
    number: 46,
    objective:
      'Verify that the Relying Party verifies the signature on the signer certificate of an identifier list in CWT format: it does not use a list whose signer certificate has a broken signature, or names the revocation anchor as its issuer while another CA of that name signed it.',
    references: [...IDENTIFIER_LIST_REFERENCES, '[RFC5280] section 6.1.3'],
    relevancy: relevancy.genericRequired,
    steps: noStatus('identifier-list.signer-certificate-bitflip', 'identifier-list.signer-lookalike-ca'),
    comments: [SAME_LIST],
  }),
  identifierList({
    number: 47,
    objective:
      'Verify that the Relying Party verifies the signature of an identifier list in CWT format with the key of its signer certificate and an algorithm it accepts: it does not use a list signed by another key, with an empty signature, with `ES256K`, protected by a MAC keyed with the public key, whose signature is `nil`, or signed with a key on P-192.',
    references: [...IDENTIFIER_LIST_REFERENCES, COSE, '[RFC9052] section 6', '[ECCG ACM]', '[HAIP] section 7', '[RFC8725] section 3.1'],
    // EUDI_specific as `RP_PP_SM_Revocation_019_UF`: step 3 rests on the agreed cryptographic mechanisms.
    relevancy: relevancy.specificRequired,
    steps: noStatus('identifier-list.other-key', 'identifier-list.signature-empty', 'identifier-list.es256k', 'identifier-list.mac0-public-key', 'identifier-list.signature-nil', 'identifier-list.key-p192'),
    comments: [
      SAME_LIST,
      '`RP_PP_SM_Revocation_030_UF` presents the list with one bit of its signature flipped.',
      'Steps 1, 2, 4 and 5 rest on [RFC9052] section 4.2, 4.4 and 6: the signature is a byte string that is verified with the key of the signer certificate, and a `COSE_Mac0` is no signature; step 5 is the counterpart of step 2 of `RP_PP_SM_Revocation_022b_UF`. Step 3 rests on the agreed cryptographic mechanisms, as `RP_PP_SM_Revocation_019b_UF` does for the Status List Token: `ES256K` (secp256k1) is not among them ([ECCG ACM]; [ARF] Annex 2, OIA_03), and [HAIP] section 7 names ECDSA with P-256 and SHA-256 as the algorithm every party supports. The signer certificate is issued for the secp256k1 key under the revocation anchor, so the algorithm is the only defect. Step 6 rests on the same mechanisms for the key: the list declares `ES256` as the valid one does and is signed with a key on P-192, which is below the key sizes of [ECCG ACM] (`RP_PP_SM_Revocation_057b_UF` for the Status List Token, `RP_WS_SM_IssuerIntegrity_036b_UF` for the credential).',
    ],
  }),
  identifierList({
    number: 48,
    objective:
      'Verify that the Relying Party makes no positive status statement when what it retrieves is not an identifier list in CWT format, or carries no list of identifiers: the bare identifier list map without the CWT, a CWT without the identifier list claim, and one whose identifier list has no `identifiers` entry.',
    references: IDENTIFIER_LIST_REFERENCES,
    relevancy: relevancy.genericRequired,
    steps: noStatus('identifier-list.bare-list', 'identifier-list.no-identifier-list', 'identifier-list.no-identifiers'),
    comments: [
      'None of the three carries the identifier of the credential, so a Relying Party that reads "not listed" from a missing list accepts a credential whose status it does not know.',
    ],
  }),
  identifierList({
    number: 49,
    objective:
      'Record whether the Relying Party uses an identifier list in CWT format whose type header is not `application/identifierlist+cwt`, whose subject is not the `uri` of the MSO, that has no subject or no issued at claim, or whose `x5chain` also carries the certificate of the trust anchor.',
    references: IDENTIFIER_LIST_REFERENCES,
    relevancy: relevancy.genericOptional,
    steps: record('identifier-list.typ-cwt', 'identifier-list.typ-statuslist', 'identifier-list.sub-other', 'identifier-list.no-sub', 'identifier-list.no-iat', 'identifier-list.anchor-in-chain'),
    comments: [
      SAME_LIST,
      'Step 6 is the counterpart of `RP_PP_SM_Revocation_024b_UF`: [HAIP] section 6.1 keeps the trust anchor out of the `x5c` header of a Status List Token in JWT format and binds the party that builds the token; no clause read says what a Relying Party does with an identifier list that carries the anchor, and the path still ends in the anchor the Relying Party trusts.',
      'Informational (catalogue section 8.8). [Token Status List] section 8.3 requires these checks for a Status List Token (`RP_PP_SM_Revocation_005b_UF` to `_007b_UF`). Whether ISO/IEC 18013-5 second edition requires them for an identifier list could not be established: its text was not available when this test case was written.',
    ],
  }),
];

/** `RP_PP_IA_Supportive_007_UF`: the endpoint of the identifier list fails, as that of the Status List Token does in `_004_UF`. */
export const supportiveDefinitions = [
  defineTestCase({
    id: testCaseId('PP', 'IA', 'Supportive', 7, '', true),
    relevancy: relevancy.specificRequired,
    objective:
      'Verify that the Relying Party makes no positive status statement when the endpoint of an identifier list in CWT format does not answer in time, refuses the connection or answers with an error, and decides within its declared timeout.',
    references: ['[ISO/IEC 18013-5 ed2]', '[ARF] Annex 2, VCR_11, VCR_12, VCR_13, VCR_14', coreFunctions.identifierList],
    ...base,
    steps: [
      failingEndpoint(
        { kind: 'slow' },
        'the Test Status Provider answers the request for the referenced identifier list with the valid identifier list only after the timeout the Relying Party declares in its ICS plus ten seconds',
      ),
      failingEndpoint({ kind: 'refused' }, 'the identifier list `uri` of the credential names a port of the Test Status Provider host on which no server listens, so the connection is refused'),
      failingEndpoint({ kind: 'status', status: 404 }, 'the Test Status Provider answers the request for the referenced identifier list with HTTP status 404'),
      failingEndpoint({ kind: 'status', status: 500 }, 'the Test Status Provider answers the request for the referenced identifier list with HTTP status 500'),
      failingEndpoint(
        { kind: 'status', status: 503, contentType: 'text/html', body: '<!doctype html><title>Service Unavailable</title><p>Service Unavailable</p>' },
        'the Test Status Provider answers the request for the referenced identifier list with HTTP status 503 and an HTML page instead of an identifier list',
      ),
    ],
    comments: [
      'In the first step the Test Status Provider eventually serves the valid identifier list, so a Relying Party that waits longer than its declared timeout (ICS RP.R.6) accepts the presentation. In the third and fourth step the body of the error response is the valid identifier list, so a Relying Party that ignores the HTTP status accepts too.',
      comments.nostat,
      comments.flow,
    ],
  }),
];
