// RP_WS_SM_Revocation_012 to _014: a status reference that is present and cannot be used (coverage audit of
// 2026-12-17, catalogue section 8.8). `_005_UF` covers a missing `idx` or `uri`, a negative or textual `idx` and a
// `uri` that is no URI at all; these add the reference of the wrong structure, the `idx` that is a number and no
// integer, and the classes of malformed `uri`. A Relying Party must not read such a credential as "not revoked".
import { comments, coreFunctions, defineTestCase, type FaultId, type FormatWording, formats, ics, nostat, positiveControlOf, preconditions, presentationStep, relevancy, step, testCaseId } from '@eudi-pcaf/core';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;

const REFERENCES = {
  a: ['[Token Status List] section 6.2, 8.3', '[RFC3986] section 2, 3', '[SD-JWT VC draft-28] section 2.4', '[HAIP] section 6.1', '[ARF] Annex 2, VCR_01b, VCR_13, VCR_14', coreFunctions.status('dc+sd-jwt')],
  b: ['[Token Status List] section 6.3, 8.3', '[RFC3986] section 2, 3', '[ISO/IEC 18013-5 ed2]', '[HAIP] section 5.3.1', '[ARF] Annex 2, VCR_01b, VCR_13, VCR_14', coreFunctions.status('mso_mdoc')],
};

/** The faults of each test case, the same kinds in both formats. */
const STRUCTURE: Record<'a' | 'b', FaultId[]> = {
  a: ['credential.status-empty', 'credential.status-not-object', 'credential.status-list-not-object'],
  b: ['mdoc.status-empty', 'mdoc.status-not-map', 'mdoc.status-list-not-map'],
};
const INDEX: Record<'a' | 'b', FaultId[]> = { a: ['credential.status-idx-fraction'], b: ['mdoc.status-idx-fraction'] };
const URI: Record<'a' | 'b', FaultId[]> = {
  a: ['credential.status-uri-empty', 'credential.status-uri-no-scheme', 'credential.status-uri-space', 'credential.status-uri-bad-escape'],
  b: ['mdoc.status-uri-empty', 'mdoc.status-uri-no-scheme', 'mdoc.status-uri-space', 'mdoc.status-uri-bad-escape', 'mdoc.status-uri-bstr'],
};

const VALID_LIST =
  'In every step the Test Status Provider serves a valid Status List Token at the status list URI of the valid credential, with the value 0x00 at its index: the status reference of the presented credential is the only thing that is wrong.';

const statusReference = (format: FormatWording) => {
  const testCase = (number: number, objective: string, faults: FaultId[], extra: string[] = []) =>
    defineTestCase({
      id: testCaseId('WS', 'SM', 'Revocation', number, format.letter, true),
      profile: [format.profile, ics.checksPidRevocation],
      technology: [format.technology],
      preconditions: [...preconditions.base, preconditions.control(positiveControlOf(format)), preconditions.freshStatusList],
      control: positiveControlOf(format),
      relevancy: relevancy.genericRequired,
      objective,
      references: REFERENCES[format.letter],
      steps: faults.map((fault) => step({ ...presentationStep.credentialFault(fault), expect: nostat() })),
      comments: [VALID_LIST, ...extra, comments.nostat, comments.flow],
    });
  const container = format === sdJwtVc ? '`status` claim' : '`status` element of the MSO';
  return [
    testCase(
      12,
      `Verify that the Relying Party does not treat a PID in ${format.name} format as not revoked when its ${container} is present and references no status mechanism, or is not of the type that can reference one.`,
      STRUCTURE[format.letter],
      [
        'The PID is valid for longer than 24 hours, so it must carry revocation information ([ARF] Annex 2, VCR_01b): a credential whose status reference names no mechanism is in the position of the credential without a status reference of `RP_WS_SM_Revocation_008_UF`.',
      ],
    ),
    testCase(
      13,
      `Verify that the Relying Party rejects a PID in ${format.name} format whose status index is a number that is not an integer.`,
      INDEX[format.letter],
      [
        'A Relying Party that rounds the index, or cuts off its fraction, reads the status of the valid credential (the fraction is added to the valid index) and accepts.',
      ],
    ),
    testCase(
      14,
      `Verify that the Relying Party rejects a PID in ${format.name} format whose status list \`uri\` is empty, has no scheme, contains a character that is not allowed in a URI or a \`%\` that is no percent-encoding${format === mdoc ? ', or is a byte string instead of a text string' : ''}.`,
      URI[format.letter],
      [
        `A Relying Party that repairs the value (it adds a scheme, removes the space, or decodes the byte string) retrieves the valid Status List Token and accepts, although the credential carries no URI: "The value of uri MUST be a URI conforming to [RFC3986]" ([Token Status List] section ${format === mdoc ? '6.3' : '6.2'}).`,
      ],
    ),
  ];
};

export const definitions = [...statusReference(sdJwtVc), ...statusReference(mdoc)];
