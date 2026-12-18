// RP_WS_SM_SessionEncryption: encryption of the Authorization Response. Variant `a` is redirects with
// `direct_post.jwt`, variant `b` the W3C Digital Credentials API with `dc_api.jwt`; the credential format does not matter.
import {
  acc,
  comments,
  defineTestCase,
  encryptionKeyOf,
  type Expectation,
  type FaultId,
  type Flow,
  flows,
  PID,
  positiveControlOf,
  formats,
  pid,
  preconditions,
  presentation,
  presentationStep,
  protocols,
  QUERY_PID,
  recorded,
  type Relevancy,
  rej,
  rejOrAcc,
  relevancy,
  scenario,
  type StepDefinition,
  faultInfo,
  step,
  testCaseId,
} from '@eudi-pcaf/core';

const REFERENCES: Record<Flow, string[]> = {
  redirect: ['[HAIP] section 5, 5.1', '[OpenID4VP] section 8.3, 8.3.1'],
  'dc-api': ['[HAIP] section 5, 5.2', '[OpenID4VP] section 8.3, A.4'],
};
const ARF: Record<Flow, string> = { redirect: '[ARF] Annex 2, OIA_03b, OIA_03c', 'dc-api': '[ARF] Annex 2, OIA_08, OIA_08a' };
const referencesOf = (flow: Flow, ...extra: string[]) => [...REFERENCES[flow], ...extra, ARF[flow], protocols.encryption(flow)];

const CONTROLS: [string, string] = [positiveControlOf(formats.sdJwtVc), positiveControlOf(formats.mdoc)];

const via = (flow: Flow) => flows[flow].via;
/** Where the encrypted response travels. */
const responseOf = (flow: Flow) => (flow === 'redirect' ? 'the `response` parameter' : 'the `response` member of the returned `data` object');

/** Steps with a response fault; `text` replaces the scenario text where the DC API variant words the fault differently. */
const faulty = (flow: Flow, faults: FaultId[], text?: (fault: FaultId) => string) =>
  faults.map((fault) => step({ ...presentationStep.encryptionFault(flow, fault, text ? { text: text(fault) } : {}), expect: rej() }));

interface EncryptionTestCase {
  number: number;
  flows: Flow[];
  unhappyFlow: boolean;
  objective: (flow: Flow) => string;
  steps: (flow: Flow) => StepDefinition[];
  references?: string[];
  relevancy?: Relevancy;
  /** Comments before the one on the credential format. */
  comments?: string[];
}

const sessionEncryption = (testCase: EncryptionTestCase) =>
  testCase.flows.map((flow) =>
    defineTestCase({
      id: testCaseId('WS', 'SM', 'SessionEncryption', testCase.number, testCase.flows.length > 1 ? flows[flow].letter : '', testCase.unhappyFlow),
      objective: testCase.objective(flow),
      references: referencesOf(flow, ...(testCase.references ?? [])),
      profile: [flows[flow].profile],
      relevancy: testCase.relevancy ?? relevancy.genericRequired,
      technology: [flows[flow].technology],
      preconditions: [...preconditions.base, preconditions.controlOfFlow(CONTROLS)],
      control: CONTROLS,
      steps: testCase.steps(flow),
      comments: [...(testCase.comments ?? []), comments.encryptionFormat],
    }),
  );

const BOTH: Flow[] = ['redirect', 'dc-api'];
/** A step expected to be accepted, with the given response. */
const accepted = (text: string, response: { enc?: 'A128GCM' | 'A256GCM'; faults?: FaultId[] }): StepDefinition =>
  step({
    text,
    run: presentation({ query: 'default_query_pid', credential: pid.sdJwtVc(), response: { faults: [], ...response } }),
    expect: acc({ credential: PID }) as Expectation,
  });

export const definitions = [
  ...(['A128GCM', 'A256GCM'] as const).flatMap((enc, i) =>
    sessionEncryption({
      number: i + 1,
      flows: BOTH,
      unhappyFlow: false,
      objective: (flow) => `Verify that the Relying Party accepts an Authorization Response ${via(flow)} encrypted with \`ECDH-ES\` on P-256 and \`${enc}\`.`,
      steps: (flow) => [
        accepted(
          `Perform a presentation for ${QUERY_PID} ${via(flow)} in which the Conformance Wallet presents ${PID} in a valid Authorization Response, encrypted as a JWE with \`alg\` \`ECDH-ES\` (P-256) and \`enc\` \`${enc}\` to the encryption key from the \`client_metadata\` of the request.`,
          { enc },
        ),
      ],
      references: ['[RFC7516] section 5.2', '[RFC7518] section 4.6, 5.3'],
    }),
  ),
  ...sessionEncryption({
    number: 3,
    flows: ['redirect'],
    unhappyFlow: true,
    objective: () => 'Verify that the Relying Party rejects an unencrypted Authorization Response when it requested response mode `direct_post.jwt`.',
    steps: (flow) => faulty(flow, ['response.unencrypted']),
  }),
  ...sessionEncryption({
    number: 4,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} encrypted to a key it did not issue.`,
    steps: (flow) => faulty(flow, ['response.foreign-key']),
  }),
  ...sessionEncryption({
    number: 5,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} encrypted to the ephemeral key of another transaction.`,
    steps: (flow) => [
      step({
        text: `Start a presentation for ${QUERY_PID} ${via(flow)} (transaction T1) and record the encryption key from the \`client_metadata\` of its request. Send no response for T1.`,
        run: { kind: 'start', query: 'default_query_pid' },
        expect: encryptionKeyOf('T1'),
      }),
      step({
        text: `Perform a presentation for ${QUERY_PID} ${via(flow)} (transaction T2) in which ${faultInfo('response.other-transaction-key').text}.`,
        run: presentation({ query: 'default_query_pid', credential: pid.sdJwtVc(), response: { faults: ['response.other-transaction-key'], keyOfStep: 1 } }),
        expect: rej(),
      }),
    ],
  }),
  ...sessionEncryption({
    number: 6,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) =>
      `Verify that the Relying Party rejects an Authorization Response ${via(flow)} encrypted with a key management algorithm other than \`ECDH-ES\`.`,
    // `RSA-OAEP-256` and `dir` since the coverage audit of 2026-12-18: the catalogue row named them, the definition had only the key wrapping variants.
    steps: (flow) => faulty(flow, ['response.alg-ecdh-es-a128kw', 'response.alg-ecdh-es-a256kw', 'response.alg-rsa-oaep-256', 'response.alg-dir']),
    references: ['[RFC7518] section 4.5, 4.6', '[RFC8725] section 3.1'],
  }),
  ...sessionEncryption({
    number: 7,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} encrypted with a content encryption algorithm it did not list.`,
    steps: (flow) => faulty(flow, ['response.enc-a128cbc-hs256']),
    references: ['[RFC7518] section 5.2'],
  }),
  ...sessionEncryption({
    number: 8,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} whose JWE was modified.`,
    steps: (flow) => faulty(flow, ['response.ciphertext-bitflip', 'response.tag-bitflip']),
    references: ['[RFC7516] section 5.2'],
  }),
  ...sessionEncryption({
    number: 9,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} whose ephemeral public key is not a valid P-256 point.`,
    steps: (flow) => faulty(flow, ['response.epk-off-curve', 'response.epk-p384']),
    references: ['[RFC7518] section 4.6', '[RFC8725] section 3.4'],
  }),
  ...sessionEncryption({
    number: 10,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} that is signed or unsecured instead of encrypted.`,
    // The fault wording names the `response` parameter of the redirect flow; via the DC API it is a member of `data`.
    steps: (flow) =>
      faulty(flow, ['response.jws', 'response.alg-none'], (fault) =>
        scenario.encryption(flow, faultInfo(fault).text.replace('the `response` parameter', responseOf(flow))),
      ),
    references: ['[RFC8725] section 3.1'],
  }),
  ...sessionEncryption({
    number: 11,
    flows: ['dc-api'],
    unhappyFlow: true,
    objective: () => 'Verify that the Relying Party rejects an unencrypted Authorization Response via the W3C Digital Credentials API.',
    steps: (flow) => faulty(flow, ['response.dc-api-unencrypted']),
  }),
  ...sessionEncryption({
    number: 12,
    flows: BOTH,
    unhappyFlow: false,
    objective: (flow) => `Verify that the Relying Party ignores unrecognised members in a decrypted Authorization Response ${via(flow)}.`,
    steps: (flow) => [
      accepted(
        `Perform a presentation for ${QUERY_PID} ${via(flow)} in which the Conformance Wallet presents ${PID} in a valid Authorization Response whose ${faultInfo('response.extra-member').text.replace(/^its /, '')}.`,
        { faults: ['response.extra-member'] },
      ),
    ],
    references: ['[OpenID4VP] section 8.1'],
  }),
];

/**
 * Coverage audit of 2026-12-18 (catalogue section 8.9): the header parameters, the integrity protection and the
 * extensions of the JWE. Not part of the baseline, whose list `definitions` is.
 */
export const furtherDefinitions = [
  ...sessionEncryption({
    number: 13,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} whose JWE lacks a required header parameter: \`alg\`, \`enc\` or \`epk\`.`,
    steps: (flow) => faulty(flow, ['response.alg-missing', 'response.enc-missing', 'response.epk-missing']),
    references: ['[RFC7516] section 4.1.1, 4.1.2', '[RFC7518] section 4.6.1.1'],
  }),
  ...sessionEncryption({
    number: 14,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} whose JWE protected header is not a JSON object.`,
    steps: (flow) => faulty(flow, ['response.header-not-json']),
    references: ['[RFC7516] section 5.2'],
  }),
  ...sessionEncryption({
    number: 15,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) =>
      `Verify that the Relying Party rejects an Authorization Response ${via(flow)} whose JWE protected header or initialization vector was changed after encryption, or whose authentication tag is shortened.`,
    steps: (flow) => faulty(flow, ['response.header-changed', 'response.iv-bitflip', 'response.tag-truncated']),
    references: ['[RFC7516] section 5.2', '[RFC7518] section 5.3'],
  }),
  ...sessionEncryption({
    number: 16,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party rejects an Authorization Response ${via(flow)} whose JWE marks a header parameter it does not understand as critical.`,
    steps: (flow) => faulty(flow, ['response.crit-unknown']),
    references: ['[RFC7516] section 4.1.13', '[RFC7515] section 4.1.11'],
  }),
  ...sessionEncryption({
    number: 17,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Record whether the Relying Party accepts an Authorization Response ${via(flow)} whose JWE names another \`kid\` than that of its encryption key, or none.`,
    steps: (flow) => (['response.kid-other', 'response.kid-missing'] as const).map((fault) => step({ ...presentationStep.encryptionFault(flow, fault), expect: recorded() })),
    references: ['[RFC7516] section 4.1.6'],
    relevancy: relevancy.genericOptional,
    comments: [
      'Informational (catalogue section 8.9): [OpenID4VP] section 8.3 requires the wallet to set `kid` to that of the key it encrypted to ("the JWE MUST include the same value in the `kid` JWE Header Parameter"); no clause requires a Relying Party to refuse a response that it can decrypt with the one key of the transaction. In both steps the JWE is encrypted to the encryption key of the request.',
    ],
  }),
  ...sessionEncryption({
    number: 18,
    flows: BOTH,
    unhappyFlow: true,
    objective: (flow) => `Verify that the Relying Party does not release altered attributes from an Authorization Response ${via(flow)} whose JWE plaintext is compressed (\`zip\`).`,
    steps: (flow) => [step({ ...presentationStep.encryptionFault(flow, 'response.zip-def'), expect: rejOrAcc({ credential: PID }) })],
    references: ['[RFC7516] section 4.1.3, 5.2', '[RFC8725] section 3.6'],
    relevancy: relevancy.genericOptional,
    comments: [
      '[RFC7516] section 4.1.3 defines `zip` as an optional header parameter that an implementation understands and processes; neither [OpenID4VP] nor [HAIP] asks a wallet to compress, and [RFC8725] section 3.6 advises against compressing before encryption. So both outcomes pass: the Relying Party rejects the response, or it decompresses the plaintext and accepts it with exactly the attributes of the credential.',
    ],
  }),
];
