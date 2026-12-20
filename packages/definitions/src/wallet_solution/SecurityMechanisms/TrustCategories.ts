// RP_WS_SM_TrustMechanisms_018 to _020: an attestation of one category signed under the root of trust of another
// (coverage audit of 2026-12-17, catalogue section 8.8). `_011_UF`, `_013_UF` and `_015_UF` present one such cross
// per category; these present the others: a QEAA under a PID Provider, a PuB-EAA Provider or an untrusted CA, a PuB-EAA
// under an untrusted CA or a QTSP, and a non-qualified EAA under an untrusted CA, a QTSP or a PuB-EAA Provider. Each is
// gated by the positive baseline of its own category.
import {
  attestation,
  type CredentialCategory,
  comments,
  credentials,
  defineTestCase,
  type FormatWording,
  formats,
  ics,
  type IcsCondition,
  preconditions,
  presentation,
  queries,
  queryOf,
  rej,
  relevancy,
  scenario,
  step,
  testCaseId,
} from '@eudi-pcaf/core';

type Category = Exclude<CredentialCategory, 'pid'>;

interface Cross {
  number: number;
  category: Category;
  name: string;
  profile: IcsCondition;
  credential: string;
  query: string;
  /** The positive baseline of the category: `RP_WS_IA_MainInteraction_002` to `_004`. */
  control: number;
  arf: string;
  lists: string[];
  objective: string;
  /** The issuers that are not trusted for the category, with how the step names them. */
  issuers: [string, string][];
  comment: string;
}

const CROSSES: Cross[] = [
  {
    number: 18,
    category: 'qeaa',
    name: 'QEAA',
    profile: ics.requestsQeaa,
    credential: credentials.qeaa,
    query: queries.qeaa,
    control: 2,
    arf: 'OIA_13, OIA_15, OIA_15b',
    lists: ['[ETSI TS 119 612]', '[ETSI TS 119 602]'],
    objective: 'signed under an anchor that is trusted for another category, or for none: that of a PID Provider, of a PuB-EAA Provider, or of a CA on no list',
    issuers: [
      ['PP-A', 'it is issued by the PID Provider `PP-A` from `TL-PID`'],
      ['PB-A', 'it is issued by the PuB-EAA Provider `PB-A` from `TL-PUB`'],
      ['CA-X', 'it is issued by `CA-X`, which is on no list'],
    ],
    comment: '`RP_WS_SM_TrustMechanisms_011_UF` presents the QEAA of a QTSP whose service in `TL-QEAA` is not qualified or is withdrawn.',
  },
  {
    number: 19,
    category: 'pub-eaa',
    name: 'PuB-EAA',
    profile: ics.requestsPubEaa,
    credential: credentials.pubEaa,
    query: queries.pubEaa,
    control: 3,
    arf: 'OIA_14, OIA_15, PuBPNot_06',
    lists: ['[ETSI TS 119 602]', '[ETSI TS 119 612]'],
    objective: 'signed under an anchor that is trusted for another category, or for none: that of a QTSP with a granted qualified service, or of a CA on no list',
    issuers: [
      ['QP-A', 'it is issued by the QTSP `QP-A` from `TL-QEAA`'],
      ['CA-X', 'it is issued by `CA-X`, which is on no list'],
    ],
    comment: '`RP_WS_SM_TrustMechanisms_013_UF` presents the PuB-EAA of the PID Provider `PP-A`.',
  },
  {
    number: 20,
    category: 'eaa',
    name: 'non-qualified EAA',
    profile: ics.requestsEaa,
    credential: credentials.eaa,
    query: queries.eaa,
    control: 4,
    arf: 'OIA_15',
    lists: ['[ETSI TS 119 602]', '[ETSI TS 119 612]'],
    objective: 'signed under an anchor that its rulebook does not define: that of a QTSP, of a PuB-EAA Provider, or of a CA on no list',
    issuers: [
      ['QP-A', 'it is issued by the QTSP `QP-A` from `TL-QEAA`'],
      ['PB-A', 'it is issued by the PuB-EAA Provider `PB-A` from `TL-PUB`'],
      ['CA-X', 'it is issued by `CA-X`, which is on no list'],
    ],
    comment: '`RP_WS_SM_TrustMechanisms_015_UF` presents the non-qualified EAA of the PID Provider `PP-A`.',
  },
];

const TRUST_REFERENCES: Record<'a' | 'b', string[]> = {
  a: ['[SD-JWT VC draft-28] section 2.5', '[HAIP] section 6.1.1', '[RFC5280] section 6.1'],
  b: ['[ISO/IEC 18013-5] section 9.3.1', '[RFC5280] section 6.1'],
};

const crosses = (format: FormatWording) =>
  CROSSES.map((cross) => {
    const control = testCaseId('WS', 'IA', 'MainInteraction', cross.control, format.letter);
    return defineTestCase({
      id: testCaseId('WS', 'SM', 'TrustMechanisms', cross.number, format.letter, true),
      profile: [format.profile, cross.profile],
      relevancy: relevancy.specificRequired,
      technology: [format.technology],
      preconditions: [...preconditions.base, preconditions.control(control)],
      control,
      objective: `Verify that the Relying Party rejects a ${cross.name} in ${format.name} format ${cross.objective}.`,
      references: [`[ARF] Annex 2, ${cross.arf}`, ...TRUST_REFERENCES[format.letter], ...cross.lists],
      steps: cross.issuers.map(([issuer, difference]) =>
        step({
          text: scenario.credentialVariant(difference, { credential: cross.credential, query: cross.query }),
          run: presentation({ query: queryOf(cross.category, format.credentialFormat), credential: attestation.of(cross.category, format.credentialFormat, { issuer }) }),
          expect: rej(),
        }),
      ),
      comments: [
        'Each issuer signs the credential and its Status List Token with its own valid certificates, so the category of its anchor is the only reason to reject.',
        cross.comment,
        comments.flow,
      ],
    });
  });

export const definitions = [...crosses(formats.sdJwtVc), ...crosses(formats.mdoc)];
