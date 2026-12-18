// PP_WS_DM_Portrait: the portrait of the PID (issuer catalogue section 5.1.4). `_001`: the PID after the User opted out
// of the portrait (PID_03); it runs only where the Provider offers the opt-out (ICS-17), otherwise the step is NOT
// APPLICABLE. `_002`: the portrait as an image, in the encoding of the PID Rulebook.
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, relevancy } from '@eudi-pcaf/core';
import { conf, expand, OUTPUT_COMMENTS } from '../../output';
import { FORMAT_NAMES, GRANT_NAMES, issuance, pidProfile, preconditions, technologyOf } from '../../wording';

const portrait001 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_DM_Portrait_001',
    variants: [format, grant],
    objective: `Verify that, when the User opts out of the portrait, the PID in ${FORMAT_NAMES[format]} format carries the portrait as ${format === 'SD' ? 'an empty string' : 'an empty `bstr`'}.`,
    references: ['[ARF] Annex 2, PID_03'],
    profile: pidProfile(format, grant),
    relevancy: relevancy.specificOptional,
    technology: technologyOf(format),
    preconditions: [...preconditions.base, 'The Provider offers the portrait opt-out, and the adapter can make `SUBJ-1` opt out (ICS-17).'],
    steps: [
      {
        text: `The adapter creates a credential offer for \`SUBJ-1\`, who opted out of the portrait, and the PID configuration in ${FORMAT_NAMES[format]} format; \`CW-1\` runs \`SCN-I\` in the ${GRANT_NAMES[grant]} without mutation.`,
        run: issuance(format, grant, { portraitOptOut: true }),
        expect: conf(['pid-portrait'], format === 'SD' ? '`picture` is present as an empty string' : '`portrait` is present as an empty byte string', format),
      },
    ],
    comments: [
      'The portrait is `portrait` (`bstr`) in mdoc and `picture` in SD-JWT VC (PID Rulebook chapters 4 and 5).',
      'NOT APPLICABLE when the ICS declares no portrait opt-out (`ICS-17.portrait_opt_out`).',
      ...OUTPUT_COMMENTS,
    ],
  });

// Issuer catalogue section 8.7: the portrait as the PID Rulebook encodes it.
const portrait002 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_DM_Portrait_002',
    variants: [format, grant],
    objective: `Verify that the portrait of the PID in ${FORMAT_NAMES[format]} format, where the PID carries one, is ${format === 'SD' ? 'a data URL of media type `image/jpeg` with the base64-encoded image' : 'a `bstr` with the image data of a JPEG'}.`,
    references: ['[ARF] Annex 3.01 (PID Rulebook), chapters 4 and 5', '[ARF] Annex 2, PID_17, PID_18', '[RFC 2397]'],
    profile: pidProfile(format, grant),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [
      {
        text: `The adapter creates a credential offer for \`SUBJ-1\` and the PID configuration in ${FORMAT_NAMES[format]} format; \`CW-1\` runs \`SCN-I\` in the ${GRANT_NAMES[grant]} without mutation.`,
        run: issuance(format, grant),
        expect: conf(
          ['pid-picture'],
          format === 'SD'
            ? '`picture`, where present and not empty, is a string of the form `data:image/jpeg;base64,` followed by base64 data that begins with the JPEG start-of-image marker (`FF D8 FF`)'
            : '`portrait`, where present and not empty, is a byte string that begins with the JPEG start-of-image marker (`FF D8 FF`)',
          format,
        ),
      },
    ],
    comments: [
      'PID Rulebook, SD-JWT VC encoding of `portrait`: the claim `picture`, "string; data URL containing the base64-encoded portrait in JPEG format".',
      'PID Rulebook, attribute `portrait`: "provided as encoded image data without the headers or blocks as specified in clause 5 of [ISO/IEC 19794-5], except for the image data itself (a JPEG)", encoded as `bstr` in mdoc.',
      'A PID without a portrait and the empty value of a portrait opt-out (`PP_WS_DM_Portrait_001`) are recorded: the Rulebook makes the portrait mandatory only from the date it names. A JPEG 2000 image, which ISO/IEC 19794-5 also allows, is recorded as well. The size of the image is given in the check; one above 1 MiB is noted (SD-JWT VC section 7.9 says that implementations "should restrict the set of accepted media types, enforce reasonable size and content limits", a lower-case "should" for the consumer).',
      ...OUTPUT_COMMENTS,
    ],
  });

export const definitions = [...expand(['SD', 'MD'], portrait001), ...expand(['SD', 'MD'], portrait002)];
