// Output checks of an issued credential added after the coverage audit (issuer catalogue section 8.7): the validity
// period against the signer certificate (`validity-signer`), the `iss` claim of an SD-JWT VC (`issuer-identifier`), and
// the PID portrait as the PID Rulebook encodes it (`pid-picture`). Each runs where a test case names it.
import { parseCertificate } from '@owf/x509';
import { fail } from './status-list';

type Leaf = ReturnType<typeof parseCertificate>;

const leafOf = (certificate: string | Uint8Array): Leaf => {
  try {
    return parseCertificate(certificate);
  } catch (error) {
    return fail(`the signer certificate cannot be read: ${(error as Error).message}`);
  }
};

/**
 * `validity-signer`: the validity period of the credential against the validity period of the certificate that signed
 * it. `issuedAt` is `iat` (or `nbf`) of an SD-JWT VC, `signed` of an MSO; `validUntil` is `exp` or `validUntil`.
 *
 * For an mdoc (`signedMustBeWithin`), `signed` outside the certificate's validity period fails: ISO/IEC 18013-5 section
 * 9.3.1 has the verifier check it, as `issuer-trust` does. For an SD-JWT VC no specification the suite cites relates
 * `iat` or `exp` to the certificate, and an `iat` rounded down to the declared timestamp precision (ISSU_36) may lie
 * before the `notBefore` of a certificate issued the same day; both comparisons are recorded in the detail. They matter
 * to a Relying Party that validates the chain at presentation time (RFC 5280 section 6.1): it no longer accepts the
 * credential after the certificate's `notAfter`, however long the credential itself is valid.
 */
export function checkValiditySigner(
  certificate: string | Uint8Array,
  issuedAt: number | undefined,
  validUntil: number | undefined,
  names: { issued: string; until: string; signedMustBeWithin?: boolean },
): string {
  const leaf = leafOf(certificate);
  const [notBefore, notAfter] = [Math.floor(leaf.notBefore.getTime() / 1000), Math.floor(leaf.notAfter.getTime() / 1000)];
  const period = `${leaf.notBefore.toISOString()} to ${leaf.notAfter.toISOString()}`;
  const notes: string[] = [];
  if (issuedAt === undefined) notes.push(`the credential has no ${names.issued}`);
  else if (issuedAt < notBefore || issuedAt > notAfter) {
    const outside = `${names.issued} ${issuedAt} lies outside the validity period of the signer certificate (${period})`;
    if (names.signedMustBeWithin) fail(outside);
    notes.push(outside);
  }
  if (validUntil === undefined) notes.push(`the credential has no ${names.until}`);
  else if (validUntil > notAfter) notes.push(`${names.until} ${validUntil} lies ${validUntil - notAfter} s after the notAfter of the signer certificate, so the credential outlives the certificate that signed it`);
  return notes.length
    ? `signer certificate valid ${period}; ${notes.join('; ')} (recorded: no specification requires otherwise)`
    : `${names.issued} and ${names.until} lie within the validity period of the signer certificate (${period})`;
}

/** RFC 3986 section 3.1: a URI begins with a scheme and `:`. */
const URI = /^[A-Za-z][A-Za-z0-9+.-]*:[\x21-\x7E]*$/;

/**
 * `issuer-identifier`: the `iss` claim of an issued SD-JWT VC. SD-JWT VC section 2.2.2.3 makes `iss` OPTIONAL: it
 * "explicitly indicates the Issuer ... when it is not conveyed by other means (e.g., the subject of the end-entity
 * certificate of an x5c header)", and with `x5c`, which HAIP 1.0 section 6.1.1 requires, "the Issuer of the Verifiable
 * Digital Credential is the subject of the end-entity certificate" (section 2.5). So an absent `iss` passes. Where it is
 * present it is a StringOrURI (RFC 7519 sections 2 and 4.1.1: a JSON string, and "any value containing a ":" character
 * MUST be a URI"). Whether it names the signing certificate (a URI or the host among its subject alternative names) is
 * recorded: section 2.5 (draft 28) says that with `x5c` an `iss` claim "is not authenticated by this mechanism" and that
 * "Issuers using this mechanism should not include an iss claim without such a binding", a lower-case "should", and no
 * sentence says how the two are compared (RP catalogue, `POLICY` for the Relying Party side).
 */
export function checkIssuerIdentifier(payload: Record<string, unknown>, certificate: string | Uint8Array | undefined): string {
  const iss = payload.iss;
  const leaf = certificate === undefined ? undefined : leafOf(certificate);
  const subject = leaf ? `the subject of the signing certificate, ${leaf.subject.rfc4514}` : 'the subject of the signing certificate';
  if (iss === undefined) return `no iss: the issuer is ${subject} (SD-JWT VC section 2.5)`;
  if (typeof iss !== 'string' || !iss) return fail(`iss ${JSON.stringify(iss)} is not a non-empty JSON string`);
  if (iss.includes(':') && !URI.test(iss)) fail(`iss ${JSON.stringify(iss)} contains ":" and is not a URI (RFC 7519 section 2, StringOrURI)`);
  if (!leaf) return `iss ${iss} is a StringOrURI`;
  const { uris, dnsNames } = leaf.subjectAlternativeNames;
  let host: string | undefined;
  try {
    host = new URL(iss).hostname;
  } catch {
    host = undefined;
  }
  const named = uris.includes(iss) ? 'a URI' : host && dnsNames.includes(host) ? 'the DNS name' : undefined;
  return named
    ? `iss ${iss} is a StringOrURI and ${named} among the subject alternative names of the signing certificate`
    : `iss ${iss} is a StringOrURI; the signing certificate names neither it nor its host (subject alternative names: ${[...uris, ...dnsNames].join(', ') || 'none'}), and the issuer is ${subject} (recorded)`;
}

const JPEG = [0xff, 0xd8, 0xff];
/** JPEG 2000: the signature box of a JP2 file, or the start of a bare codestream (ISO/IEC 15444-1). */
const JP2_BOX = [0x00, 0x00, 0x00, 0x0c, 0x6a, 0x50, 0x20, 0x20];
const J2K_CODESTREAM = [0xff, 0x4f, 0xff, 0x51];
const startsWith = (bytes: Uint8Array, magic: number[]) => magic.every((byte, i) => bytes[i] === byte);

/** The size above which the portrait is noted in the detail: SD-JWT VC section 7.9 says implementations "should ... enforce reasonable size and content limits" (lower case in draft 28). */
export const PORTRAIT_NOTED_BYTES = 1024 * 1024;

/** What the bytes of a portrait are: a JPEG passes, a JPEG 2000 is recorded, anything else fails. */
function describeImage(bytes: Uint8Array, name: string): string {
  if (bytes.length === 0) return fail(`${name} carries no image data`);
  const size = `${bytes.length} bytes${bytes.length > PORTRAIT_NOTED_BYTES ? ` (above ${PORTRAIT_NOTED_BYTES} bytes; recorded)` : ''}`;
  if (startsWith(bytes, JPEG)) return `a JPEG of ${size}`;
  if (startsWith(bytes, JP2_BOX) || startsWith(bytes, J2K_CODESTREAM)) {
    return `a JPEG 2000 image of ${size} (recorded: the PID Rulebook says "a JPEG"; ISO/IEC 19794-5 also allows JPEG 2000)`;
  }
  return fail(`${name} does not start with the JPEG start-of-image marker FF D8 FF (first bytes ${Buffer.from(bytes.slice(0, 4)).toString('hex')})`);
}

/**
 * `pid-picture` (SD-JWT VC; PID Rulebook, table of the SD-JWT VC encoding): `picture` is a "string; data URL containing
 * the base64-encoded portrait in JPEG format". An absent `picture` (it is optional until the date the Rulebook names) and
 * the empty string of a portrait opt-out (PID_03, `pid-portrait`) are recorded.
 */
export function checkPidSdJwtPicture(claims: Record<string, unknown>): string {
  const picture = claims.picture;
  if (picture === undefined) return 'the PID carries no picture (recorded)';
  if (typeof picture !== 'string') return fail(`picture is not a string (${typeof picture})`);
  if (picture === '') return 'picture is the empty string of a portrait opt-out (PID_03; recorded)';
  const match = /^data:([^;,]*)((?:;[^;,]*)*),(.*)$/s.exec(picture);
  if (!match) return fail(`picture is not a data URL (it begins ${JSON.stringify(picture.slice(0, 24))})`);
  const [, mediaType, parameters, data] = match;
  if (mediaType.toLowerCase() !== 'image/jpeg') fail(`picture has the media type ${mediaType || 'none'}, not image/jpeg`);
  if (!/;base64$/i.test(parameters)) fail('picture is not base64-encoded (no ;base64 before the data)');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(data) || data.length % 4 === 1) fail('the data of picture is not base64');
  return `picture is a data URL of media type image/jpeg with ${describeImage(new Uint8Array(Buffer.from(data, 'base64')), 'picture')}`;
}

/**
 * `pid-picture` (mdoc; PID Rulebook, table of the mdoc encoding): `portrait` is a `bstr` with "the image data itself (a
 * JPEG)". An absent `portrait` and the empty byte string of a portrait opt-out are recorded.
 */
export function checkPidMdocPicture(portrait: unknown, present: boolean): string {
  if (!present) return 'the PID carries no portrait (recorded)';
  if (!(portrait instanceof Uint8Array)) return fail('portrait is not a byte string');
  if (portrait.length === 0) return 'portrait is the empty byte string of a portrait opt-out (PID_03; recorded)';
  return `portrait is ${describeImage(portrait, 'portrait')}`;
}
