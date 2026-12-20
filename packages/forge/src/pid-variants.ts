// The attribute variants of `default_credential_pid` for the data model test cases (RP_WS_DM_IdentifyingData,
// RP_WS_DM_CredentialMetadata): the PID is issued, valid in every other respect, with other attributes. Each variant is
// a credential fault of the catalogue (FAULTS in @eudi-pcaf/core) that forgePresentation applies at issuance.
import type { FaultId } from '@eudi-pcaf/core';
import { base64url } from './crypto';
import { AGE_IN_YEARS, URI_CLAIM } from './queries';
import { DEFAULT_PID_MDOC_CLAIMS, type IssuedMdoc, issueMdoc, type MdocIssueOptions, PID_DOCTYPE, PID_NAMESPACE } from './mdoc';
import { DEFAULT_PID_CLAIMS, type IssuedSdJwtVc, issueSdJwtVc, PID_VCT, type PidIssueOptions } from './pid';

/** Names with characters outside Latin-1 (ISO/IEC 8859-1): Greek, and Polish `Ł` (U+0141). */
const UTF8_NAMES = { family_name: 'Παπαδοπούλου', given_name: 'Łucja' };

/** The mandatory attributes of the PID rulebook in SD-JWT VC encoding: those of `default_credential_pid` and the administrative ones. */
const MANDATORY_SD_JWT_VC = { ...DEFAULT_PID_CLAIMS, date_of_expiry: '2031-08-31', issuing_authority: 'DE', issuing_country: 'DE' };

const ADDRESS = { street_address: 'Heidestraße', house_number: '17', locality: 'Köln', postal_code: '51147', country: 'DE' };

interface SdJwtVcVariant {
  claims: Record<string, unknown>;
  /** The disclosure frame; default every top-level attribute selectively disclosable. */
  frame?: Record<string, unknown>;
  /** The issued SD-JWT is handed to the Conformance Wallet without the disclosures of its array elements. */
  withoutElementDisclosures?: boolean;
}

/** Attribute values that are valid strings and awkward to handle (catalogue section 8.9). */
export const AWKWARD_VALUES = {
  markup: `<script>alert(1)</script>&"'<>`,
  controlCharacters: 'Muster\u0000\u001b\r\nmann',
  long: 'a'.repeat(100_000),
};

/** A JPEG image of one pixel, base64: the value of `picture` is a data URL (PID Rulebook, SD-JWT VC encoding of the portrait). */
export const PICTURE_DATA_URL =
  'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';

/** The frame in which every top-level claim is selectively disclosable and so is each element of `nationalities`. */
const elementsDisclosable = (claims: Record<string, unknown>) => ({
  _sd: Object.keys(claims),
  nationalities: { _sd: (claims.nationalities as unknown[]).map((_, index) => index) },
});
const withNationalities = (nationalities: string[], withheld = false): SdJwtVcVariant => {
  const claims = { ...DEFAULT_PID_CLAIMS, nationalities };
  return { claims, frame: elementsDisclosable(claims), ...(withheld ? { withoutElementDisclosures: true } : {}) };
};

const { family_name, given_name, birthdate } = DEFAULT_PID_CLAIMS;
const allDisclosable = (claims: Record<string, unknown>) => ({ _sd: Object.keys(claims) });

/** The JPEG image of `PICTURE_DATA_URL` as octets: the `portrait` of the PID in mdoc format is a byte string. */
export const PORTRAIT_BYTES = new Uint8Array(Buffer.from(PICTURE_DATA_URL.slice(PICTURE_DATA_URL.indexOf(',') + 1), 'base64'));

/** Values of the optional attributes of the PID Rulebook that both formats carry under their own names. */
const OPTIONAL = {
  personal_administrative_number: 'T22000129',
  document_number: 'L01X00T47',
  issuing_jurisdiction: 'DE-NW',
  sex: 2,
  age_in_years: 62,
  age_birth_year: 1964,
};
const FULL_ADDRESS = { ...ADDRESS, region: 'Nordrhein-Westfalen', formatted: 'Heidestraße 17, 51147 Köln' };
const EMAIL = 'erika.mustermann@example.com';
const PHONE = '+4915112345678';
const ISSUANCE_DATE = '2026-09-01';

/** `default_credential_pid` with every optional attribute of the PID Rulebook, in SD-JWT VC encoding. */
const OPTIONAL_SD_JWT_VC = {
  ...MANDATORY_SD_JWT_VC,
  ...OPTIONAL,
  address: FULL_ADDRESS,
  picture: PICTURE_DATA_URL,
  birth_family_name: 'Gabler',
  birth_given_name: 'Erika',
  email: EMAIL,
  phone_number: PHONE,
  date_of_issuance: ISSUANCE_DATE,
  age_equal_or_over: { '18': true },
};

/** The same in mdoc encoding: the address as separate elements, the portrait as a byte string, the dates as `full-date`. */
const OPTIONAL_MDOC = {
  ...DEFAULT_PID_MDOC_CLAIMS,
  ...OPTIONAL,
  resident_address: FULL_ADDRESS.formatted,
  resident_country: FULL_ADDRESS.country,
  resident_state: FULL_ADDRESS.region,
  resident_city: FULL_ADDRESS.locality,
  resident_postal_code: FULL_ADDRESS.postal_code,
  resident_street: FULL_ADDRESS.street_address,
  resident_house_number: FULL_ADDRESS.house_number,
  portrait: PORTRAIT_BYTES,
  family_name_birth: 'Gabler',
  given_name_birth: 'Erika',
  email_address: EMAIL,
  mobile_phone_number: PHONE,
  issuance_date: ISSUANCE_DATE,
  age_over_18: true,
};

const SD_JWT_VC_VARIANTS: Partial<Record<FaultId, SdJwtVcVariant>> = {
  'credential.pid-optional': { claims: OPTIONAL_SD_JWT_VC },
  'credential.pid-mandatory-utf8': { claims: { ...MANDATORY_SD_JWT_VC, ...UTF8_NAMES } },
  'credential.pid-requested-only': { claims: { family_name, given_name, birthdate } },
  'credential.birthdate-integer': { claims: { ...DEFAULT_PID_CLAIMS, birthdate: 19640812 } },
  'credential.nationalities-string': { claims: { ...MANDATORY_SD_JWT_VC, nationalities: 'DE' } },
  'credential.age-over-18-true': { claims: { ...DEFAULT_PID_CLAIMS, age_equal_or_over: { '18': true } } },
  'credential.age-over-18-false': { claims: { ...DEFAULT_PID_CLAIMS, age_equal_or_over: { '18': false } } },
  'credential.age-over-18-true-required-true': { claims: { ...DEFAULT_PID_CLAIMS, age_equal_or_over: { '18': true } } },
  'credential.age-over-18-false-required-true': { claims: { ...DEFAULT_PID_CLAIMS, age_equal_or_over: { '18': false } } },
  'credential.address-structured': {
    claims: { ...DEFAULT_PID_CLAIMS, address: ADDRESS },
    frame: { ...allDisclosable({ ...DEFAULT_PID_CLAIMS, address: ADDRESS }), address: { _sd: Object.keys(ADDRESS) } },
  },
  // The administrative expiry date (PID Rulebook): in the future, a day that does not exist, and an integer.
  'credential.expiry-date-future': { claims: { ...DEFAULT_PID_CLAIMS, date_of_expiry: '2031-08-31' } },
  'credential.expiry-date-impossible': { claims: { ...DEFAULT_PID_CLAIMS, date_of_expiry: '2031-02-30' } },
  'credential.expiry-date-integer': { claims: { ...DEFAULT_PID_CLAIMS, date_of_expiry: 20310831 } },
  'credential.private-claim': {
    claims: { ...DEFAULT_PID_CLAIMS, rp_conformance_private_claim: 'unknown' },
    frame: allDisclosable(DEFAULT_PID_CLAIMS),
  },
  // Shapes of an SD-JWT VC, awkward attribute values, and the variants for `values` constraints and claims paths into
  // an array (catalogue section 8.9).
  'credential.no-selective-disclosure': { claims: { ...DEFAULT_PID_CLAIMS }, frame: {} },
  'credential.family-name-plain': { claims: { ...DEFAULT_PID_CLAIMS }, frame: { _sd: Object.keys(DEFAULT_PID_CLAIMS).filter((name) => name !== 'family_name') } },
  'credential.uri-claim': { claims: { ...DEFAULT_PID_CLAIMS, [URI_CLAIM]: 'M-4711' } },
  'credential.picture-data-url': { claims: { ...DEFAULT_PID_CLAIMS, picture: PICTURE_DATA_URL } },
  'credential.family-name-markup': { claims: { ...DEFAULT_PID_CLAIMS, family_name: AWKWARD_VALUES.markup } },
  'credential.family-name-control-characters': { claims: { ...DEFAULT_PID_CLAIMS, family_name: AWKWARD_VALUES.controlCharacters } },
  'credential.family-name-long': { claims: { ...DEFAULT_PID_CLAIMS, family_name: AWKWARD_VALUES.long } },
  'credential.family-name-case': { claims: { ...DEFAULT_PID_CLAIMS, family_name: family_name.toUpperCase() } },
  'credential.family-name-trailing-space': { claims: { ...DEFAULT_PID_CLAIMS, family_name: `${family_name} ` } },
  'credential.age-in-years': { claims: { ...DEFAULT_PID_CLAIMS, age_in_years: AGE_IN_YEARS } },
  'credential.age-in-years-string': { claims: { ...DEFAULT_PID_CLAIMS, age_in_years: String(AGE_IN_YEARS) } },
  'credential.nationality-element': withNationalities(['DE']),
  'credential.nationality-element-withheld': withNationalities(['DE'], true),
  'credential.nationalities-elements': withNationalities(['DE', 'FR']),
  'credential.nationalities-elements-withheld': withNationalities(['DE', 'FR'], true),
};

const MDOC_VARIANTS: Partial<Record<FaultId, Record<string, unknown>>> = {
  'mdoc.pid-optional': OPTIONAL_MDOC,
  'mdoc.pid-mandatory-utf8': { ...DEFAULT_PID_MDOC_CLAIMS, ...UTF8_NAMES },
  'mdoc.pid-requested-only': {
    family_name: DEFAULT_PID_MDOC_CLAIMS.family_name,
    given_name: DEFAULT_PID_MDOC_CLAIMS.given_name,
    birth_date: DEFAULT_PID_MDOC_CLAIMS.birth_date,
  },
  'mdoc.birth-date-integer': { ...DEFAULT_PID_MDOC_CLAIMS, birth_date: 19640812 },
  'mdoc.nationality-string': { ...DEFAULT_PID_MDOC_CLAIMS, nationality: 'DE' },
  'mdoc.age-over-18-true': { ...DEFAULT_PID_MDOC_CLAIMS, age_over_18: true },
  'mdoc.age-over-18-false': { ...DEFAULT_PID_MDOC_CLAIMS, age_over_18: false },
  'mdoc.age-over-18-true-required-true': { ...DEFAULT_PID_MDOC_CLAIMS, age_over_18: true },
  'mdoc.age-over-18-false-required-true': { ...DEFAULT_PID_MDOC_CLAIMS, age_over_18: false },
  'mdoc.family-name-markup': { ...DEFAULT_PID_MDOC_CLAIMS, family_name: AWKWARD_VALUES.markup },
  'mdoc.family-name-control-characters': { ...DEFAULT_PID_MDOC_CLAIMS, family_name: AWKWARD_VALUES.controlCharacters },
  'mdoc.family-name-long': { ...DEFAULT_PID_MDOC_CLAIMS, family_name: AWKWARD_VALUES.long },
  'mdoc.family-name-case': { ...DEFAULT_PID_MDOC_CLAIMS, family_name: DEFAULT_PID_MDOC_CLAIMS.family_name.toUpperCase() },
  'mdoc.family-name-trailing-space': { ...DEFAULT_PID_MDOC_CLAIMS, family_name: `${DEFAULT_PID_MDOC_CLAIMS.family_name} ` },
  'mdoc.age-in-years': { ...DEFAULT_PID_MDOC_CLAIMS, age_in_years: AGE_IN_YEARS },
  'mdoc.age-in-years-string': { ...DEFAULT_PID_MDOC_CLAIMS, age_in_years: String(AGE_IN_YEARS) },
};

/** Whether a credential fault is an attribute variant of the PID, applied when the PID is issued. */
export const isPidVariant = (fault: FaultId | undefined): fault is FaultId =>
  fault !== undefined && (fault in SD_JWT_VC_VARIANTS || fault in MDOC_VARIANTS);

/** Issues the attribute variant `fault` of `default_credential_pid` in SD-JWT VC format, as `issuePidSdJwtVc` issues the PID. */
export async function issuePidSdJwtVcVariant(fault: FaultId, options: PidIssueOptions): Promise<IssuedSdJwtVc> {
  const variant = SD_JWT_VC_VARIANTS[fault];
  if (!variant) throw new Error(`${fault} is no attribute variant of the PID in SD-JWT VC format`);
  const issued = await issueSdJwtVc({ ...options, vct: PID_VCT, claims: variant.claims, ...(variant.frame ? { disclosureFrame: variant.frame } : {}) });
  if (!variant.withoutElementDisclosures) return issued;
  // The disclosure of an array element has two members, salt and value (RFC 9901 section 4.2.2). Without it the element
  // stays a digest in the array, which a recipient removes: the SD-JWT is the one a wallet presents that withholds it.
  const [jwt, ...disclosures] = issued.compact.split('~').filter(Boolean);
  const kept = disclosures.filter((disclosure) => base64url.decodeJson<unknown[]>(disclosure).length !== 2);
  if (kept.length === disclosures.length) throw new Error(`${fault}: the credential has no disclosure of an array element`);
  return { ...issued, compact: `${[jwt, ...kept].join('~')}~` };
}

/**
 * Issues the attribute variant `fault` of `default_credential_pid` in mdoc format, as `issuePidMdoc` issues the PID: the
 * `birth_date`, `expiry_date` and `issuance_date` given as `YYYY-MM-DD` text are encoded as `full-date`, a value of another
 * type as it is: a `Uint8Array` as a byte string.
 */
export async function issuePidMdocVariant(fault: FaultId, options: MdocIssueOptions): Promise<IssuedMdoc> {
  const claims = MDOC_VARIANTS[fault];
  if (!claims) throw new Error(`${fault} is no attribute variant of the PID in mdoc format`);
  const fullDates = new Set(['birth_date', 'expiry_date', 'issuance_date'].filter((name) => typeof claims[name] === 'string'));
  return issueMdoc({ ...options, docType: PID_DOCTYPE, namespace: PID_NAMESPACE, claims, fullDates });
}
