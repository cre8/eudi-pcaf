// The `claims` check of the reference validator (RP_WS_DM_IdentifyingData, RP_WS_DM_CredentialMetadata): the disclosed
// claims satisfy the credential query, and the PID attributes have the data types of the PID rulebook.
import { Tagged } from '@eudi-pcaf/forge';
import { fail } from './status-list';

/** A claim of a DCQL credential query: its path and, optionally, the values it may have (OpenID4VP section 6.3). */
export interface RequestedClaim {
  /** The identifier `claim_sets` names the claim by. */
  id?: string;
  path: (string | number | null)[];
  values?: (string | number | boolean)[];
}

const FULL_DATE = /^\d{4}-\d{2}-\d{2}$/;
/** A full-date that names a day of the calendar: `Date.parse` alone turns `2031-02-30` into the second of March. */
const isCalendarDay = (value: string) => {
  const time = Date.parse(`${value}T00:00:00Z`);
  return !Number.isNaN(time) && new Date(time).toISOString().slice(0, 10) === value;
};
const isFullDate = (value: unknown) => typeof value === 'string' && FULL_DATE.test(value) && isCalendarDay(value);
const isText = (value: unknown) => typeof value === 'string' && value.length > 0;
const isTextArray = (value: unknown) => Array.isArray(value) && value.length > 0 && value.every(isText);
const isUnsigned = (value: unknown) => typeof value === 'number' && Number.isInteger(value) && value >= 0;
const isObject = (value: unknown) => value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Uint8Array);

/** The PID attributes in SD-JWT VC encoding whose data type the PID rulebook fixes, with a test of that type. */
const SD_JWT_VC_PID_TYPES: Record<string, [string, (value: unknown) => boolean]> = {
  family_name: ['a string', isText],
  given_name: ['a string', isText],
  birthdate: ['a full-date string (ISO 8601-1, YYYY-MM-DD)', isFullDate],
  place_of_birth: ['an object', isObject],
  nationalities: ['an array of country codes', isTextArray],
  address: ['an object', isObject],
  age_equal_or_over: ['an object of booleans', (v) => isObject(v) && Object.values(v as object).every((b) => typeof b === 'boolean')],
  date_of_expiry: ['a full-date string (ISO 8601-1, YYYY-MM-DD)', isFullDate],
  issuing_authority: ['a string', isText],
  issuing_country: ['a string', isText],
  // The optional attributes of the PID Rulebook (catalogue section 8.10).
  personal_administrative_number: ['a string', isText],
  picture: ['a string', isText],
  birth_family_name: ['a string', isText],
  birth_given_name: ['a string', isText],
  sex: ['an unsigned integer', isUnsigned],
  email: ['a string', isText],
  phone_number: ['a string', isText],
  date_of_issuance: ['a full-date string (ISO 8601-1, YYYY-MM-DD)', isFullDate],
  document_number: ['a string', isText],
  issuing_jurisdiction: ['a string', isText],
  age_birth_year: ['an unsigned integer', isUnsigned],
};

/** A `full-date` of ISO/IEC 18013-5 (RFC 8943): tag 1004 over `YYYY-MM-DD`. */
const isCborFullDate = (value: unknown) => value instanceof Tagged && value.tag === 1004 && isFullDate(value.value);

/** The PID attributes in mdoc encoding, as raw CBOR values, whose data type the PID rulebook fixes. */
const MDOC_PID_TYPES: Record<string, [string, (value: unknown) => boolean]> = {
  family_name: ['a tstr', isText],
  given_name: ['a tstr', isText],
  birth_date: ['a full-date (tag 1004)', isCborFullDate],
  place_of_birth: ['a map', (v) => v instanceof Map],
  nationality: ['an array of country codes', isTextArray],
  expiry_date: ['a full-date (tag 1004)', isCborFullDate],
  issuing_authority: ['a tstr', isText],
  issuing_country: ['a tstr', isText],
  // The optional elements of the PID Rulebook (catalogue section 8.10).
  ...Object.fromEntries(
    ['resident_address', 'resident_country', 'resident_state', 'resident_city', 'resident_postal_code', 'resident_street', 'resident_house_number', 'personal_administrative_number', 'family_name_birth', 'given_name_birth', 'email_address', 'mobile_phone_number', 'document_number', 'issuing_jurisdiction'].map(
      (element) => [element, ['a tstr', isText] as [string, (value: unknown) => boolean]],
    ),
  ),
  portrait: ['a bstr', (v) => v instanceof Uint8Array],
  sex: ['a uint', isUnsigned],
  age_birth_year: ['a uint', isUnsigned],
};

/**
 * The value at a claims path pointer (OpenID4VP section 7.1.1), or `undefined` when the path selects nothing: a string
 * selects a member, a non-negative integer an element of an array, `null` every element of an array, and an empty
 * selection is an error, so `null` on an empty array selects nothing.
 */
export function valueAt(claims: Record<string, unknown>, path: RequestedClaim['path']): unknown {
  let value: unknown = claims;
  for (const segment of path) {
    if (segment === null) return Array.isArray(value) && value.length > 0 ? value : undefined;
    if (typeof segment === 'number') value = Array.isArray(value) ? value[segment] : undefined;
    else value = isObject(value) ? (value as Record<string, unknown>)[segment] : undefined;
    if (value === undefined) return undefined;
  }
  return value;
}

/** Why the disclosed claims do not hold a requested claim with a value its `values` allows, or `undefined` when they do. */
function claimDefect(claims: Record<string, unknown>, claim: RequestedClaim): string | undefined {
  const value = valueAt(claims, claim.path);
  const name = claim.path.map(String).join('.');
  if (value === undefined) return `the requested claim ${name} is not disclosed`;
  // Section 6.3: the type and the value match exactly; `null` selects several elements, each of which is compared.
  const selected = claim.path.at(-1) === null ? (value as unknown[]) : [value];
  if (claim.values && !selected.every((one) => claim.values?.some((allowed) => allowed === one))) {
    return `the value ${JSON.stringify(value)} of ${name} is none of the values the query allows (${claim.values.map((v) => JSON.stringify(v)).join(', ')})`;
  }
  return undefined;
}

/**
 * The claims of a credential query that the disclosed claims satisfy (OpenID4VP section 6.4.1): without `claim_sets`
 * every claim; with it, the claims of the first option, in the Verifier's order of preference, that the disclosed
 * claims satisfy. Throws the defect when a claim, or every option, is not satisfied.
 */
export function satisfiedClaims(claims: Record<string, unknown>, requested: RequestedClaim[], claimSets?: string[][]): RequestedClaim[] {
  if (!claimSets?.length) {
    for (const claim of requested) {
      const defect = claimDefect(claims, claim);
      if (defect) fail(defect);
    }
    return requested;
  }
  const defects: string[] = [];
  for (const [index, option] of claimSets.entries()) {
    const optionClaims = option.map((id) => requested.find((claim) => claim.id === id));
    const unknown = option.filter((_, i) => !optionClaims[i]);
    const defect = unknown.length ? `it names ${unknown.join(', ')}, the id of no claim` : (optionClaims as RequestedClaim[]).map((claim) => claimDefect(claims, claim)).find(Boolean);
    if (!defect) return optionClaims as RequestedClaim[];
    defects.push(`option ${index + 1} (${option.join(', ')}): ${defect}`);
  }
  return fail(`the disclosed claims satisfy no option of claim_sets; ${defects.join('; ')}`);
}

/**
 * Checks the disclosed claims against the credential query: every requested claim, or with `claimSets` every claim of
 * one of its options, is disclosed (OpenID4VP sections 6.4 and 8.6) and has one of the values its `values` member allows (section 6.3). For a PID, every disclosed attribute the
 * PID rulebook types has that type: `pidTypes` `sd-jwt-vc` checks the JSON values, `mdoc` the raw CBOR values in
 * `raw` (by namespace), so a `full-date` must carry tag 1004. Throws the first defect; returns a detail otherwise.
 */
export function checkClaims(
  claims: Record<string, unknown>,
  requested: RequestedClaim[],
  pid?: { encoding: 'sd-jwt-vc' } | { encoding: 'mdoc'; namespace: string; raw: Record<string, Record<string, unknown>> },
  claimSets?: string[][],
): string {
  const satisfied = satisfiedClaims(claims, requested, claimSets);
  if (pid?.encoding === 'sd-jwt-vc') {
    for (const [attribute, [type, test]] of Object.entries(SD_JWT_VC_PID_TYPES)) {
      if (attribute in claims && !test(claims[attribute])) fail(`the PID attribute ${attribute} is ${JSON.stringify(claims[attribute])}, not ${type}`);
    }
  }
  if (pid?.encoding === 'mdoc') {
    const elements = pid.raw[pid.namespace] ?? {};
    for (const [element, value] of Object.entries(elements)) {
      const [type, test] = MDOC_PID_TYPES[element] ?? (/^age_over_\d{2}$/.test(element) ? ['a bool', (v: unknown) => typeof v === 'boolean'] : []);
      if (test && !test(value)) fail(`the PID element ${element} is ${typeof value === 'object' ? value?.constructor?.name : JSON.stringify(value)}, not ${type}`);
    }
  }
  return `${satisfied.length} requested claim(s) disclosed${claimSets?.length ? ', an option of claim_sets' : ''}`;
}
