// The attributes the operator reads off the Relying Party. The harness compares them with the issued values including
// their type, which a screen does not show, so each row has a type: a suggestion the operator can change.
import type { DcqlQuery } from '@eudi-pcaf/core';

export const ATTRIBUTE_TYPES = ['text', 'number', 'yes/no', 'json'] as const;
export type AttributeType = (typeof ATTRIBUTE_TYPES)[number];

export interface EnteredAttribute {
  /** The claim path joined with `.`, as in `RelyingPartyResult.releasedAttributes`. */
  name: string;
  type: AttributeType;
  value: string;
}

/** One row per claim the query requests. The rows never hold the issued values: the operator reports what is shown. */
export function attributeRows(query: DcqlQuery): { name: string; type: AttributeType }[] {
  const rows = new Map<string, AttributeType>();
  for (const { path, values } of query.credentials.flatMap((c) => c.claims ?? [])) {
    const name = path.filter((segment) => segment !== null).join('.');
    rows.set(name, typeOf(path, values?.[0]));
  }
  return [...rows].map(([name, type]) => ({ name, type }));
}

function typeOf(path: (string | number | null)[], value: unknown): AttributeType {
  if (typeof value === 'number') return 'number';
  if (typeof value === 'boolean') return 'yes/no';
  if (path.includes(null)) return 'json';
  const last = String(path.at(-1));
  if (/^(age_over_\d+|\d+)$/.test(last) && typeof path.at(-1) === 'string') return 'yes/no';
  if (/^(age_in_years|age_birth_year|sex)$/.test(last)) return 'number';
  if (/^(place_of_birth|birth_place|nationality|nationalities|address)$/.test(last)) return 'json';
  return 'text';
}

/** The entered attributes as the harness reads them; a row left empty was not shown. Throws on a value not of its type. */
export function releasedAttributesOf(entered: EnteredAttribute[]): Record<string, unknown> {
  const released: Record<string, unknown> = {};
  for (const { name: rawName, type, value: rawValue } of entered) {
    const name = String(rawName ?? '').trim();
    const value = String(rawValue ?? '').trim();
    if (!value) continue;
    if (!name) throw new Error(`Name the attribute with the value "${value}".`);
    if (name in released) throw new Error(`${name} is entered twice.`);
    released[name] = parse(name, type, value);
  }
  return released;
}

function parse(name: string, type: AttributeType, value: string): unknown {
  switch (type) {
    case 'number':
      if (!Number.isFinite(Number(value))) throw new Error(`${name}: "${value}" is not a number.`);
      return Number(value);
    case 'yes/no':
      if (/^(yes|true)$/i.test(value)) return true;
      if (/^(no|false)$/i.test(value)) return false;
      throw new Error(`${name}: enter yes or no.`);
    case 'json':
      try {
        return JSON.parse(value);
      } catch {
        throw new Error(`${name}: not valid JSON, for example ["DE"] or {"locality": "Berlin"}.`);
      }
    default:
      return value;
  }
}
