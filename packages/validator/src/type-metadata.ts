// SD-JWT VC Type Metadata as a Provider publishes it (issuer catalogue section 8.7; SD-JWT VC draft 28 sections 5 to 7):
// the document itself, the `extends` chain, the credential against the claim metadata of its type, and the rendering
// resources. Every check applies only where the Type Metadata is published: at an https `vct` (section 5.3.1), or at
// the URL the ICS declares for the type (a "defined retrieval method", section 5.3.3). SD-JWT VC does not require a type
// to have Type Metadata (section 2.2.2.2: "Type Metadata, which is optional and may not be available"; section 5.3.1:
// it "might be retrievable" from an https `vct`), so a type whose Type Metadata is not published is not applicable, not
// a failure.
import { createHash } from 'node:crypto';
import { base64url } from '@eudi-pcaf/forge';
import { CheckFailure, NotApplicable } from './checks';
import { fail } from './status-list';

/** The Type Metadata checks of an issued SD-JWT VC beyond `type-metadata`, in the order the validator runs them. */
export const TYPE_METADATA_CHECKS = ['type-metadata-document', 'type-metadata-extends', 'type-metadata-claims', 'type-metadata-rendering'] as const;
export type TypeMetadataCheck = (typeof TYPE_METADATA_CHECKS)[number];

/** The prefix of the detail of a Type Metadata check that does not apply (`NotApplicable`). */
export const TYPE_METADATA_NOT_PUBLISHED = 'not applicable: ';

/** What a GET of a Type Metadata document, or of a resource it references, answered. */
export interface FetchedDocument {
  status: number;
  body: Uint8Array;
  /** The `Content-Type` header of the response, where the caller has it. */
  contentType?: string;
}

export type FetchDocument = (url: string) => Promise<FetchedDocument>;

export interface TypeMetadataSource {
  fetch?: FetchDocument;
  /** The URL the ICS declares for the Type Metadata of a type that is no https URL (`ICS-02.type_metadata.<format>`). */
  declaredUrl?: string;
}

/** A hash expression of an "integrity metadata" string (W3C Subresource Integrity section 3.1), with its options. */
const SRI_HASH = /^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(?:\?[\x21-\x7E]*)?$/;

/**
 * The hash expressions of an `#integrity` value. SD-JWT VC section 6: "The value MUST be an "integrity metadata" string
 * as defined in Section 3 of [W3C.SRI]": one or more `sha256-`, `sha384-` or `sha512-` hash expressions separated by
 * white space.
 */
function integrityMetadata(value: unknown, claim: string): { algorithm: string; digest: string }[] {
  if (typeof value !== 'string') return fail(`${claim} is not a string`);
  const entries = value.trim().split(/\s+/).filter(Boolean);
  if (entries.length === 0) fail(`${claim} is empty: no hash expression`);
  return entries.map((entry) => {
    const match = SRI_HASH.exec(entry);
    if (!match) return fail(`${claim} is no integrity metadata string: ${JSON.stringify(entry)} is not sha256-, sha384- or sha512- followed by a base64 value`);
    return { algorithm: match[1], digest: match[2] };
  });
}

/** A base64 or base64url value without padding, for comparing digests whichever alphabet the issuer used. */
const unpadded = (value: string) => value.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');

/**
 * Whether `body` matches an integrity metadata string (SD-JWT VC section 6, draft 28: the digest of "the octets of the
 * retrieved document", and "the Consumer MUST use the hash expressions with the strongest hash algorithm it supports;
 * verification succeeds if the computed digest matches the digest value of any of those hash expressions").
 */
export function matchesIntegrity(integrity: { algorithm: string; digest: string }[], body: Uint8Array): boolean {
  const strongest = ['sha512', 'sha384', 'sha256'].find((algorithm) => integrity.some((e) => e.algorithm === algorithm));
  return integrity.some(({ algorithm, digest }) => algorithm === strongest && unpadded(createHash(algorithm).update(body).digest('base64')) === unpadded(digest));
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isHttps = (value: unknown): boolean => typeof value === 'string' && /^https:\/\//.test(value);

/** One Type Metadata document of the chain of a credential's type: the type itself first, then each type it extends. */
export interface TypeMetadataDocument {
  /** The type the document was retrieved for: the credential's `vct`, or the `extends` of the document before it. */
  vct: string;
  url: string;
  body: Uint8Array;
  contentType?: string;
  json: Record<string, unknown>;
  /** The document was retrieved from the URL the ICS declares, not from the `vct` URL. */
  declared: boolean;
}

/** The chain of a credential's type as far as it could be retrieved, and why it ends where it does. */
export interface TypeMetadataChain {
  documents: TypeMetadataDocument[];
  /** Problems of the chain itself, each a failure of `type-metadata-extends`. */
  problems: string[];
  /** What was not followed and why (recorded): an `extends` that is no https URL, or one that does not answer HTTP 200. */
  notes: string[];
}

/** The longest chain of types the validator follows; SD-JWT VC names no limit, and a chain that long does not end in practice. */
export const MAX_EXTENDS_DEPTH = 16;

const parseDocument = (response: FetchedDocument, url: string): Record<string, unknown> => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(response.body).toString('utf8'));
  } catch (error) {
    return fail(`the Type Metadata at ${url} is not JSON: ${(error as Error).message}`);
  }
  if (!isObject(parsed)) return fail(`the Type Metadata at ${url} is not a JSON object`);
  return parsed;
};

/**
 * Retrieves the Type Metadata of a credential's type and of every type it extends (SD-JWT VC sections 5.3 and 5.4).
 * Returns `NotApplicable` where the type's own document is not published: a `vct` that is no https URL without a
 * declared URL, or an https `vct` that does not answer HTTP 200 (section 5.3.1: "might be retrievable from that URL"). A declared
 * URL that does not serve the document fails: the Provider said it is there.
 *
 * The walk along `extends` records, as `problems`: an `extends` that is no string, an `extends#integrity` that is no
 * integrity metadata string or does not match the document retrieved, a document that names another `vct` than the
 * `extends` that led to it (section 5.3: "the vct value in the retrieved document is identical to the reference used to
 * retrieve it", which for a parent document is "the immediate child's extends property value"), a type that occurs
 * twice (section 7.4: "A type MUST NOT extend another type that extends (either directly or with steps in-between) the
 * first type"), and a chain that does not end within `MAX_EXTENDS_DEPTH` types.
 */
export async function resolveTypeMetadata(payload: Record<string, unknown>, source: TypeMetadataSource): Promise<TypeMetadataChain | NotApplicable> {
  const vct = payload.vct;
  if (typeof vct !== 'string') return fail('vct is not a string');
  const declared = !isHttps(vct);
  const url = declared ? source.declaredUrl : vct;
  if (!url) return new NotApplicable(`${TYPE_METADATA_NOT_PUBLISHED}vct ${vct} is not an https URL and the ICS declares no URL for its Type Metadata (ICS-02.type_metadata), so no Type Metadata is published for it`);
  if (!source.fetch) return fail('the harness cannot fetch Type Metadata');
  const first = await source.fetch(url).catch((error: unknown) => (error instanceof Error ? error.message : String(error)));
  if (typeof first === 'string' || first.status !== 200) {
    const why = typeof first === 'string' ? first : `HTTP ${first.status}`;
    if (declared) return fail(`the URL ${url} the ICS declares for the Type Metadata of ${vct} does not serve it (${why})`);
    return new NotApplicable(`${TYPE_METADATA_NOT_PUBLISHED}the Type Metadata is not retrievable from ${url} (${why}), which SD-JWT VC section 5.3.1 does not require`);
  }
  const chain: TypeMetadataChain = { documents: [], problems: [], notes: [] };
  const json = parseDocument(first, url);
  chain.documents.push({ vct, url, body: first.body, json, declared, ...(first.contentType !== undefined ? { contentType: first.contentType } : {}) });

  const seen = new Set<string>([vct]);
  let current = chain.documents[0];
  while ('extends' in current.json) {
    const next = current.json.extends;
    if (typeof next !== 'string' || !next) {
      chain.problems.push(`extends of ${current.vct} is ${JSON.stringify(next)}, not a URI`);
      break;
    }
    if (seen.has(next)) {
      chain.problems.push(`circular extends: ${[...chain.documents.map((d) => d.vct), next].join(' → ')}`);
      break;
    }
    if (chain.documents.length >= MAX_EXTENDS_DEPTH) {
      chain.problems.push(`the extends chain does not end within ${MAX_EXTENDS_DEPTH} types: ${chain.documents.map((d) => d.vct).join(' → ')} → ${next}`);
      break;
    }
    seen.add(next);
    let integrity: { algorithm: string; digest: string }[] | undefined;
    if (current.json['extends#integrity'] !== undefined) {
      try {
        integrity = integrityMetadata(current.json['extends#integrity'], `extends#integrity of ${current.vct}`);
      } catch (error) {
        chain.problems.push((error as Error).message);
      }
    }
    if (!isHttps(next)) {
      chain.notes.push(`${next}, which ${current.vct} extends, is not an https URL: its Type Metadata is not retrieved`);
      break;
    }
    const response = await source.fetch(next).catch((error: unknown) => (error instanceof Error ? error.message : String(error)));
    if (typeof response === 'string' || response.status !== 200) {
      chain.notes.push(`the Type Metadata of ${next}, which ${current.vct} extends, is not retrievable (${typeof response === 'string' ? response : `HTTP ${response.status}`})`);
      break;
    }
    if (integrity && !matchesIntegrity(integrity, response.body)) chain.problems.push(`extends#integrity of ${current.vct} does not match the Type Metadata at ${next}`);
    let extended: Record<string, unknown>;
    try {
      extended = parseDocument(response, next);
    } catch (error) {
      chain.problems.push((error as Error).message);
      break;
    }
    if (extended.vct !== next) chain.problems.push(`the Type Metadata at ${next} names vct ${JSON.stringify(extended.vct)}, not the type ${current.vct} extends`);
    current = { vct: next, url: next, body: response.body, json: extended, declared: false, ...(response.contentType !== undefined ? { contentType: response.contentType } : {}) };
    chain.documents.push(current);
  }
  return chain;
}

// ---------------------------------------------------------------------------------------------------------------------
// `type-metadata-document`

/** A language tag in the syntax of RFC 5646 section 2.1: subtags of letters and digits, one to eight each, joined by `-`. */
const LANGUAGE_TAG = /^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*$/;
/** SD-JWT VC section 5.6: `svg_id` "MUST consist of only alphanumeric characters and underscores and MUST NOT start with a digit". */
const SVG_ID = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** SD-JWT VC sections 5.5 and 5.6.2 (draft 28): `dir` is "one of the strings ltr, rtl, or auto". */
const DIR_VALUES = ['ltr', 'rtl', 'auto'];
/** SD-JWT VC section 5.5.1 (draft 28): the `uri` properties of the rendering methods "MUST be either HTTPS URLs or data: URIs". */
const isRenderingUri = (value: string) => /^https:\/\//i.test(value) || /^data:/i.test(value);
const SD_VALUES = ['always', 'allowed', 'never'];
const TEMPLATE_PROPERTIES: Record<string, string[]> = { orientation: ['portrait', 'landscape'], color_scheme: ['light', 'dark'], contrast: ['normal', 'high'] };

const isPathComponent = (value: unknown) => typeof value === 'string' || value === null || (typeof value === 'number' && Number.isInteger(value) && value >= 0);
const describePath = (path: unknown) => JSON.stringify(path);

/** The problems of one Type Metadata document against SD-JWT VC sections 5.2, 5.5 and 5.6. */
export function typeMetadataDocumentProblems(json: Record<string, unknown>): string[] {
  const problems: string[] = [];
  const stringIfPresent = (holder: Record<string, unknown>, name: string, where: string) => {
    if (holder[name] !== undefined && typeof holder[name] !== 'string') problems.push(`${where}${name} is not a string`);
  };
  const dirIfPresent = (holder: Record<string, unknown>, where: string) => {
    if (holder.dir !== undefined && !DIR_VALUES.includes(holder.dir as string)) problems.push(`${where}dir is ${JSON.stringify(holder.dir)}, not ${DIR_VALUES.join(', ')}`);
  };
  const renderingUri = (holder: Record<string, unknown>, where: string) => {
    if (typeof holder.uri !== 'string' || !holder.uri) problems.push(`${where}.uri is missing or not a string`);
    else if (!isRenderingUri(holder.uri)) problems.push(`${where}.uri ${holder.uri.slice(0, 80)} is neither an HTTPS URL nor a data: URI`);
  };
  if (typeof json.vct !== 'string' || !json.vct) problems.push('vct is missing or not a string');
  stringIfPresent(json, 'name', '');
  stringIfPresent(json, 'description', '');
  // `extends` and `extends#integrity` are the subject of `type-metadata-extends`.

  if (json.display !== undefined) {
    if (!Array.isArray(json.display)) problems.push('display is not an array');
    else {
      for (const [i, entry] of json.display.entries()) {
        const where = `display[${i}]`;
        if (!isObject(entry)) {
          problems.push(`${where} is not an object`);
          continue;
        }
        if (typeof entry.locale !== 'string' || !LANGUAGE_TAG.test(entry.locale)) problems.push(`${where}.locale ${JSON.stringify(entry.locale)} is not a language tag`);
        if (typeof entry.name !== 'string' || !entry.name) problems.push(`${where}.name is missing or not a string`);
        stringIfPresent(entry, 'description', `${where}.`);
        dirIfPresent(entry, `${where}.`);
        if (entry.rendering === undefined) continue;
        if (!isObject(entry.rendering)) {
          problems.push(`${where}.rendering is not an object`);
          continue;
        }
        const { simple, svg_templates: templates } = entry.rendering;
        if (simple !== undefined) {
          if (!isObject(simple)) problems.push(`${where}.rendering.simple is not an object`);
          else {
            for (const image of ['logo', 'background_image']) {
              const value = simple[image];
              if (value === undefined) continue;
              if (!isObject(value)) problems.push(`${where}.rendering.simple.${image} is not an object`);
              else {
                renderingUri(value, `${where}.rendering.simple.${image}`);
                stringIfPresent(value, 'alt_text', `${where}.rendering.simple.${image}.`);
              }
            }
            stringIfPresent(simple, 'background_color', `${where}.rendering.simple.`);
            stringIfPresent(simple, 'text_color', `${where}.rendering.simple.`);
          }
        }
        if (templates !== undefined) {
          if (!Array.isArray(templates)) problems.push(`${where}.rendering.svg_templates is not an array`);
          else {
            for (const [t, template] of templates.entries()) {
              const at = `${where}.rendering.svg_templates[${t}]`;
              if (!isObject(template)) {
                problems.push(`${at} is not an object`);
                continue;
              }
              renderingUri(template, at);
              if (template.properties === undefined) {
                if (templates.length > 1) problems.push(`${at}.properties is missing although the type has ${templates.length} SVG templates`);
                continue;
              }
              if (!isObject(template.properties)) {
                problems.push(`${at}.properties is not an object`);
                continue;
              }
              const named = Object.keys(TEMPLATE_PROPERTIES).filter((name) => template.properties !== undefined && (template.properties as Record<string, unknown>)[name] !== undefined);
              if (named.length === 0) problems.push(`${at}.properties has none of orientation, color_scheme and contrast`);
              for (const name of named) {
                const value = (template.properties as Record<string, unknown>)[name];
                if (!TEMPLATE_PROPERTIES[name].includes(value as string)) problems.push(`${at}.properties.${name} is ${JSON.stringify(value)}, not ${TEMPLATE_PROPERTIES[name].join(' or ')}`);
              }
            }
          }
        }
      }
    }
  }

  if (json.claims !== undefined) {
    if (!Array.isArray(json.claims)) problems.push('claims is not an array');
    else {
      const svgIds = new Map<string, number>();
      for (const [i, claim] of json.claims.entries()) {
        const where = `claims[${i}]`;
        if (!isObject(claim)) {
          problems.push(`${where} is not an object`);
          continue;
        }
        if (claim.path === undefined) problems.push(`${where} has no path`);
        else if (!Array.isArray(claim.path) || claim.path.length === 0 || !claim.path.every(isPathComponent)) {
          problems.push(`${where}.path ${describePath(claim.path)} is not a non-empty array of strings, null values and non-negative integers`);
        }
        if (claim.mandatory !== undefined && typeof claim.mandatory !== 'boolean') problems.push(`${where}.mandatory is ${JSON.stringify(claim.mandatory)}, not a boolean`);
        if (claim.sd !== undefined && !SD_VALUES.includes(claim.sd as string)) problems.push(`${where}.sd is ${JSON.stringify(claim.sd)}, not ${SD_VALUES.join(', ')}`);
        if (claim.svg_id !== undefined) {
          if (typeof claim.svg_id !== 'string' || !SVG_ID.test(claim.svg_id)) problems.push(`${where}.svg_id ${JSON.stringify(claim.svg_id)} is not letters, digits and underscores that do not start with a digit`);
          else svgIds.set(claim.svg_id, (svgIds.get(claim.svg_id) ?? 0) + 1);
          // Section 5.6 (draft 28): "It MUST NOT be used in a claim metadata object whose path contains a null component,
          // since such a path can select more than one value."
          if (Array.isArray(claim.path) && claim.path.includes(null)) problems.push(`${where} has an svg_id although its path ${describePath(claim.path)} contains a null component`);
        }
        if (claim.display === undefined) continue;
        if (!Array.isArray(claim.display)) {
          problems.push(`${where}.display is not an array`);
          continue;
        }
        for (const [d, entry] of claim.display.entries()) {
          if (!isObject(entry)) {
            problems.push(`${where}.display[${d}] is not an object`);
            continue;
          }
          if (typeof entry.locale !== 'string' || !LANGUAGE_TAG.test(entry.locale)) problems.push(`${where}.display[${d}].locale ${JSON.stringify(entry.locale)} is not a language tag`);
          if (typeof entry.label !== 'string' || !entry.label) problems.push(`${where}.display[${d}].label is missing or not a string`);
          stringIfPresent(entry, 'description', `${where}.display[${d}].`);
          dirIfPresent(entry, `${where}.display[${d}].`);
        }
      }
      for (const [id, count] of svgIds) if (count > 1) problems.push(`svg_id ${id} is used by ${count} claims`);
    }
  }
  return problems;
}

/**
 * `type-metadata-document` (SD-JWT VC sections 5.2, 5.3.1, 5.5 and 5.6): every Type Metadata document of the chain is as
 * the specification defines it, and one served at the URL of its type has the `application/json` content type. For a
 * document at the URL the ICS declares, another content type is recorded: section 5.3.1 is about the retrieval from the
 * URL that is the type, and section 5.3.3 says nothing of the response of another retrieval method.
 */
export function checkTypeMetadataDocument(chain: TypeMetadataChain): string {
  const problems: string[] = [];
  const notes: string[] = [];
  for (const document of chain.documents) {
    const at = chain.documents.length > 1 ? `${document.vct}: ` : '';
    // Section 5.3.1: "A successful response carries a JSON object as defined in Section 5.2 as its content, using the
    // application/json media type".
    if (document.contentType !== undefined && !/^application\/json\s*(;|$)/i.test(document.contentType.trim())) {
      if (document.declared) notes.push(`${at}the declared URL serves it as ${document.contentType || 'no content type'}, not application/json`);
      else problems.push(`${at}the content type is ${document.contentType || 'absent'}, not application/json`);
    }
    problems.push(...typeMetadataDocumentProblems(document.json).map((p) => `${at}${p}`));
  }
  if (problems.length) fail(problems.join('; '));
  const [first] = chain.documents;
  const count = (name: string) => (Array.isArray(first.json[name]) ? (first.json[name] as unknown[]).length : 0);
  return `${chain.documents.length} Type Metadata document(s) as SD-JWT VC section 5.2 defines them; ${first.vct}: ${count('display')} display and ${count('claims')} claim entries${first.contentType !== undefined ? `, ${first.contentType}` : ''}${notes.length ? `; ${notes.join('; ')} (recorded)` : ''}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// `type-metadata-extends`

interface ClaimMetadata {
  path: (string | number | null)[];
  mandatory: boolean;
  sd: string;
  svgId?: string;
  /** The type whose document set `mandatory` and `sd` as they are. */
  from: string;
}

const claimEntries = (json: Record<string, unknown>) =>
  (Array.isArray(json.claims) ? json.claims : []).filter(
    (c): c is Record<string, unknown> & { path: (string | number | null)[] } => isObject(c) && Array.isArray(c.path) && c.path.length > 0 && c.path.every(isPathComponent),
  );

/**
 * The claim metadata that applies to a credential of the type (SD-JWT VC section 5.6.5): the claims of the extended
 * types, inherited, with the properties of an extending type taking precedence for the same `path`; and where an
 * extending type breaks the limits of section 5.6.5.1 (`sd` `always` or `never` changed, `mandatory` `true` made
 * `false`).
 */
export function effectiveClaims(chain: TypeMetadataChain): { claims: ClaimMetadata[]; violations: string[] } {
  const byPath = new Map<string, ClaimMetadata>();
  const violations: string[] = [];
  // Base type first, so each extending type overrides what it inherits.
  for (const document of [...chain.documents].reverse()) {
    for (const claim of claimEntries(document.json)) {
      const key = JSON.stringify(claim.path);
      const inherited = byPath.get(key);
      const sd = SD_VALUES.includes(claim.sd as string) ? (claim.sd as string) : undefined;
      const mandatory = typeof claim.mandatory === 'boolean' ? claim.mandatory : undefined;
      if (inherited && sd !== undefined && inherited.sd !== 'allowed' && sd !== inherited.sd) {
        violations.push(`${document.vct} changes sd of ${key} from ${inherited.sd} (${inherited.from}) to ${sd}`);
      }
      if (inherited?.mandatory && mandatory === false) violations.push(`${document.vct} makes ${key} optional, which ${inherited.from} makes mandatory`);
      const svgId = typeof claim.svg_id === 'string' ? claim.svg_id : inherited?.svgId;
      byPath.set(key, {
        path: claim.path,
        mandatory: mandatory ?? inherited?.mandatory ?? false,
        sd: sd ?? inherited?.sd ?? 'allowed',
        ...(svgId !== undefined ? { svgId } : {}),
        from: sd !== undefined || mandatory !== undefined || !inherited ? document.vct : inherited.from,
      });
    }
  }
  return { claims: [...byPath.values()], violations };
}

/**
 * `type-metadata-extends` (SD-JWT VC sections 5.4, 5.6.5.1, 6 and 7.4): the chain of types ends without a cycle, each
 * document is the one its reference names and matches `extends#integrity`, and no extending type loosens `sd` or
 * `mandatory` of a type it extends.
 */
export function checkTypeMetadataExtends(chain: TypeMetadataChain): string {
  const problems = [...chain.problems, ...effectiveClaims(chain).violations];
  if (problems.length) fail(problems.join('; '));
  const notes = chain.notes.length ? `; ${chain.notes.join('; ')} (recorded)` : '';
  if (chain.documents.length === 1 && !('extends' in chain.documents[0].json)) return `${chain.documents[0].vct} extends no other type`;
  return `${chain.documents.map((d) => d.vct).join(' → ')}: ${chain.documents.length} type(s) retrieved, no cycle, every extends#integrity present matches${notes}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// `type-metadata-claims`

/** A value of the credential "as if all selectively disclosable claims were disclosed", with whether it has a Disclosure of its own. */
interface Node {
  value: unknown;
  sd: boolean;
  members?: Record<string, Node>;
  elements?: Node[];
}

/**
 * The credential's claims with every Disclosure applied, each value marked as selectively disclosable or not (RFC 9901
 * section 4.2: an object property through a digest in `_sd`, an array element through `{"...": digest}`). Run after
 * `disclosures` passed, so the Disclosures are well-formed.
 */
export function disclosedTree(payload: Record<string, unknown>, encoded: string[], hashAlgorithm = 'sha256'): Node {
  const byDigest = new Map<string, unknown[]>();
  for (const disclosure of encoded) byDigest.set(base64url.encode(createHash(hashAlgorithm).update(disclosure).digest()), base64url.decodeJson<unknown[]>(disclosure));
  const build = (value: unknown, sd: boolean): Node => {
    if (Array.isArray(value)) {
      const elements: Node[] = [];
      for (const element of value) {
        const reference = isObject(element) && Object.keys(element).length === 1 && typeof element['...'] === 'string' ? (element['...'] as string) : undefined;
        if (reference === undefined) elements.push(build(element, false));
        else if (byDigest.has(reference)) elements.push(build((byDigest.get(reference) as unknown[])[1], true));
      }
      return { value, sd, elements };
    }
    if (isObject(value)) {
      const members: Record<string, Node> = {};
      for (const [key, member] of Object.entries(value)) if (key !== '_sd') members[key] = build(member, false);
      for (const digest of Array.isArray(value._sd) ? value._sd : []) {
        const disclosure = typeof digest === 'string' ? byDigest.get(digest) : undefined;
        if (disclosure && disclosure.length === 3 && typeof disclosure[1] === 'string') members[disclosure[1]] = build(disclosure[2], true);
      }
      return { value, sd, members };
    }
    return { value, sd };
  };
  const { _sd_alg: _alg, ...rest } = payload;
  return build(rest, false);
}

/**
 * SD-JWT VC section 5.6.1.2, "Processing of path": the elements a `path` selects, an empty selection where the claim is
 * absent ("If the set of elements currently selected is empty, the result of processing is the empty set"), or the error
 * of a component that does not fit the credential (a key of a value that is no object, an index or `null` of a value
 * that is no array). `removed` says that a key or an index was missing in an element of the selection, which for a
 * mandatory claim "means that a mandatory claim is absent"; "A null component applied to an empty array selects nothing
 * without violating this requirement".
 */
export function selectPath(root: Node, path: (string | number | null)[]): { selected: Node[]; removed: boolean; error?: string } {
  let selected: Node[] = [root];
  let removed = false;
  for (const [i, component] of path.entries()) {
    const next: Node[] = [];
    for (const node of selected) {
      if (typeof component === 'string') {
        if (!node.members) return { selected: [], removed, error: `component ${i + 1} (${JSON.stringify(component)}) selects a key of a value that is not an object` };
        if (Object.hasOwn(node.members, component)) next.push(node.members[component]);
        else removed = true;
      } else {
        if (!node.elements) return { selected: [], removed, error: `component ${i + 1} (${JSON.stringify(component)}) selects ${component === null ? 'the elements' : 'an index'} of a value that is not an array` };
        if (component === null) next.push(...node.elements);
        else if (component < node.elements.length) next.push(node.elements[component]);
        else removed = true;
      }
    }
    selected = next;
    if (selected.length === 0) break;
  }
  return { selected, removed };
}

/**
 * `type-metadata-claims` (SD-JWT VC draft 28, sections 5.6, 5.6.1.2, 5.6.3 and 5.6.4): the credential follows the claim
 * metadata of its type and of the types it extends. Every `path` fits the credential; a claim with `mandatory` `true`
 * is present, that is, no object the path traverses lacks its key and no array its index (section 5.6.1.2; an empty
 * array under a `null` component is not a missing claim); one with `sd` `always` has a Disclosure of its own wherever
 * it occurs, one with `sd` `never` has none (section 5.6: "it is not selectively disclosable solely because one of its
 * ancestors is").
 */
export function checkTypeMetadataClaims(chain: TypeMetadataChain, payload: Record<string, unknown>, disclosures: string[]): string | NotApplicable {
  const { claims } = effectiveClaims(chain);
  if (claims.length === 0) return new NotApplicable(`${TYPE_METADATA_NOT_PUBLISHED}the Type Metadata of ${chain.documents.map((d) => d.vct).join(' → ')} has no claims`);
  const tree = disclosedTree(payload, disclosures);
  const problems: string[] = [];
  let present = 0;
  for (const claim of claims) {
    const name = describePath(claim.path);
    const { selected, removed, error } = selectPath(tree, claim.path);
    if (error) {
      problems.push(`path ${name} does not fit the credential: ${error}`);
      continue;
    }
    if (claim.mandatory && removed) problems.push(`${name} is mandatory (${claim.from}) and absent from the credential${selected.length ? ' in part: an element the path traverses lacks its key or index' : ''}`);
    if (selected.length === 0) continue;
    present += 1;
    if (claim.sd === 'always' && selected.some((node) => !node.sd)) problems.push(`${name} has sd always (${claim.from}) and is not selectively disclosable`);
    if (claim.sd === 'never' && selected.some((node) => node.sd)) problems.push(`${name} has sd never (${claim.from}) and is selectively disclosable`);
  }
  if (problems.length) fail(problems.join('; '));
  const of = (filter: (c: ClaimMetadata) => boolean) => claims.filter(filter).length;
  return `${claims.length} claim(s) of the Type Metadata, ${present} present in the credential: ${of((c) => c.mandatory)} mandatory all present, ${of((c) => c.sd === 'always')} with sd always each in a Disclosure, ${of((c) => c.sd === 'never')} with sd never in none`;
}

// ---------------------------------------------------------------------------------------------------------------------
// `type-metadata-rendering`

interface RenderingResource {
  where: string;
  uri: unknown;
  integrity: unknown;
  svg: boolean;
}

/** The logo, background image and SVG templates every document of the chain names (SD-JWT VC section 5.5.1). */
function renderingResources(chain: TypeMetadataChain): RenderingResource[] {
  const resources: RenderingResource[] = [];
  for (const document of chain.documents) {
    const at = chain.documents.length > 1 ? `${document.vct}: ` : '';
    for (const [i, entry] of (Array.isArray(document.json.display) ? document.json.display : []).entries()) {
      const rendering = isObject(entry) && isObject(entry.rendering) ? entry.rendering : undefined;
      if (!rendering) continue;
      if (isObject(rendering.simple)) {
        for (const image of ['logo', 'background_image']) {
          const value = rendering.simple[image];
          if (isObject(value)) resources.push({ where: `${at}display[${i}].rendering.simple.${image}`, uri: value.uri, integrity: value['uri#integrity'], svg: false });
        }
      }
      for (const [t, template] of (Array.isArray(rendering.svg_templates) ? rendering.svg_templates : []).entries()) {
        if (isObject(template)) resources.push({ where: `${at}display[${i}].rendering.svg_templates[${t}]`, uri: template.uri, integrity: template['uri#integrity'], svg: true });
      }
    }
  }
  return resources;
}

/** The bytes of a `data:` URL (RFC 2397), or undefined when it is none. */
function dataUrlBytes(uri: string): Uint8Array | undefined {
  const match = /^data:([^,]*),(.*)$/s.exec(uri);
  if (!match) return undefined;
  return /;base64$/i.test(match[1]) ? new Uint8Array(Buffer.from(match[2], 'base64')) : new TextEncoder().encode(decodeURIComponent(match[2]));
}

/**
 * The problems of the placeholders of an SVG template (SD-JWT VC section 5.5.1.2.2): `{{svg_id}}` "where svg_id is an
 * identifier defined in the claim metadata", and "Placeholders MUST only be used in the text content of the SVG template
 * and MUST NOT be used in any other part of the SVG template, e.g., in attributes or comments".
 */
export function svgTemplateProblems(svg: string, svgIds: Set<string>, undefinedAsNote?: string[]): string[] {
  const problems: string[] = [];
  const placeholder = /\{\{\s*([^{}]*?)\s*\}\}/g;
  const outside = svg.replace(/<!--[\s\S]*?-->/g, (comment) => {
    if (placeholder.test(comment)) problems.push('a placeholder in a comment');
    placeholder.lastIndex = 0;
    return '';
  });
  const text = outside.replace(/<[^<>]*>/g, (tag) => {
    if (placeholder.test(tag)) problems.push(`a placeholder in the tag ${tag.slice(0, 60)}`);
    placeholder.lastIndex = 0;
    return '';
  });
  const undefinedIds = new Set<string>();
  for (const match of text.matchAll(placeholder)) if (!svgIds.has(match[1])) undefinedIds.add(match[1]);
  // Where the claim metadata is not known completely (`undefinedAsNote`), a placeholder without an `svg_id` is noted.
  if (undefinedIds.size) (undefinedAsNote ?? problems).push(`placeholder(s) ${[...undefinedIds].map((id) => `{{${id}}}`).join(', ')} name no svg_id of the claim metadata`);
  return problems;
}

/**
 * `type-metadata-rendering` (SD-JWT VC sections 5.5.1 and 6): every `uri#integrity` of a logo, background image or SVG
 * template is an integrity metadata string and matches what its `uri` serves, and the placeholders of every SVG template
 * retrieved name an `svg_id` of the claim metadata and stand in text content only. A resource that cannot be retrieved
 * is recorded: the specification has the Consumer verify what it retrieves.
 */
export async function checkTypeMetadataRendering(chain: TypeMetadataChain, fetch: FetchDocument | undefined): Promise<string | NotApplicable> {
  const resources = renderingResources(chain);
  if (resources.length === 0) return new NotApplicable(`${TYPE_METADATA_NOT_PUBLISHED}the Type Metadata of ${chain.documents.map((d) => d.vct).join(' → ')} names no logo, background image or SVG template`);
  const svgIds = new Set(effectiveClaims(chain).claims.flatMap((c) => (c.svgId ? [c.svgId] : [])));
  // The `svg_id` values are known completely only where every type of the chain was retrieved and its `claims` is an
  // array (`type-metadata-extends` and `type-metadata-document` name what is wrong otherwise).
  const complete = chain.notes.length === 0 && chain.problems.length === 0 && chain.documents.every((d) => d.json.claims === undefined || Array.isArray(d.json.claims));
  const problems: string[] = [];
  const notes: string[] = [];
  let matched = 0;
  let templates = 0;
  for (const resource of resources) {
    let integrity: { algorithm: string; digest: string }[] | undefined;
    if (resource.integrity !== undefined) {
      try {
        integrity = integrityMetadata(resource.integrity, `${resource.where} uri#integrity`);
      } catch (error) {
        if (!(error instanceof CheckFailure)) throw error;
        problems.push(error.message);
        continue;
      }
    }
    if (typeof resource.uri !== 'string' || !resource.uri) continue; // `type-metadata-document` names a missing uri
    let body = dataUrlBytes(resource.uri);
    if (!body) {
      if (!isHttps(resource.uri)) {
        // `type-metadata-document` fails such a `uri` (section 5.5.1); here it is only not retrieved.
        notes.push(`${resource.where}: ${resource.uri.slice(0, 80)} is neither an https nor a data URL and is not retrieved`);
        continue;
      }
      if (!fetch) return fail('the harness cannot fetch the rendering resources');
      const response = await fetch(resource.uri).catch((error: unknown) => (error instanceof Error ? error.message : String(error)));
      if (typeof response === 'string' || response.status !== 200) {
        notes.push(`${resource.where}: ${resource.uri} is not retrievable (${typeof response === 'string' ? response : `HTTP ${response.status}`})`);
        continue;
      }
      body = response.body;
    }
    if (integrity) {
      if (matchesIntegrity(integrity, body)) matched += 1;
      else problems.push(`${resource.where}: uri#integrity does not match what ${resource.uri.slice(0, 80)} serves`);
    }
    if (resource.svg) {
      templates += 1;
      const unknown: string[] = [];
      problems.push(...svgTemplateProblems(Buffer.from(body).toString('utf8'), svgIds, complete ? undefined : unknown).map((p) => `${resource.where}: ${p}`));
      notes.push(...unknown.map((p) => `${resource.where}: ${p}, of a chain whose claim metadata is not known completely`));
    }
  }
  if (problems.length) fail(problems.join('; '));
  return `${resources.length} rendering resource(s): ${matched} uri#integrity value(s) match, ${templates} SVG template(s) whose placeholders stand in text content${complete ? ' and name an svg_id of the claim metadata' : ''}${notes.length ? `; ${notes.join('; ')} (recorded)` : ''}`;
}
