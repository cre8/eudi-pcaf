// Combined presentations (RP_WS_UC_Presentation): the credentials of a step, each for its own credential query, and the
// `vp_token` that carries their presentations, valid or with one `vp-token` fault. The Conformance Wallet and the
// self-validation build the `vp_token` with the same function, so the self-validated `vp_token` is the one the Relying
// Party receives.
import { type DcqlQuery, type FaultId, faultInfo, type PresentationAction } from '@eudi-pcaf/core';
import { type CborMap, decodeCbor, decodeEmbedded, encodeCbor, type Tagged } from './cbor';
import { base64url } from './crypto';
import { encodeDeviceResponse, PID_NAMESPACE, requestedElements } from './mdoc';
import type { HeldCredential, RequestedClaims } from './presentation';
import { type ForgedCredential, forgePresentation, type StepForgeContext } from './step';

export type CredentialQuery = DcqlQuery['credentials'][number];

/** The key of the extra `vp_token` entry of `vp-token.unknown-id`: the `id` of no credential query. */
export const UNKNOWN_QUERY_ID = 'x';

/**
 * The credential query a held credential answers: the one it names (`HeldCredential.query`), or the first of its format.
 */
export function credentialQueryOf(query: DcqlQuery, held: Pick<HeldCredential, 'format' | 'query'>): CredentialQuery {
  const found = held.query ? query.credentials.find((c) => c.id === held.query) : query.credentials.find((c) => c.format === held.format);
  if (!found) throw new Error(held.query ? `the request has no credential query ${held.query}` : `the request asks for no credential in ${held.format} format`);
  if (found.format !== held.format) throw new Error(`the credential query ${found.id} asks for ${found.format}, not ${held.format}`);
  return found;
}

/**
 * The claims of a credential query a Wallet returns from a credential that holds `available` (OpenID4VP 1.0 section
 * 6.4.1): every claim without `claim_sets`; with it, the claims of the first option, in the Verifier's order of
 * preference, that the credential can satisfy. Without `available`, or when it satisfies no option, the first option.
 */
export function selectedClaimsOf(credentialQuery: CredentialQuery, available?: RequestedClaims): NonNullable<CredentialQuery['claims']> {
  const claims = credentialQuery.claims ?? [];
  if (!credentialQuery.claim_sets?.length) return claims;
  const has = (claim: (typeof claims)[number]) =>
    !available ||
    (credentialQuery.format === 'mso_mdoc'
      ? (available.elements[String(claim.path[0])] ?? []).includes(String(claim.path[1]))
      : available.disclose.includes(String(claim.path[0])));
  const options = credentialQuery.claim_sets.map((option) => option.map((id) => claims.find((claim) => claim.id === id)));
  const defined = options.filter((option): option is typeof claims => option.every(Boolean));
  return defined.find((option) => option.every(has)) ?? defined[0] ?? claims;
}

/**
 * What a credential query asks for: the top-level claims of an SD-JWT VC to disclose, the elements of an mdoc. With
 * `claim_sets`, the claims of the option `selectedClaimsOf` selects for a credential that holds `available`.
 */
export function requestedClaimsOf(credentialQuery: CredentialQuery, available?: RequestedClaims): RequestedClaims {
  const claims = selectedClaimsOf(credentialQuery, available);
  return {
    disclose: [...new Set(claims.map((claim) => String(claim.path[0])))],
    elements: requestedElements(claims),
    paths: claims.map((claim) => claim.path),
  };
}

/** What the credential query of the other format asks for, for the `vp-token.other-format-…` faults: the claims of `default_query_pid`. */
const OTHER_FORMAT_CLAIMS: Record<HeldCredential['format'], RequestedClaims> = {
  'dc+sd-jwt': { disclose: ['family_name', 'given_name', 'birthdate'], elements: {} },
  mso_mdoc: { disclose: [], elements: { [PID_NAMESPACE]: ['family_name', 'given_name', 'birth_date'] } },
};

const isOtherFormatFault = (fault: FaultId | undefined) => fault === 'vp-token.other-format-mdoc' || fault === 'vp-token.other-format-sd-jwt';

/** Every claim a held credential can disclose: the names of its disclosures, or every element of every namespace. */
export function allClaimsOf(held: HeldCredential): RequestedClaims {
  if (held.format === 'mso_mdoc') {
    const issuerSigned = decodeCbor<CborMap>(held.value);
    const elements: Record<string, string[]> = {};
    for (const [namespace, items] of (issuerSigned.get('nameSpaces') as Map<string, Tagged[]>) ?? new Map()) {
      elements[namespace] = items.map((item) => String(decodeEmbedded<CborMap>(item).get('elementIdentifier')));
    }
    return { disclose: [], elements };
  }
  const names = held.value
    .split('~')
    .slice(1)
    .filter(Boolean)
    .map((disclosure) => {
      try {
        const elements = base64url.decodeJson<unknown[]>(disclosure);
        return elements.length === 3 ? String(elements[1]) : undefined;
      } catch {
        return undefined;
      }
    })
    .filter((name): name is string => Boolean(name));
  return { disclose: [...new Set(names)], elements: {} };
}

/**
 * One DeviceResponse with the documents of several DeviceResponses (`vp-token.combined-device-response`, against HAIP
 * 1.0 section 5.3.1). Each document keeps its own device signature, which covers its docType and the SessionTranscript,
 * not the DeviceResponse around it, so every document stays valid.
 */
export function mergeDeviceResponses(entries: string[]): string {
  const responses = entries.map((entry) => decodeCbor<CborMap>(base64url.decode(entry)));
  const documents = responses.flatMap((response) => (response.get('documents') as unknown[]) ?? []);
  return encodeDeviceResponse(encodeCbor(new Map<string, unknown>([['version', '1.0'], ['documents', documents], ['status', 0]])));
}

/** Builds the presentation of a held credential for what is requested; `primary` marks the step's own credential. */
export type PresentCredential = (held: HeldCredential, requested: RequestedClaims, primary: boolean) => Promise<string>;

export interface BuiltVpToken {
  /** An entry is an array of presentations, unless a `vp-token.entry-…` fault gave it another shape. */
  vpToken: Record<string, unknown>;
  /** The presentation of the step's own credential (the first held credential), for evidence and replay. */
  presentation: string;
}

/**
 * Builds the `vp_token` for a request: one entry per held credential, under the `id` of the credential query it
 * answers, each with one presentation of what that query requests; then applies `fault`, a fault at the point
 * `vp-token`, to the entry of the first held credential.
 */
export async function buildVpToken(query: DcqlQuery, held: HeldCredential[], present: PresentCredential, fault?: FaultId): Promise<BuiltVpToken> {
  if (fault && faultInfo(fault).point !== 'vp-token') throw new Error(`fault ${fault} does not apply to the vp_token`);
  const [first] = held;
  if (!first) throw new Error('no credential to present');
  const vpToken: Record<string, unknown> = {};
  const ids: string[] = [];
  let presentation = '';
  for (const [index, credential] of held.entries()) {
    // A presentation in the other format than its credential query asks for: the first credential query, whatever its format.
    const otherFormat = index === 0 && isOtherFormatFault(fault);
    const credentialQuery = otherFormat ? query.credentials[0] : credentialQueryOf(query, credential);
    if (!credentialQuery) throw new Error('the request has no credential query');
    if (otherFormat && credentialQuery.format === credential.format) throw new Error(`fault ${fault} needs a credential query that asks for another format than ${credential.format}`);
    const earlier = vpToken[credentialQuery.id] as string[] | undefined;
    // Several credentials answer one credential query only when it sets `multiple` (OpenID4VP 1.0 section 6.1).
    if (earlier && !credentialQuery.multiple) throw new Error(`two credentials answer the credential query ${credentialQuery.id}`);
    const requested = otherFormat ? OTHER_FORMAT_CLAIMS[credential.format] : requestedClaimsOf(credentialQuery, credentialQuery.claim_sets ? allClaimsOf(credential) : undefined);
    const entry = await present(credential, requested, index === 0);
    if (index === 0) presentation = entry;
    if (earlier) earlier.push(entry);
    else {
      vpToken[credentialQuery.id] = [entry];
      ids.push(credentialQuery.id);
    }
  }
  const firstId = ids[0] as string;
  switch (fault) {
    case undefined:
    case 'vp-token.other-format-mdoc':
    case 'vp-token.other-format-sd-jwt':
      break;
    // The entry of the first credential query in another JSON shape (OpenID4VP 1.0 section 8.1).
    case 'vp-token.entry-string':
      vpToken[firstId] = presentation;
      break;
    case 'vp-token.entry-empty':
      vpToken[firstId] = [];
      break;
    case 'vp-token.entry-object':
      vpToken[firstId] = [{ presentation }];
      break;
    case 'vp-token.entry-missing':
      if (ids.length < 2) throw new Error('vp-token.entry-missing needs a second credential, or the vp_token would be empty');
      delete vpToken[firstId];
      break;
    case 'vp-token.unknown-id':
      if (query.credentials.some((c) => c.id === UNKNOWN_QUERY_ID)) throw new Error(`the request has a credential query ${UNKNOWN_QUERY_ID}`);
      vpToken[UNKNOWN_QUERY_ID] = [await present(first, allClaimsOf(first), false)];
      break;
    case 'vp-token.two-presentations': {
      if (credentialQueryOf(query, first).multiple) throw new Error('vp-token.two-presentations needs a credential query without multiple');
      (vpToken[firstId] as string[]).push(await present(first, requestedClaimsOf(credentialQueryOf(query, first)), false));
      break;
    }
    case 'vp-token.combined-device-response': {
      if (held.some((c) => c.format !== 'mso_mdoc') || ids.length < 2) throw new Error('vp-token.combined-device-response needs two mdocs');
      const merged = mergeDeviceResponses(ids.map((id) => (vpToken[id] as string[])[0] as string));
      for (const id of ids) vpToken[id] = [merged];
      break;
    }
    default:
      throw new Error(`fault ${fault} is not implemented for the vp_token`);
  }
  return { vpToken, presentation };
}

/** A credential of a step with the credential query it answers (left out for the step's own credential without `answers`). */
export interface ForgedStepCredential {
  answers?: string;
  forged: ForgedCredential;
}

/**
 * Forges every credential of a presentation step: the step's own credential (with its status list or identifier list
 * and its fault), then each credential presented alongside it (UC_Presentation), with its own status list.
 */
export async function forgePresentations(action: PresentationAction, ctx: StepForgeContext): Promise<ForgedStepCredential[]> {
  const forged: ForgedStepCredential[] = [{ ...(action.answers ? { answers: action.answers } : {}), forged: await forgePresentation(action, ctx) }];
  for (const other of action.alongside ?? []) {
    const otherAction: PresentationAction = {
      kind: 'presentation',
      query: action.query,
      credential: other.credential,
      statusList: other.statusList,
      identifierList: null,
      response: { faults: [] },
    };
    forged.push({ answers: other.answers, forged: await forgePresentation(otherAction, ctx) });
  }
  return forged;
}

/** The credential the Conformance Wallet holds for a forged credential. */
export function heldCredentialOf(credential: ForgedStepCredential): HeldCredential {
  const { forged, answers } = credential;
  return forged.format === 'mso_mdoc'
    ? { format: 'mso_mdoc', value: forged.credential as Uint8Array, ...(forged.documentDocType ? { docType: forged.documentDocType } : {}), ...(answers ? { query: answers } : {}) }
    : { format: 'dc+sd-jwt', value: forged.credential as string, ...(answers ? { query: answers } : {}) };
}
