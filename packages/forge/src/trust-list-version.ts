// A new version of a trust list that a step publishes (RP_WS_SM_TrustMechanisms_007, _008 and RP_Inf_SM_TrustMechanisms):
// a LoTE (`TL-PID`, `TL-PUB`), the Trusted List `TL-QEAA`, or the list of trusted lists that points to it, with the
// changes of the step and at most one trust-list fault. The harness and the self-validation build it with the same
// function. Issue 26: the issuer suite publishes versions of the Wallet Provider LoTE `TL-WP` the same way
// (PP_Inf_SM_TrustMechanisms), sealed by its own scheme operator.
import { createHmac, randomUUID } from 'node:crypto';
import { type FaultId, faultInfo, type IssuerTrustListAction, type TrustListAction } from '@eudi-pcaf/core';
import { LOTE_TYPES } from '@owf/eudi-lote';
import { base64url } from './crypto';
import { hmacKeyOf } from './faults';
import { flipBitInSegment } from './jose';
import { buildLoteDocument, defaultEntitiesOf, sealLote } from './lote';
import { type CertifiedKey, createSchemeOperatorLookalike, createTrustedListSigner, type LoteListId, type TestPki, type TrustedListId } from './pki';
import {
  buildTrustedListXml,
  type QeaaServiceChange,
  signTrustedList,
  TRUSTED_LIST_MEDIA_TYPE,
  type TrustedListBuildOptions,
  trustedListEntitiesOf,
  type TrustedListPointer,
} from './trusted-list';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const MONTH_MS = 30 * DAY_MS;

export interface TrustListVersionContext {
  pki: TestPki;
  /** The entities of the version, after the step's removals and additions. */
  entities: string[];
  /** The sequence number of the version, unless it rolls back. */
  sequenceNumber: number;
  /** The sequence number of the version the Relying Party retrieved before, for a rollback. */
  previousSequenceNumber: number;
  /** Where a LoTE is published, or where the LOTL and `TL-QEAA` are. */
  location?: string;
  locations?: Record<TrustedListId, string>;
  /** The grace period `G` of the Relying Party (ICS RP.T.2), milliseconds. */
  graceMs: number;
  now?: Date;
}

export interface TrustListVersion {
  body: string;
  contentType: string;
  sequenceNumber: number;
  /**
   * A version of the `LOTL`: the version of `TL-QEAA` published with it, signed with the certificate its pointer names.
   */
  companion?: { list: 'TL-QEAA'; body: string; contentType: string; sequenceNumber: number };
}

/**
 * The entities of `default_trust_configuration_rp` on a list a step can publish: those of the LoTE, or the QTSPs of
 * `TL-QEAA`, which are also the entities of a version of the LOTL (they are on the `TL-QEAA` published with it).
 */
export function defaultEntitiesOfList(pki: TestPki, list: 'TL-PID' | 'TL-PUB' | 'TL-QEAA' | 'LOTL'): string[] {
  return list === 'TL-QEAA' || list === 'LOTL' ? trustedListEntitiesOf(pki) : defaultEntitiesOf(pki, list);
}

/** The name of a trust-list fault without its format prefix: `rollback` for `trust-list.rollback` and `trusted-list.rollback`. */
const nameOf = (fault: FaultId | undefined) => fault?.replace(/^(trust-list|trusted-list)\./, '');

/** Whether a trust-list fault publishes a version with a sequence number below that of the version in use. */
export const isRollback = (fault: FaultId | undefined) => nameOf(fault) === 'rollback';

/**
 * `ListIssueDateTime`, `NextUpdate` and the sequence number of a version: those of a valid version, or the ones a
 * freshness fault names.
 */
function versionTimes(fault: FaultId | undefined, ctx: TrustListVersionContext, now: Date) {
  const name = nameOf(fault);
  const sequenceNumber = name === 'rollback' ? ctx.previousSequenceNumber - 1 : ctx.sequenceNumber;
  if (sequenceNumber < 1) throw new Error('a rollback needs a version with a sequence number above 1 before it');
  const staleBy = name === 'stale-within-grace' ? ctx.graceMs / 2 : name === 'stale-after-grace' ? ctx.graceMs + HOUR_MS : undefined;
  if (staleBy !== undefined) {
    const nextUpdate = new Date(now.getTime() - staleBy);
    return { sequenceNumber, issued: new Date(nextUpdate.getTime() - MONTH_MS), nextUpdate };
  }
  if (name === 'rollback') return { sequenceNumber, issued: new Date(now.getTime() - DAY_MS) };
  if (name === 'issued-in-future') return { sequenceNumber, issued: new Date(now.getTime() + DAY_MS) };
  if (name === 'no-next-update') return { sequenceNumber, nextUpdate: null };
  return { sequenceNumber };
}

/** How a version of `TL-QEAA` lists the services of the QTSPs a step names. */
function serviceChangesOf(action: TrustListAction | IssuerTrustListAction): Record<string, QeaaServiceChange> {
  const changes: Record<string, QeaaServiceChange> = {};
  const set = (entities: string[] | undefined, change: QeaaServiceChange) => {
    for (const entity of entities ?? []) changes[entity] = change;
  };
  if ('grantQualified' in action) set(action.grantQualified, 'granted');
  if ('grantOtherType' in action) set(action.grantOtherType, 'other-type');
  if ('grantFromFuture' in action) set(action.grantFromFuture, 'from-future');
  if ('withdrawQualified' in action) set(action.withdrawQualified, 'withdrawn-now');
  return changes;
}

const SIGNATURE_ELEMENT = /<(?:\w+:)?Signature[\s>][\s\S]*<\/(?:\w+:)?Signature>/;
const SIGNATURE_VALUE = /(<(?:\w+:)?SignatureValue[^>]*>)([^<]+)(<\/)/;

/** A signed list with one bit of its `ds:SignatureValue` flipped. */
function withFlippedSignatureValue(xml: string): string {
  if (!SIGNATURE_VALUE.test(xml)) throw new Error('the list has no ds:SignatureValue to change');
  return xml.replace(SIGNATURE_VALUE, (_m, open: string, value: string, close: string) => {
    const bytes = Buffer.from(value.replace(/\s+/g, ''), 'base64');
    bytes[Math.floor(bytes.length / 2)] ^= 0x01;
    return `${open}${bytes.toString('base64')}${close}`;
  });
}

/**
 * A list in ETSI TS 119 612 format with a trust-list fault: `changed` is the version of the step, `unchanged` the same
 * version without the step's change (`trusted-list.digest-mismatch` carries its signature).
 */
async function signedTrustedList(
  fault: FaultId | undefined,
  changed: TrustedListBuildOptions,
  unchanged: TrustedListBuildOptions,
  signer: CertifiedKey,
  now: Date,
): Promise<string> {
  switch (fault) {
    case 'trusted-list.unsigned':
      return buildTrustedListXml(changed);
    case 'trusted-list.signature-bitflip':
      return withFlippedSignatureValue(await signTrustedList(buildTrustedListXml(changed), signer, now));
    case 'trusted-list.digest-mismatch': {
      // The signature of the version without the change, placed in the version with it: the same `Id`, sequence number
      // and times, so the content is the only thing the signature does not cover.
      const id = `tsl-${randomUUID()}`;
      const signature = SIGNATURE_ELEMENT.exec(await signTrustedList(buildTrustedListXml({ ...unchanged, id }), signer, now))?.[0];
      if (!signature) throw new Error('the signed list has no ds:Signature');
      const xml = buildTrustedListXml({ ...changed, id });
      const end = xml.lastIndexOf('</TrustServiceStatusList>');
      return `${xml.slice(0, end)}${signature}${xml.slice(end)}`;
    }
    case 'trusted-list.reference-partial': {
      const schemeInformationId = `si-${randomUUID()}`;
      return signTrustedList(buildTrustedListXml({ ...changed, schemeInformationId }), signer, now, { reference: schemeInformationId });
    }
    default:
      return signTrustedList(buildTrustedListXml(changed), signer, now);
  }
}

/** Builds the version of a list in ETSI TS 119 612 format a trust-list step publishes: `TL-QEAA`, or the LOTL with its `TL-QEAA`. */
async function buildTrustedListVersion(action: TrustListAction, fault: FaultId | undefined, ctx: TrustListVersionContext, now: Date): Promise<TrustListVersion> {
  if (!ctx.locations) throw new Error(`${action.list} needs the locations of the LOTL and TL-QEAA`);
  const { pki, locations } = ctx;
  const times = versionTimes(fault, ctx, now);
  const services = serviceChangesOf(action);
  const lotlPointer: TrustedListPointer = { list: 'LOTL', location: locations.LOTL, signers: [pki.trustedListOperators.LOTL] };
  const qeaa = (changes: Record<string, QeaaServiceChange>, entities: string[]): TrustedListBuildOptions => ({
    list: 'TL-QEAA',
    pki,
    location: locations['TL-QEAA'],
    pointers: [lotlPointer],
    entities,
    services: changes,
    now,
  });
  if (action.list === 'TL-QEAA') {
    const operator =
      fault === 'trusted-list.signer-ca-x'
        ? pki.entities['CA-X'].signers.issuance
        : fault === 'trusted-list.signer-lookalike'
          ? await createSchemeOperatorLookalike('TL-QEAA', now)
          : pki.trustedListOperators['TL-QEAA'];
    const changed = { ...qeaa(services, ctx.entities), ...times };
    const unchanged = { ...qeaa({}, ctx.entities.filter((entity) => !action.add?.includes(entity))), ...times };
    return { body: await signedTrustedList(fault, changed, unchanged, operator, now), contentType: TRUSTED_LIST_MEDIA_TYPE, sequenceNumber: times.sequenceNumber };
  }
  // The LOTL: its pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, and the
  // `TL-QEAA` published with it is signed with that certificate and carries the step's changes of services. It is a
  // valid list for a Relying Party that uses this LOTL, and one signed by an unknown certificate for one that does not.
  const rolled = await createTrustedListSigner('TL-QEAA', now);
  const pointerTo = (signerOfQeaa: CertifiedKey): TrustedListPointer => ({ list: 'TL-QEAA', location: locations['TL-QEAA'], signers: [signerOfQeaa] });
  const lotl = (signerOfQeaa: CertifiedKey): TrustedListBuildOptions => ({ list: 'LOTL', pki, location: locations.LOTL, pointers: [pointerTo(signerOfQeaa), lotlPointer], now, ...times });
  const operator =
    fault === 'trusted-list.lotl-signer-ca-x'
      ? pki.entities['CA-X'].signers.issuance
      : fault === 'trusted-list.lotl-signer-lookalike'
        ? await createSchemeOperatorLookalike('LOTL', now)
        : pki.trustedListOperators.LOTL;
  const body = await signedTrustedList(fault, lotl(rolled), lotl(pki.trustedListOperators['TL-QEAA']), operator, now);
  // The companion counts on from the version of `TL-QEAA` in use, whatever the LOTL's own sequence number is.
  const companion = await signTrustedList(buildTrustedListXml({ ...qeaa(services, ctx.entities), sequenceNumber: ctx.sequenceNumber }), rolled, now);
  return {
    body,
    contentType: TRUSTED_LIST_MEDIA_TYPE,
    sequenceNumber: times.sequenceNumber,
    companion: { list: 'TL-QEAA', body: companion, contentType: TRUSTED_LIST_MEDIA_TYPE, sequenceNumber: ctx.sequenceNumber },
  };
}

/** Builds the version of a trust list a trust-list step publishes. */
export async function buildTrustListVersion(action: TrustListAction | IssuerTrustListAction, ctx: TrustListVersionContext): Promise<TrustListVersion> {
  const now = ctx.now ?? new Date();
  const [fault] = action.faults ?? [];
  const trustedList = action.list === 'TL-QEAA' || action.list === 'LOTL';
  if (fault) {
    const info = faultInfo(fault);
    const format = trustedList ? 'trusted-list' : 'lote';
    if (info.point !== 'trust-list' || info.format !== format) throw new Error(`fault ${fault} does not apply to ${action.list}`);
    // Each list has its own signer fault; the LOTL has no content outside its scheme information.
    const otherList: Partial<Record<FaultId, string>> = {
      'trusted-list.lotl-signer-ca-x': 'TL-QEAA',
      'trusted-list.lotl-signer-lookalike': 'TL-QEAA',
      'trusted-list.signer-ca-x': 'LOTL',
      'trusted-list.signer-lookalike': 'LOTL',
      'trusted-list.reference-partial': 'LOTL',
    };
    if (otherList[fault] === action.list) throw new Error(`fault ${fault} does not apply to ${action.list}`);
  }
  if (action.list === 'TL-QEAA' || action.list === 'LOTL') return buildTrustedListVersion(action as TrustListAction, fault, ctx, now);
  const times = versionTimes(fault, ctx, now);
  const list: LoteListId = action.list;
  // `sealed-by-lookalike`: a certificate with the subject of the scheme operator certificate and another key, which
  // the `x5c` header of the seal carries, so the seal verifies with the certificate the list itself brings.
  const sealer =
    fault === 'trust-list.sealed-by-ca-x'
      ? ctx.pki.entities['CA-X'].signers.issuance
      : fault === 'trust-list.sealed-by-lookalike'
        ? await createSchemeOperatorLookalike(list, now)
        : ctx.pki.schemeOperators[list];
  const document = (entities: string[]) =>
    buildLoteDocument({
      list,
      pki: ctx.pki,
      sealer,
      entities,
      sequenceNumber: times.sequenceNumber,
      distributionPoint: ctx.location,
      restoreIssuance: action.restoreIssuance,
      ...('withdraw' in action && action.withdraw ? { withdrawIssuance: action.withdraw } : {}),
      ...('withdrawStatus' in action && action.withdrawStatus ? { withdrawStatus: action.withdrawStatus } : {}),
      now,
      ...(times.issued ? { issued: times.issued } : {}),
      ...(times.nextUpdate !== undefined ? { nextUpdate: times.nextUpdate } : {}),
      ...(fault === 'trust-list.wrong-type' ? { loteType: LOTE_TYPES.EUWalletProvidersList } : {}),
    });
  const changed = document(ctx.entities);
  if (fault === 'trust-list.unsigned-json') return { body: JSON.stringify(changed), contentType: 'application/json', sequenceNumber: times.sequenceNumber };
  let jws = await sealLote(changed, sealer, now);
  const [header, payload] = jws.split('.') as [string, string, string];
  const withAlg = (alg: string) => `${base64url.encode(JSON.stringify({ ...base64url.decodeJson<Record<string, unknown>>(header), alg }))}.${payload}`;
  if (fault === 'trust-list.seal-bitflip') jws = flipBitInSegment(jws, 2);
  if (fault === 'trust-list.alg-none') jws = `${withAlg('none')}.`;
  if (fault === 'trust-list.hs256-public-key') {
    const input = withAlg('HS256');
    jws = `${input}.${base64url.encode(createHmac('sha256', hmacKeyOf(sealer)).update(input).digest())}`;
  }
  if (fault === 'trust-list.content-modified') {
    // The seal of the same version without the entries the step adds, around the content with them: header and
    // signature are those of the unchanged version, the payload is the changed one.
    const [sealedHeader, , signature] = (await sealLote(document(ctx.entities.filter((entity) => !action.add?.includes(entity))), sealer, now)).split('.');
    jws = `${sealedHeader}.${payload}.${signature}`;
  }
  return { body: jws, contentType: 'application/jwt', sequenceNumber: times.sequenceNumber };
}
