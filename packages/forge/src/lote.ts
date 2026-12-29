import { createLoTE, LOTE_TYPES, LoTEProfile, service, trustedEntity } from '@owf/eudi-lote';
import { Token } from '@owf/eudi-jades';
import { base64url, signEs256 } from './crypto';
import type { CertifiedKey, LoteListId, TestEntity, TestPki } from './pki';

const MONTH = 30 * 24 * 60 * 60 * 1000;

interface ListProfile {
  loteType: string;
  /** The `@owf/eudi-lote` profile the list is validated against. */
  profile: LoTEProfile;
  schemeName: string;
  statusDeterminationApproach: string;
  schemeTypeCommunityRules: string;
  issuanceServiceType: string;
  revocationServiceType: string;
  informationUriPrefix: string;
  /** ETSI TS 119 602 H: Pub-EAA lists carry `HistoricalInformationPeriod` and a service status. */
  pubEaa?: boolean;
}

/** ETSI TS 119 602 Annexes D to H, as `@owf/eudi-lote` validates them in `strict` mode. */
export const LIST_PROFILES: Record<LoteListId, ListProfile> = {
  'TL-PID': {
    loteType: LOTE_TYPES.EUPIDProvidersList,
    profile: LoTEProfile.EUPIDProvidersList,
    schemeName: 'Test PID Providers list',
    statusDeterminationApproach: 'http://uri.etsi.org/19602/PIDProvidersList/StatusDetn/EU',
    schemeTypeCommunityRules: 'http://uri.etsi.org/19602/PIDProviders/schemerules/EU',
    issuanceServiceType: 'http://uri.etsi.org/19602/SvcType/PID/Issuance',
    revocationServiceType: 'http://uri.etsi.org/19602/SvcType/PID/Revocation',
    informationUriPrefix: 'http://uri.etsi.org/19602/ListOfTrustedEntities/PIDProvider/',
  },
  'TL-PUB': {
    loteType: LOTE_TYPES.EUPubEAAProvidersList,
    profile: LoTEProfile.EUPubEAAProvidersList,
    schemeName: 'Test Pub-EAA Providers list',
    statusDeterminationApproach: 'http://uri.etsi.org/19602/PubEAAProvidersList/StatusDetn/EU',
    schemeTypeCommunityRules: 'http://uri.etsi.org/19602/PubEAAProvidersList/schemerules/EU',
    issuanceServiceType: 'http://uri.etsi.org/19602/SvcType/PubEAA/Issuance',
    revocationServiceType: 'http://uri.etsi.org/19602/SvcType/PubEAA/Revocation',
    informationUriPrefix: 'http://uri.etsi.org/19602/ListOfTrustedEntities/PubEAAProvider/',
    pubEaa: true,
  },
  'TL-WP': {
    loteType: LOTE_TYPES.EUWalletProvidersList,
    profile: LoTEProfile.EUWalletProvidersList,
    schemeName: 'Test Wallet Providers list',
    statusDeterminationApproach: 'http://uri.etsi.org/19602/WalletProvidersList/StatusDetn/EU',
    schemeTypeCommunityRules: 'http://uri.etsi.org/19602/WalletProvidersList/schemerules/EU',
    issuanceServiceType: 'http://uri.etsi.org/19602/SvcType/WalletSolution/Issuance',
    revocationServiceType: 'http://uri.etsi.org/19602/SvcType/WalletSolution/Revocation',
    informationUriPrefix: 'http://uri.etsi.org/19602/ListOfTrustedEntities/WalletProvider/',
  },
  'TL-AC': {
    loteType: LOTE_TYPES.EUWRPACProvidersList,
    profile: LoTEProfile.EUWRPACProvidersList,
    schemeName: 'Test Access Certificate Authorities list',
    statusDeterminationApproach: 'http://uri.etsi.org/19602/WRPACProvidersList/StatusDetn/EU',
    schemeTypeCommunityRules: 'http://uri.etsi.org/19602/WRPACProvidersList/schemerules/EU',
    issuanceServiceType: 'http://uri.etsi.org/19602/SvcType/WRPAC/Issuance',
    revocationServiceType: 'http://uri.etsi.org/19602/SvcType/WRPAC/Revocation',
    informationUriPrefix: 'http://uri.etsi.org/19602/ListOfTrustedEntities/WRPACProvider/',
  },
  'TL-RC': {
    loteType: LOTE_TYPES.EUWRPRCProvidersList,
    profile: LoTEProfile.EUWRPRCProvidersList,
    schemeName: 'Test Providers of registration certificates list',
    // Sic: ETSI TS 119 602 I.3 spells it "WRPRCrovidersList"; @owf/eudi-lote follows the text.
    statusDeterminationApproach: 'http://uri.etsi.org/19602/WRPRCrovidersList/StatusDetn/EU',
    schemeTypeCommunityRules: 'http://uri.etsi.org/19602/WRPRCProvidersList/schemerules/EU',
    issuanceServiceType: 'http://uri.etsi.org/19602/SvcType/WRPRC/Issuance',
    revocationServiceType: 'http://uri.etsi.org/19602/SvcType/WRPRC/Revocation',
    informationUriPrefix: 'http://uri.etsi.org/19602/ListOfTrustedEntities/WRPRCProvider/',
  },
};

const PUB_EAA_NOTIFIED = 'http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified';
/** ETSI TS 119 602 Annex H: "the listed entity may not issue electronic attestation of attributes through the listed service anymore". */
export const PUB_EAA_WITHDRAWN = 'http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn';

const der = (key: CertifiedKey) => Buffer.from(key.certificate.der).toString('base64');

/**
 * The ServiceName of a service: for a Wallet Provider's issuance services the Wallet Solution's `wallet_name` (WIA) or
 * the WSCD type (KA), as TS3 section 3.2 maps them; otherwise the entity and the last segment of the service type.
 */
function serviceNameOf(entity: TestEntity, type: string, anchor: CertifiedKey, profile: ListProfile): string {
  const solution = entity.spec.walletSolution;
  if (solution && type === profile.issuanceServiceType) {
    return anchor === entity.keyAttestation?.anchor && solution.keyAttestationService ? solution.keyAttestationService : solution.name;
  }
  return `${entity.spec.id} ${type.split('/').pop()}`;
}

function buildEntity(entity: TestEntity, profile: ListProfile, restoreIssuance = false, withdrawIssuance = false, withdrawStatus = false) {
  const informationUri = `${profile.informationUriPrefix}DE`;
  const builder = trustedEntity()
    .name(entity.spec.id)
    .postalAddress({ StreetAddress: 'Teststrasse 1', Locality: 'Berlin', PostalCode: '10115', Country: 'DE' })
    .email(`trust@${entity.spec.host}`)
    .infoUri(informationUri);
  // A withdrawn issuance service is left out: TS 119 602 Annex D has no ServiceStatus for it (PP-W).
  const services: [string, CertifiedKey][] = [
    ...((entity.spec.issuanceWithdrawn && !restoreIssuance) || withdrawIssuance ? [] : [[profile.issuanceServiceType, entity.anchors.issuance] as [string, CertifiedKey]]),
    [profile.revocationServiceType, entity.anchors.revocation],
  ];
  // A Wallet Provider's separate KA anchor is a second issuance service, withdrawn with the first (TS3 section 3.2).
  if (entity.keyAttestation && services[0][0] === profile.issuanceServiceType) services.splice(1, 0, [profile.issuanceServiceType, entity.keyAttestation.anchor]);
  for (const [type, anchor] of services) {
    const svc = service().name(serviceNameOf(entity, type, anchor, profile)).type(type).addCertificate(der(anchor));
    if (profile.pubEaa) svc.status(withdrawStatus ? PUB_EAA_WITHDRAWN : PUB_EAA_NOTIFIED);
    builder.addService(svc.build());
  }
  return builder.build();
}

export interface LoteBuildOptions {
  list: LoteListId;
  pki: TestPki;
  /** Entity IDs on the list; default: every entity of `default_trust_configuration_rp` for this list. */
  entities?: string[];
  sequenceNumber?: number;
  now?: Date;
  /** Where the list is published (`DistributionPoints`, and the pointer of the list to itself). */
  distributionPoint?: string;
  /** Entities whose withdrawn issuance service the list carries again (`PP-W`, RP_Inf_SM_TrustMechanisms_005). */
  restoreIssuance?: string[];
  /** Issue 26: entities whose issuance services the list leaves out, as if withdrawn (`WP-A` withdrawn, PP_Inf_002_UF). */
  withdrawIssuance?: string[];
  /** `ListIssueDateTime`; default `now`. */
  issued?: Date;
  /** `NextUpdate`; default one month after `ListIssueDateTime`. `null` marks a closed list (clause 6.3.15). */
  nextUpdate?: Date | null;
  /** A Pub-EAA Providers list: entities whose services carry the service status `withdrawn` (RP_Inf_SM_TrustMechanisms_035). */
  withdrawStatus?: string[];
  /** The key that seals a forged list, which its pointer to itself names; default: the scheme operator of the list. */
  sealer?: CertifiedKey;
  /** `LoTEType` instead of the one of `list` (RP_Inf_SM_TrustMechanisms_006). */
  loteType?: string;
}

/** The entities of `default_trust_configuration_rp` that are on a list. */
export function defaultEntitiesOf(pki: TestPki, list: LoteListId): string[] {
  return Object.values(pki.entities)
    .filter((entity) => entity.spec.list === list)
    .map((entity) => entity.spec.id);
}

/**
 * The pointer of a list to itself: ETSI TS 119 602 Tables D.1, E.1, F.1 and G.1 have the lists of PID Providers, Wallet
 * Providers and Providers of access and registration certificates "contain a pointer to the present ... list itself", with
 * the members of clause 6.3.13. Table H.1 forbids pointers in a list of Pub-EAA Providers. It names the certificate that
 * seals the list, in a forged list that of the forger: with the certificate of the scheme operator, a system that trusts
 * the certificate a list brings could refuse the forgery for its pointer, which would hide that flaw.
 */
function selfPointer(options: LoteBuildOptions, profile: ListProfile, operatorName: { lang: string; value: string }[]) {
  return {
    LoTELocation: options.distributionPoint ?? `https://trust.rp-test/${options.list}`,
    ServiceDigitalIdentities: [{ X509Certificates: [{ val: der(options.sealer ?? options.pki.schemeOperators[options.list]) }] }],
    LoTEQualifiers: [
      {
        LoTEType: profile.loteType,
        SchemeOperatorName: operatorName,
        SchemeTypeCommunityRules: [{ lang: 'en', uriValue: profile.schemeTypeCommunityRules }],
        SchemeTerritory: 'EU',
        MimeType: 'application/jwt',
      },
    ],
  };
}

/** Builds the LoTE document (ETSI TS 119 602, JSON) of a test list. */
export function buildLoteDocument(options: LoteBuildOptions) {
  const profile = LIST_PROFILES[options.list];
  const now = options.now ?? new Date();
  const issued = options.issued ?? now;
  const ids = options.entities ?? defaultEntitiesOf(options.pki, options.list);
  if (options.withdrawStatus?.length && !profile.pubEaa) throw new Error(`${options.list} carries no service status`);
  const operatorName = [{ lang: 'en', value: `${options.list} scheme operator` }];
  const document = createLoTE(
    {
      LoTEVersionIdentifier: 1,
      LoTESequenceNumber: options.sequenceNumber ?? 1,
      LoTEType: options.loteType ?? profile.loteType,
      SchemeOperatorName: operatorName,
      SchemeOperatorAddress: {
        SchemeOperatorPostalAddress: [
          { lang: 'en', StreetAddress: 'Teststrasse 1', Locality: 'Berlin', PostalCode: '10115', Country: 'DE' },
        ],
        SchemeOperatorElectronicAddress: [{ lang: 'en', uriValue: 'mailto:operator@trust.rp-test' }],
      },
      SchemeName: [{ lang: 'en', value: profile.schemeName }],
      SchemeInformationURI: [{ lang: 'en', uriValue: 'https://trust.rp-test/scheme' }],
      StatusDeterminationApproach: profile.statusDeterminationApproach,
      SchemeTypeCommunityRules: [{ lang: 'en', uriValue: profile.schemeTypeCommunityRules }],
      SchemeTerritory: 'EU',
      PolicyOrLegalNotice: [{ LoTELegalNotice: 'Test list of the RP conformance harness. Not for production use.', lang: 'en' }],
      ...(profile.pubEaa ? { HistoricalInformationPeriod: 65535 } : { PointersToOtherLoTE: [selfPointer(options, profile, operatorName)] }),
      ListIssueDateTime: issued.toISOString(),
      NextUpdate: (options.nextUpdate || new Date(issued.getTime() + MONTH)).toISOString(),
      ...(options.distributionPoint ? { DistributionPoints: [options.distributionPoint] } : {}),
    } as never,
    ids.map((id) =>
      buildEntity(options.pki.entities[id], profile, options.restoreIssuance?.includes(id), options.withdrawIssuance?.includes(id), options.withdrawStatus?.includes(id)),
    ),
  );
  // A closed list: the builder of `@owf/eudi-lote` writes a date, so `null` is set on the document it returns.
  if (options.nextUpdate === null) (document as unknown as { LoTE: { ListAndSchemeInformation: Record<string, unknown> } }).LoTE.ListAndSchemeInformation.NextUpdate = null;
  return document;
}

/**
 * Seals a LoTE document as a JAdES B-B signature in compact serialisation (ETSI TS 119 182-1): ES256,
 * the scheme operator certificate in `x5c`, and `iat` as the claimed signing time.
 */
export async function sealLote(document: unknown, operator: CertifiedKey, now = new Date()): Promise<string> {
  const token = new Token(document as Record<string, unknown>)
    .setProtectedHeader({ alg: 'ES256', typ: 'trustlist+jwt' })
    .setX5c(operator.chain.length ? operator.chain.map((c) => Buffer.from(c.der).toString('base64')) : [der(operator)])
    .setSigningTime(now);
  await token.sign(async (signingInput: string) => base64url.encode(await signEs256(operator.key.privateKey, signingInput)));
  return token.toString();
}

/** Builds and seals a test list. */
export async function buildSealedLote(options: LoteBuildOptions): Promise<{ jws: string; document: unknown }> {
  const document = buildLoteDocument(options);
  const jws = await sealLote(document, options.pki.schemeOperators[options.list], options.now);
  return { jws, document };
}
