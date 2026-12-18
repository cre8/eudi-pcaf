import { durationMs, type Ics, type PublishableList, type PublishedTrustList, type TestEnvironment, type TrustListAction, type TrustListEndpoint } from '@eudi-pcaf/core';
import {
  buildSealedLote,
  buildTrustListVersion,
  defaultEntitiesOfList,
  isRollback,
  buildTrustedLists,
  createEmptyCrl,
  TRUSTED_LIST_MEDIA_TYPE,
  type TrustedListId,
  createTestPki,
  DEFAULT_TRANSACTION_DATA,
  defaultEntitiesOf,
  defaultQueries,
  issueRegistrationCertificate,
  LIST_PROFILES,
  type LoteListId,
  type TestPki,
  type CertifiedKey,
} from '@eudi-pcaf/forge';
import { StatusProvider } from '@eudi-pcaf/status-provider';
import { type TrustListBehaviour, TrustInfrastructure } from '@eudi-pcaf/trust-infrastructure';

const LISTS: LoteListId[] = ['TL-PID', 'TL-PUB', 'TL-WP', 'TL-AC', 'TL-RC'];

/** How the Test Trust Infrastructure answers for the list of a step whose endpoint fails. */
const behaviourOf = (endpoint: TrustListEndpoint | undefined): TrustListBehaviour | undefined => {
  switch (endpoint?.kind) {
    case 'status':
      return { status: endpoint.status, ...(endpoint.contentType ? { contentType: endpoint.contentType } : {}), ...(endpoint.body !== undefined ? { body: endpoint.body } : {}) };
    case 'content':
      return { contentType: endpoint.contentType, body: endpoint.body };
    case 'unreachable':
      return { unreachable: true };
    default:
      return undefined;
  }
};

/**
 * Lets a signer fault have the CRL of a CA it creates served (`TestPki.serveCrl`): an empty CRL signed by that CA,
 * published like those of the test PKI, as `<CA name>-<n>.crl` in the namespace. The number keeps the CRLs of CAs with
 * the same name apart (every test case makes its own), so a Relying Party that caches CRLs by URL never checks a
 * document signer against the CRL of another CA.
 */
function serveCrlsOfFaultCas(pki: TestPki, trust: TrustInfrastructure, namespace: string): void {
  let count = 0;
  pki.serveCrl = async (ca) => {
    if (ca.crlDistributionPoint) return;
    const name = (ca.certificate.subject.commonName ?? 'CA').replace(/[^A-Za-z0-9-]+/g, '-');
    const path = `${name}-${++count}.crl`;
    trust.publish(namespace, path, await createEmptyCrl(ca), CRL_MEDIA_TYPE);
    ca.crlDistributionPoint = trust.urlOf(namespace, path);
  };
}

export interface HarnessOptions {
  runId: string;
  /** Host name under which the Relying Party reaches the harness services. */
  harnessHost: string;
  /** Interface the harness services bind to. */
  bindHost?: string;
  statusPort?: number;
  trustPort?: number;
  /** Trust namespace of the run (harness design section 6). */
  namespace: string;
  ics: Ics;
}

export interface Harness {
  pki: TestPki;
  status: StatusProvider;
  trust: TrustInfrastructure;
  env: TestEnvironment;
  namespace: string;
  /**
   * Publishes a new version of a list with the given entities (default: `default_trust_configuration_rp`) and the
   * changes and fault of a trust-list step, if any. A version of the LOTL comes with a version of `TL-QEAA`: the one
   * its pointer leads to (a step), or the one of `default_trust_configuration_rp` (no step: both are restored).
   */
  publishList(list: PublishableList, entities?: string[], action?: TrustListAction): Promise<{ version: number; publishedAt: Date }>;
  /** The path of a list below the namespace, as the Test Trust Infrastructure logs its retrievals. */
  pathOf(list: PublishableList): string;
  stop(): Promise<void>;
}

/** Media type of a CRL in DER (RFC 5280 section 4.2.1.13 with RFC 2585 section 4.2). */
const CRL_MEDIA_TYPE = 'application/pkix-crl';

/**
 * Creates the test PKI with the CRL of every CA that issues mdoc document signers published by the Test Trust
 * Infrastructure as `<name>.crl` in the namespace: an empty CRL signed by that CA, which the document signers name as
 * their CRL distribution point. A Relying Party that checks the CRLs of an issuer's certificate path can fetch them.
 */
export async function createServedTestPki(trust: TrustInfrastructure, namespace: string): Promise<TestPki> {
  const crls: Promise<unknown>[] = [];
  const pki = await createTestPki({
    crlDistributionPoint: (ca: CertifiedKey, name: string) => {
      const path = `${name}.crl`;
      crls.push(createEmptyCrl(ca).then((der) => trust.publish(namespace, path, der, CRL_MEDIA_TYPE)));
      return trust.urlOf(namespace, path);
    },
  });
  await Promise.all(crls);
  return pki;
}

/** Where the lists in ETSI TS 119 612 format are published: paths ending in `.xml` (clause 6.1). */
const TRUSTED_LIST_PATHS: Record<TrustedListId, string> = { LOTL: 'LOTL.xml', 'TL-QEAA': 'TL-QEAA.xml' };

/**
 * Starts the harness services of a run: the test PKI of `default_trust_configuration_rp`, the Test Status Provider,
 * and the Test Trust Infrastructure with every LoTE, the test LOTL, `TL-QEAA` and the CRLs of the test PKI published in
 * the run's namespace.
 */
export async function startHarness(options: HarnessOptions): Promise<Harness> {
  const bind = options.bindHost ?? '0.0.0.0';
  const status = await new StatusProvider().start({ host: bind, port: options.statusPort ?? 0, publicHost: options.harnessHost });
  const trust = await new TrustInfrastructure().start({ host: bind, port: options.trustPort ?? 0, publicHost: options.harnessHost });
  const pki = await createServedTestPki(trust, options.namespace);

  const trustLists: PublishedTrustList[] = [];
  const locations = {
    LOTL: trust.urlOf(options.namespace, TRUSTED_LIST_PATHS.LOTL),
    'TL-QEAA': trust.urlOf(options.namespace, TRUSTED_LIST_PATHS['TL-QEAA']),
  };
  // The mdoc signer faults that issue a document signer under a CA of their own have its CRL served too.
  serveCrlsOfFaultCas(pki, trust, options.namespace);
  // Sequence numbers count up across the lists of a run; each list remembers the one of its latest version.
  let sequenceNumber = 1;
  const latest = new Map<string, number>();
  const pathOf = (list: PublishableList) => (list === 'TL-QEAA' || list === 'LOTL' ? TRUSTED_LIST_PATHS[list] : list);
  const graceMs = durationMs(String(options.ics.items['RP.T.2'] ?? '')) ?? 0;
  const publishLote = async (list: LoteListId, entities = defaultEntitiesOf(pki, list)) => {
    const url = trust.urlOf(options.namespace, list);
    const { jws } = await buildSealedLote({ list, pki, entities, distributionPoint: url, sequenceNumber });
    latest.set(list, sequenceNumber++);
    const publishedAt = new Date();
    const { version } = trust.publish(options.namespace, list, jws);
    return { version, publishedAt };
  };
  /** The LOTL and `TL-QEAA` of `default_trust_configuration_rp`, as new versions. */
  const publishTrustedLists = async () => {
    const trustedLists = await buildTrustedLists({ pki, locations, sequenceNumber });
    latest.set('TL-QEAA', sequenceNumber);
    latest.set('LOTL', sequenceNumber++);
    const publishedAt = new Date();
    trust.publish(options.namespace, TRUSTED_LIST_PATHS['TL-QEAA'], trustedLists['TL-QEAA'], TRUSTED_LIST_MEDIA_TYPE);
    const { version } = trust.publish(options.namespace, TRUSTED_LIST_PATHS.LOTL, trustedLists.LOTL, TRUSTED_LIST_MEDIA_TYPE);
    return { version, publishedAt };
  };
  const publishList = async (list: PublishableList, entities?: string[], action?: TrustListAction) => {
    if (!action) {
      if (list === 'LOTL') return publishTrustedLists();
      if (list !== 'TL-QEAA') return publishLote(list, entities);
    }
    const built = await buildTrustListVersion(action ?? { kind: 'trust-list', list }, {
      pki,
      entities: entities ?? defaultEntitiesOfList(pki, list),
      sequenceNumber,
      previousSequenceNumber: latest.get(list) ?? 1,
      location: trust.urlOf(options.namespace, list),
      locations,
      graceMs,
    });
    sequenceNumber++;
    // A rolled back version does not become the latest one; the next version counts on from the one before it.
    if (!isRollback(action?.faults?.[0])) latest.set(list, built.sequenceNumber);
    const publishedAt = new Date();
    // The `TL-QEAA` a version of the LOTL points to is there before the LOTL that leads to it.
    if (built.companion) {
      latest.set(built.companion.list, built.companion.sequenceNumber);
      trust.publish(options.namespace, pathOf(built.companion.list), built.companion.body, built.companion.contentType);
    }
    const { version } = trust.publish(options.namespace, pathOf(list), built.body, built.contentType, behaviourOf(action?.endpoint));
    return { version, publishedAt };
  };
  for (const list of LISTS) {
    const url = trust.urlOf(options.namespace, list);
    await publishLote(list);
    trustLists.push({
      id: list,
      loteType: LIST_PROFILES[list].loteType,
      url,
      schemeOperatorCertificatePem: pki.schemeOperators[list].certificate.pem,
    });
  }
  await publishTrustedLists();
  const access = pki.relyingPartyAccess;
  const queries = defaultQueries(pki);
  const env: TestEnvironment = {
    runId: options.runId,
    trustLists,
    listOfTrustedLists: {
      url: locations.LOTL,
      signingCertificatesPem: [pki.trustedListOperators.LOTL.certificate.pem],
      pointers: [{ id: 'TL-QEAA', url: locations['TL-QEAA'], schemeTerritory: 'DE' }],
    },
    // EP-A is on no list: the rulebook of default_credential_eaa defines CA-EP-A for its attestations and status lists.
    rulebooks: [{ credential: 'default_credential_eaa', anchorsPem: [pki.entities['EP-A'].anchors.issuance.certificate.pem] }],
    accessCertificate: {
      certificatePem: access.certificate.pem,
      certificate: Buffer.from(access.certificate.der).toString('base64'),
      chainPem: access.chain.map((c) => c.pem),
      privateJwk: access.key.privateJwk,
      privateKeyPem: access.key.privateKeyPem,
    },
    // Every default query the Relying Party uses; the restricted variants ask for the same credentials and claims.
    registrationCertificate: await issueRegistrationCertificate(
      pki,
      Object.entries(queries)
        .filter(([id]) => !id.endsWith('_trusted_authorities'))
        .map(([, query]) => query),
    ),
    queries,
    transactionData: DEFAULT_TRANSACTION_DATA,
    ics: options.ics,
  };
  return {
    pki,
    status,
    trust,
    env,
    namespace: options.namespace,
    publishList,
    pathOf,
    async stop() {
      await status.stop();
      await trust.stop();
    },
  };
}
