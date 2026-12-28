import type { DcqlQuery, TestEnvironment } from '@eudi-pcaf/core';

const query = (...names: string[]): DcqlQuery => ({ credentials: [{ id: 'pid', format: 'dc+sd-jwt', claims: names.map((name) => ({ path: [name] })) }] });
const list = (id: string) => ({ id, loteType: 'type', url: `http://127.0.0.1/${id}`, schemeOperatorCertificatePem: `PEM ${id}` });

/** A test environment with placeholder material: the adapter only shows it. */
export function environment(): TestEnvironment {
  return {
    runId: 'r1',
    trustLists: [list('TL-PID'), list('TL-PUB'), list('TL-WP')],
    listOfTrustedLists: { url: 'http://127.0.0.1/lotl', signingCertificatesPem: ['PEM'], pointers: [] },
    rulebooks: [],
    accessCertificate: { certificatePem: 'PEM', certificate: 'DER', chainPem: ['PEM'], privateJwk: {}, privateKeyPem: 'KEY' },
    registrationCertificate: 'a.b.c',
    queries: { default_query_pid: query('family_name', 'age_in_years'), default_query_pid_mdoc: query('family_name') } as TestEnvironment['queries'],
    usedQueries: ['default_query_pid'],
    ics: { items: { 'RP.G.3': 'No', 'RP.G.4': 'No', 'RP.G.5': 'No' } },
  };
}
