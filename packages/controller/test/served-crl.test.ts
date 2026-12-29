import { type CertifiedKey, createDocumentSigner, documentSignerValidity, verifyEs256 } from '@eudi-pcaf/forge';
import { checkRevocation, parseCrl } from '@owf/x509';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Harness, startHarness } from '../src/harness';
import { loadIcs } from '../src/ics';

/**
 * A Relying Party that checks the CRLs of an issuer's certificate path (EUDIPLO since EUDIPLO/eudiplo#1871) fetches the CRL distribution
 * point of every mdoc document signer: the harness has to serve it, signed by the CA that issued the signer.
 */
describe('CRLs of the test PKI', () => {
  let harness: Harness;

  beforeAll(async () => {
    const ics = await loadIcs(new URL('../../../adapters/reference/ics.yaml', import.meta.url).pathname);
    harness = await startHarness({ runId: 'crl', harnessHost: '127.0.0.1', bindHost: '127.0.0.1', namespace: 'crl-test', ics });
  });

  afterAll(async () => {
    await harness?.stop();
  });

  /** Fetches the CRL the document signer names and checks it against the CA that issued the signer. */
  async function statusOf(signer: CertifiedKey, ca: CertifiedKey) {
    const [url] = signer.certificate.crlDistributionPoints;
    expect(url).toBe(ca.crlDistributionPoint);
    expect(url.startsWith(harness.trust.urlOf('crl-test', ''))).toBe(true);
    expect(url).toMatch(/\.crl$/);
    const response = await fetch(url);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toBe('application/pkix-crl');
    const crl = parseCrl(new Uint8Array(await response.arrayBuffer()));
    expect(crl.revokedCertificates).toEqual([]);
    return checkRevocation({
      certificate: signer.certificate,
      crl,
      crlIssuerCertificate: ca.certificate,
      verifier: ({ data, signatureP1363 }) => verifyEs256(ca.key.publicJwk, data, signatureP1363),
    });
  }

  it('serves the CRL of the issuance anchor that the document signer of an entity names', async () => {
    const ppA = harness.pki.entities['PP-A'];
    expect(await statusOf(ppA.signers.mdoc, ppA.anchors.issuance)).toEqual({ status: 'good' });
  });

  it('serves the CRL of an intermediate CA (PP-I)', async () => {
    const ppI = harness.pki.entities['PP-I'];
    expect(ppI.intermediate).toBeDefined();
    expect(await statusOf(ppI.signers.mdoc, ppI.intermediate!)).toEqual({ status: 'good' });
  });

  it('serves the CRL of a separate revocation anchor, for a document signer issued under it later', async () => {
    const ppA = harness.pki.entities['PP-A'];
    const signer = await createDocumentSigner(ppA.anchors.revocation, 'PP-A', 'PP-A late document signer', documentSignerValidity(new Date()), ppA.issuerUri);
    expect(await statusOf(signer, ppA.anchors.revocation)).toEqual({ status: 'good' });
  });

  it('serves the CRL and the CA certificate that every signing certificate of an entity names', async () => {
    const { signers, anchors } = harness.pki.entities['PP-A'];
    for (const [signer, ca] of [[signers.issuance, anchors.issuance], [signers.mdoc, anchors.issuance], [signers.revocation, anchors.revocation]] as const) {
      expect(await statusOf(signer, ca)).toEqual({ status: 'good' });
      const response = await fetch(signer.certificate.caIssuersUrls[0]);
      expect(response.headers.get('content-type')).toBe('application/pkix-cert');
      expect(Buffer.from(await response.arrayBuffer()).equals(Buffer.from(ca.certificate.der))).toBe(true);
    }
  });

  it('gives every CA its own CRL', () => {
    // A Set of CAs: an entity without a separate revocation anchor has one CA for both.
    const cas = new Set(Object.values(harness.pki.entities).flatMap((e) => [e.anchors.issuance, e.anchors.revocation, ...(e.intermediate ? [e.intermediate] : [])]));
    const urls = [...cas].map((ca) => ca.crlDistributionPoint);
    expect(urls.every(Boolean)).toBe(true);
    expect(new Set(urls).size).toBe(cas.size);
  });
});
