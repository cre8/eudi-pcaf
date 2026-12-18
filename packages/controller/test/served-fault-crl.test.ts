import type { FaultId } from '@eudi-pcaf/core';
import { type CertifiedKey, faultySigner, verifyEs256 } from '@eudi-pcaf/forge';
import { type Certificate, checkRevocation, parseCrl } from '@owf/x509';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Harness, startHarness } from '../src/harness';
import { loadIcs } from '../src/ics';

/**
 * A signer fault that issues an mdoc document signer under a CA of its own has the CRL of that CA served too
 * (`TestPki.serveCrl`): a Relying Party that checks the CRLs of the certificate path and fails closed would otherwise
 * refuse the mdoc for a CRL it cannot reach, and not for the defect the fault names.
 */
describe('CRLs of the CAs that signer faults create', () => {
  let harness: Harness;

  beforeAll(async () => {
    const ics = await loadIcs(new URL('../../../adapters/reference/ics.yaml', import.meta.url).pathname);
    harness = await startHarness({ runId: 'crl', harnessHost: '127.0.0.1', bindHost: '127.0.0.1', namespace: 'fault-crl-test', ics });
  });

  afterAll(async () => {
    await harness?.stop();
  });

  const signerOf = (fault: string, entity: string) => faultySigner(fault as FaultId, harness.pki.entities[entity], 'mso_mdoc', harness.pki, new Date());

  /** Fetches the CRL the document signer names and checks the signer against it with the certificate of its CA. */
  async function statusOf(signer: CertifiedKey, ca: Certificate) {
    const [url] = signer.certificate.crlDistributionPoints;
    expect(url.startsWith(harness.trust.urlOf('fault-crl-test', ''))).toBe(true);
    expect(url).toMatch(/^[\x21-\x7e]+\.crl$/);
    const response = await fetch(url);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toBe('application/pkix-crl');
    return checkRevocation({
      certificate: signer.certificate,
      crl: parseCrl(new Uint8Array(await response.arrayBuffer())),
      crlIssuerCertificate: ca,
      verifier: ({ data, signatureP1363 }) => verifyEs256(ca.publicKey.jwk as JsonWebKey, data, signatureP1363),
    });
  }

  it('serves the CRL of the lower of two intermediate CAs', async () => {
    // The chain is the signer, `CA-PP-I-SUB` and `CA-PP-I-INT2`, both made by the fault.
    const signer = await signerOf('mdoc.two-intermediates', 'PP-I');
    expect(await statusOf(signer, signer.chain[1])).toEqual({ status: 'good' });
  });

  it('serves the CRL of an expired intermediate CA, whose name has spaces', async () => {
    const signer = await signerOf('mdoc.intermediate-expired', 'PP-I');
    expect(await statusOf(signer, signer.chain[1])).toEqual({ status: 'good' });
  });

  it('gives the CAs of the same name that two test cases create a CRL each', async () => {
    const first = await signerOf('mdoc.intermediate-expired', 'PP-I');
    const second = await signerOf('mdoc.intermediate-expired', 'PP-I');
    expect(second.certificate.crlDistributionPoints[0]).not.toBe(first.certificate.crlDistributionPoints[0]);
    expect(await statusOf(first, first.chain[1])).toEqual({ status: 'good' });
    expect(await statusOf(second, second.chain[1])).toEqual({ status: 'good' });
  });

  it('keeps the CRL of a CA of the test PKI for a fault that issues under it', async () => {
    const caX = harness.pki.entities['CA-X'].anchors.issuance;
    const signer = await signerOf('mdoc.embedded-root', 'PP-A');
    expect(signer.certificate.crlDistributionPoints).toEqual([caX.crlDistributionPoint]);
    expect(await statusOf(signer, caX.certificate)).toEqual({ status: 'good' });
  });
});
