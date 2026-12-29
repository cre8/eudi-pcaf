// The signing certificates of the test PKI carry the fields of the ETSI TS 119 412-6 profile of their Provider's
// category, and an mdoc names the CA of its status list where that is not the CA of its document signer.
import { type FaultId, pid, presentation, statusListToken } from '@eudi-pcaf/core';
import { type CborMap, type CertifiedKey, decodeCbor, decodeEmbedded, faultySigner, QC_TYPE_PID, QC_TYPE_WALLET, QCS_PSB, readCose, type SutEntityId } from '@eudi-pcaf/forge';
import { type Certificate, parseCertificate } from '@owf/x509';
import { beforeAll, describe, expect, it } from 'vitest';
import { checkNamedCa } from '../src/status-list';
import { Fixture } from './fixture';

let fixture: Fixture;

beforeAll(async () => {
  fixture = await Fixture.create();
});

const entity = (id: string) => fixture.pki.entities[id];

/** What every signing certificate below a CA has (EN 319 412-2 GEN-4.3.3-2, GEN-4.4.1-2, -8; EN 319 412-3 LEG-4.2.1-2). */
function expectBaseProfile(certificate: Certificate) {
  expect(certificate.policies).toHaveLength(1);
  expect(certificate.caIssuersUrls).toHaveLength(1);
  expect(certificate.crlDistributionPoints).toHaveLength(1);
  expect(certificate.subject.attributes.some((a) => a.type === '2.5.4.97')).toBe(true);
  expect(certificate.subjectKeyIdentifier).toBeDefined();
}

describe('signing certificates follow the profile of their category', () => {
  it.each(['PP-A', 'PP-B', 'PP-I', 'QP-A', 'PB-A', 'EP-A', 'WP-A', 'PP-T', 'QP-T', 'PB-T', 'EP-T'] as (string | SutEntityId)[])('%s', (id) => {
    const { issuance, mdoc, revocation } = entity(id).signers;
    for (const signer of [issuance, mdoc, revocation]) expectBaseProfile(signer.certificate);
    // A status list signer signs no attestation, so it has no statement of the category.
    expect(revocation.certificate.qcStatements).toBeUndefined();
    for (const { certificate } of [issuance, mdoc]) {
      const types = certificate.qcStatements?.qcTypes;
      const statements = certificate.extensions.find((e) => e.oid === '1.3.6.1.5.5.7.1.3');
      if (id.startsWith('PP-')) expect(types).toEqual([QC_TYPE_PID]);
      else if (id.startsWith('WP-')) expect(types).toEqual([QC_TYPE_WALLET]);
      else if (id.startsWith('EP-')) expect(statements).toBeUndefined();
      else expect(types).toEqual(['eseal']);
      expect(Boolean(statements && Buffer.from(statements.value).includes(Buffer.from([0x04, 0x00, 0x8b, 0xec, 0x4e, 0x01, 0x03])))).toBe(id.startsWith('PB-'));
    }
  });

  it('QcPSB has the identifier of TS 119 412-6 V1.2.1 Annex A', () => expect(QCS_PSB).toBe('0.4.0.194126.1.3'));

  it('the access certificate names the certificate and the CRL of its CA', () => expectBaseProfile(fixture.pki.relyingPartyAccess.certificate));

  it.each(['credential.signer-expired', 'credential.signer-lookalike-ca', 'mdoc.signer-expired', 'mdoc.ds-no-eku'] as FaultId[])('%s keeps the profile, so the fault stays the only defect', async (fault) => {
    const signer: CertifiedKey = await faultySigner(fault, entity('PP-A'), fault.startsWith('mdoc') ? 'mso_mdoc' : 'dc+sd-jwt', fixture.pki, new Date());
    expectBaseProfile(signer.certificate);
    expect(signer.certificate.qcStatements?.qcTypes).toEqual([QC_TYPE_PID]);
  });
});

describe('the CA an MSO names for its status list', () => {
  const namedBy = async (options: { issuer?: string; faults?: FaultId[] }) => {
    const forged = await fixture.forge(
      presentation({ query: 'default_query_pid_mdoc', credential: pid.of('mso_mdoc', options as never), statusList: statusListToken.of('cwt') }),
      new Date(),
    );
    const mso = decodeEmbedded<CborMap>(decodeCbor(readCose(decodeCbor<CborMap>(forged.credential as Uint8Array).get('issuerAuth')).payload as Uint8Array));
    return ((mso.get('status') as CborMap).get('status_list') as CborMap).get('certificate') as Uint8Array | undefined;
  };

  it('is named by PP-A, whose status lists have a CA of their own', async () => {
    expect(parseCertificate((await namedBy({})) as Uint8Array).subject.commonName).toBe('CA-PP-A-REV');
  });

  it('is left out by PP-B, which has one CA, and named with the fault of Revocation_031', async () => {
    expect(await namedBy({ issuer: 'PP-B' })).toBeUndefined();
    expect(parseCertificate((await namedBy({ issuer: 'PP-B', faults: ['mdoc.status-certificate'] })) as Uint8Array).subject.commonName).toBe('CA-PP-B');
  });

  it('has to have issued the signer of the list', async () => {
    const { signers, anchors } = entity('PP-A');
    const chain = signers.revocation.chain.map((c) => Buffer.from(c.der).toString('base64'));
    await expect(checkNamedCa(chain, undefined, new Date())).resolves.toBeUndefined();
    await expect(checkNamedCa(chain, anchors.revocation.certificate.der, new Date())).resolves.toBeUndefined();
    await expect(checkNamedCa(chain, anchors.issuance.certificate.der, new Date())).rejects.toThrow(/not signed under the CA/);
    // The signer's own certificate is not the CA that issued it.
    await expect(checkNamedCa(chain, signers.revocation.certificate.der, new Date())).rejects.toThrow(/not signed under the CA/);
  });
});
