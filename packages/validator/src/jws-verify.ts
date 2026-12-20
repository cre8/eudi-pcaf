// Verification of a JWS signed with ECDSA by the key of a certificate, for the algorithms a Relying Party may sign its
// request object with (ES256, ES384, ES512): RFC 7518 section 3.4 fixes the curve and the hash of each, and the
// signature is the concatenation of R and S, each as long as the curve order.
import { verify, X509Certificate } from 'node:crypto';

/** The ECDSA algorithms of RFC 7518 section 3.4: the curve (as Node.js names it), the hash and the octets of R and of S. */
const ECDSA_ALGORITHMS: Record<string, { curve: string; name: string; hash: string; size: number }> = {
  ES256: { curve: 'prime256v1', name: 'P-256', hash: 'sha256', size: 32 },
  ES384: { curve: 'secp384r1', name: 'P-384', hash: 'sha384', size: 48 },
  ES512: { curve: 'secp521r1', name: 'P-521', hash: 'sha512', size: 66 },
};

/** The JWS algorithms `verifyEcdsaJws` verifies. */
export const ECDSA_JWS_ALGORITHMS = Object.keys(ECDSA_ALGORITHMS);

/**
 * Verifies the signature of a JWS over `input` (`header.payload`) with the public key of `certificate` (DER, or base64
 * DER as in `x5c`). Returns the reason when it does not verify: an algorithm other than ES256, ES384 or ES512, a key
 * that is not on the curve of the algorithm, a signature of another length, or a signature that does not verify.
 */
export function verifyEcdsaJws(alg: unknown, certificate: Uint8Array | string, input: string, signature: Uint8Array): string | undefined {
  const algorithm = typeof alg === 'string' ? ECDSA_ALGORITHMS[alg] : undefined;
  if (!algorithm) return `alg ${String(alg)} is not one of ${ECDSA_JWS_ALGORITHMS.join(', ')}`;
  let key: X509Certificate['publicKey'];
  try {
    key = new X509Certificate(typeof certificate === 'string' ? Buffer.from(certificate, 'base64') : Buffer.from(certificate)).publicKey;
  } catch (error) {
    return `the certificate cannot be read: ${(error as Error).message}`;
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== algorithm.curve) {
    return `alg ${String(alg)} needs a key on ${algorithm.name}, and the certificate holds ${key.asymmetricKeyType === 'ec' ? `a key on ${String(key.asymmetricKeyDetails?.namedCurve)}` : `a key of type ${String(key.asymmetricKeyType)}`}`;
  }
  if (signature.length !== 2 * algorithm.size) return `the signature has ${signature.length} octets, not the ${2 * algorithm.size} of ${String(alg)}`;
  return verify(algorithm.hash, Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }, signature) ? undefined : 'the signature does not verify';
}
