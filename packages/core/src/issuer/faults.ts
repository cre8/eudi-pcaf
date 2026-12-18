// The named faults of the issuer suite at the points `wia`, `wia-pop`, `ka` and `proof` (issuer harness design section
// 6.2). Each one is applied after a valid build of the message the Conformance Wallet sends, and must fail exactly its
// `target` check of the reference validator and no other (section 7, level 1); `null` marks a variant that must pass
// every check, because the catalogue expects `ISS`, `CONF` or `INFO` for it. `text` is the FCAF wording of the
// difference, `testCases` the catalogue objectives whose stimulus it is. The implementations are in
// packages/issuer-wallet/src/faults.ts, the checks in packages/validator/src/issuer-request.ts.
//
// The RP faults stay in `FAULTS` (../faults.ts): issuer faults have points and checks of their own, and keeping them
// apart keeps the RP suite's iteration over `FAULT_IDS` unchanged.
import type { IssuerRequestCheck } from './checks';

/** Where an issuer request fault is applied: the WIA, its PoP, the KA, or the key proof of the credential request. */
export type IssuerFaultPoint = 'wia' | 'wia-pop' | 'ka' | 'proof';

export interface IssuerFaultInfo {
  point: IssuerFaultPoint;
  target: IssuerRequestCheck | null;
  /** The difference from the valid message, as the FCAF scenario words it (after "except that" / "only in that"). */
  text: string;
  /** The catalogue objectives (`issuer-test-catalogue.md` section 5.1) whose stimulus the fault is. */
  testCases: string[];
  /**
   * The fault is proven where the SUT requires the KA to carry its `c_nonce` (catalogue `P-DPN`): the valid baseline
   * then sends a KA with the `c_nonce`, and the reference validator requires it (`requireKeyAttestationNonce`).
   */
  requiresKeyAttestationNonce?: true;
  /** The fault needs a value of another issuance: `replay` of the same Wallet Unit, or a `c_nonce` of another session. */
  replay?: 'c_nonce' | 'jti' | 'other-session-c_nonce';
  /**
   * The Wallet Unit the fault is defined for, where it is not `CW-1`: `CW-I` of `WP-I`, whose signers are issued by an
   * intermediate CA, for the faults of that intermediate CA.
   */
  unit?: 'CW-I';
  /**
   * The fault leaves the Provider without a status of the WIA or KA it could check. The status is to be checked "before
   * issuing" (ISSU_21, ISSU_30), which no specification ties to one endpoint: a rejection at any request from the one
   * that first carries the attestation up to the credential request is a rejection of the fault (`faultRequests`).
   */
  beforeIssuing?: true;
  /**
   * A time value at the boundary of the clock tolerance `T_skew` the Provider declares (ICS-14): `within` lies half of
   * `T_skew` inside it and needs a `T_skew` of at least four seconds; `beyond` lies one minute outside it.
   */
  skew?: 'within' | 'beyond';
  /** The fault names a proof type; it does not apply where the credential configuration lists that proof type. */
  proofType?: string;
}

const CA = 'PP_WS_SM_ClientAttestation';
const KA = 'PP_WS_SM_KeyAttestation';
const POP = 'PP_WS_SM_ProofOfPossession';
const ENC = 'PP_WS_SH_Encoding';

const wia = (target: IssuerRequestCheck | null, text: string, ...testCases: string[]): IssuerFaultInfo => ({ point: 'wia', target, text, testCases });
const pop = (target: IssuerRequestCheck | null, text: string, ...testCases: string[]): IssuerFaultInfo => ({ point: 'wia-pop', target, text, testCases });
const ka = (target: IssuerRequestCheck | null, text: string, ...testCases: string[]): IssuerFaultInfo => ({ point: 'ka', target, text, testCases });
const proof = (target: IssuerRequestCheck | null, text: string, ...testCases: string[]): IssuerFaultInfo => ({ point: 'proof', target, text, testCases });

export const ISSUER_FAULTS = {
  // WIA, sent as `OAuth-Client-Attestation` at the token endpoint, and in the authorization code flow first at the
  // pushed authorization request endpoint.
  'wia.missing': wia(
    'wia-format',
    'the requests that authenticate the client (the token request, and in the authorization code flow first the pushed authorization request) carry neither an `OAuth-Client-Attestation` nor an `OAuth-Client-Attestation-PoP` header',
    `${CA}_002_UF`,
  ),
  'wia.signature-bitflip': wia('wia-signature', 'one bit of the signature value of its WIA is flipped', `${CA}_003_UF`),
  'wia.signer-ca-x': wia('wia-trust', 'its WIA is signed by a certificate issued by `CA-X`, which no list of the suite contains', `${CA}_004_UF`),
  'wia.signer-pp-a': wia('wia-trust', "its WIA is signed by a certificate under `PP-A`'s issuance CA in `TL-PID`", `${CA}_004_UF`),
  'wia.signer-ac-a': wia('wia-trust', 'its WIA is signed by a certificate under the anchor of `AC-A` in `TL-AC`', `${CA}_004_UF`),
  'wia.signer-wp-w': wia(
    'wia-trust',
    'its WIA is signed by a certificate under the issuance anchor of the Wallet Provider `WP-W`, whose issuance services are withdrawn: `TL-WP` leaves them out, so it does not publish that anchor',
    `${CA}_005_UF`,
  ),
  // Not a fault since the spec review of 2026-11-20: TS3 sections 2.2.1.2 and 2.2.2.2 bind the anchor to the Trusted
  // List for Wallet Providers, not to one service of the Wallet Provider; `null`, the catalogue expects `INFO`.
  'wia.signer-ka-ca': wia(
    null,
    "its WIA is signed by a certificate under `WP-A`'s KA CA, the anchor `TL-WP` lists for `WP-A`'s key attestations (ServiceName `WP-A WSCD`), not for its Wallet Solution",
    `${CA}_006_UF`,
  ),
  'wia.exp-past': wia('wia-validity', 'its WIA carries an `exp` claim set to the current time minus `T_skew` minus one hour', `${CA}_007_UF`),
  'wia.nbf-future': wia('wia-validity', 'its WIA carries an `nbf` claim set to the current time plus `T_skew` plus one hour', `${CA}_007_UF`),
  'wia.typ-jwt': wia('wia-format', 'the `typ` header of its WIA is `JWT`', `${CA}_011_UF`),
  'wia.es256k': wia('wia-signature', "its WIA is signed with `ES256K` by a key on curve secp256k1, whose certificate is issued under `WP-A`'s WIA anchor and carried in `x5c`", `${CA}_014_UF`),
  'wia.hs256': wia('wia-signature', 'its WIA is protected with `HS256`, keyed with the PEM encoding of the public key of the signing certificate in its `x5c` header', `${CA}_014_UF`),
  'wia.sub-other': wia('wia-client-id', 'the `sub` claim of its WIA is `other-wallet-unit`, while the token request and the PoP carry the `client_id` of the Wallet Unit', `${CA}_010_UF`),
  'wia.maintenance-31-days': wia(null, 'the `exp` member of the `client_status` claim of its WIA, the end of the revocation maintenance period, is 31 days from now (the minimum TS3 section 2.4.2 guarantees a Wallet Unit can present)', `${CA}_015`),
  'wia.maintenance-tomorrow': wia(null, 'the `exp` member of the `client_status` claim of its WIA, the end of the revocation maintenance period, is one day from now', `${CA}_016_UF`),
  'wia.ca-x-status-uri': wia(
    'wia-trust',
    'its WIA is signed by a certificate issued by `CA-X`, and the `uri` of its status reference points to a URL of the Test Status Provider that no other step uses',
    `${ENC}_004_UF`,
  ),
  'wia.status-uri-private': wia(
    'wia-status',
    'the `uri` of the status reference in the `client_status` claim of its WIA is `http://169.254.169.254/latest/meta-data/status`, a link-local address',
    `${ENC}_004_UF`,
  ),
  // Spec review 2026-11-20: the status reference where a product that predates TS3 1.5 reads it (TS3 1.4.1, OpenID4VCI
  // 1.0 Appendix E), so that `PP_WS_SH_Encoding_004_UF` shows what such a product does with a private address. The
  // reference validator reads `client_status` (TS3 1.5), so the claim fails none of its checks.
  'wia.status-uri-private-top-level': wia(
    null,
    'its WIA additionally carries a top-level `status` claim, the place of the status reference before TS3 1.5, whose `status_list.uri` is `http://169.254.169.254/latest/meta-data/status`, a link-local address',
    `${ENC}_004_UF`,
  ),
  'wia.jku-header': wia('wia-signature', 'the header of its WIA additionally carries a `jku` member pointing to the Test Status Provider', `${ENC}_003_UF`),
  'wia.x5u-header': wia('wia-signature', 'the header of its WIA additionally carries an `x5u` member pointing to the Test Status Provider', `${ENC}_003_UF`),

  // Coverage audit of 2026-12-17 (issuer catalogue section 8.5): the signer certificate of the WIA under an anchor
  // `TL-WP` publishes, its `x5c`, its algorithm, serialization and claims.
  'wia.signer-cert-expired': wia('wia-trust', "its WIA is signed by a certificate issued under `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, whose validity period ended one hour ago", `${CA}_017_UF`),
  'wia.signer-cert-not-yet-valid': wia('wia-trust', "its WIA is signed by a certificate issued under `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, whose validity period begins one day from now", `${CA}_017_UF`),
  'wia.signer-cert-bitflip': wia(
    'wia-trust',
    "the signing certificate in the `x5c` header of its WIA is `WP-A`'s valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify; the WIA is signed with the key of that certificate",
    `${CA}_017_UF`,
  ),
  'wia.x5c-missing': wia('wia-format', "its WIA, signed by `WP-A`'s WIA signer, carries no `x5c` header", `${CA}_018_UF`),
  'wia.x5c-other-certificate': wia(
    'wia-signature',
    "its WIA is signed with a newly generated P-256 key, while its `x5c` header carries `WP-A`'s valid WIA signing certificate, which does not hold that key",
    `${CA}_018_UF`,
  ),
  // HAIP 1.0 section 4.4.1 has the wallet leave the trust anchor out of `x5c`; no rule has the Authorization Server
  // refuse a chain that carries it, and the path validates without it: `null`, the catalogue expects `INFO`.
  'wia.x5c-with-anchor': wia(null, "the `x5c` header of its WIA carries, after `WP-A`'s WIA signing certificate, the certificate of the trust anchor that issued it", `${CA}_018_UF`),
  'wia.signer-cert-key-agreement': wia(
    'wia-trust',
    "its WIA is signed by a certificate issued under `WP-A`'s WIA anchor whose key usage extension asserts only `keyAgreement`, not `digitalSignature`",
    `${CA}_018_UF`,
  ),
  'wia.intermediate-missing': {
    ...wia('wia-trust', 'the `x5c` header of its WIA carries the signing certificate only, without the certificate of the intermediate CA `CA-WP-I-INT` that issued it', `${CA}_020_UF`),
    unit: 'CW-I',
  },
  'wia.intermediate-expired': {
    ...wia(
      'wia-trust',
      "its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, expired one day ago; `x5c` carries both certificates",
      `${CA}_020_UF`,
    ),
    unit: 'CW-I',
  },
  // Review of 2026-12-18 (issuer catalogue section 8.9): the rest of the certification path of the WIA (RFC 5280 section 6.1).
  'wia.signer-lookalike-ca': wia(
    'wia-trust',
    "its WIA is signed by a certificate that names `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it",
    `${CA}_017_UF`,
  ),
  'wia.intermediate-not-yet-valid': {
    ...wia('wia-trust', "its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, becomes valid only one day from now; `x5c` carries both certificates", `${CA}_020_UF`),
    unit: 'CW-I',
  },
  'wia.intermediate-bitflip': {
    ...wia(
      'wia-trust',
      'the `x5c` header of its WIA carries the valid signing certificate and the certificate of the intermediate CA `CA-WP-I-INT` with one bit of the signature value of that certificate flipped, so the signature of the anchor `CA-WP-I` on it does not verify',
      `${CA}_020_UF`,
    ),
    unit: 'CW-I',
  },
  'wia.intermediate-lookalike-ca': {
    ...wia(
      'wia-trust',
      'its WIA is signed by a certificate that an intermediate CA issued whose own certificate names the anchor `CA-WP-I` as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it; `x5c` carries both certificates',
      `${CA}_020_UF`,
    ),
    unit: 'CW-I',
  },
  'wia.intermediate-not-ca': {
    ...wia('wia-trust', 'its WIA is signed by a certificate issued, under the anchor `CA-WP-I`, by a certificate whose `basicConstraints` have `cA` false; `x5c` carries both certificates', `${CA}_020_UF`),
    unit: 'CW-I',
  },
  'wia.intermediate-no-cert-sign': {
    ...wia(
      'wia-trust',
      'its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, asserts the key usage `cRLSign` only, not `keyCertSign`; `x5c` carries both certificates',
      `${CA}_020_UF`,
    ),
    unit: 'CW-I',
  },
  'wia.path-length-exceeded': {
    ...wia(
      'wia-trust',
      'its WIA is signed by a certificate at the end of a path of two intermediate CA certificates under the anchor `CA-WP-I`, of which the upper one has a `pathLenConstraint` of 0 and so allows no CA certificate below it; `x5c` carries the three certificates',
      `${CA}_020_UF`,
    ),
    unit: 'CW-I',
  },
  'wia.alg-none': wia('wia-signature', 'its WIA is an unsecured JWT with `alg` `none` and an empty signature, with the `x5c` header of the valid WIA', `${CA}_021_UF`),
  'wia.rs256': wia('wia-signature', "its WIA is signed with `RS256` by an RSA key of 2048 bits, whose certificate is issued under `WP-A`'s WIA anchor and carried in `x5c`", `${CA}_021_UF`),
  'wia.payload-modified': wia('wia-signature', 'the `wallet_version` claim in the payload of its WIA is changed to `1.0.1` after the WIA was signed, and the signature is not renewed', `${CA}_022_UF`),
  'wia.two-part': wia('wia-format', 'its WIA is a JWT of two parts, header and payload, without the signature part and its separator', `${CA}_023_UF`),
  'wia.four-part': wia('wia-format', 'its WIA is the valid JWT with a fourth part appended (`.AAAA`)', `${CA}_023_UF`),
  'wia.cnf-missing': wia('wia-format', 'its WIA carries no `cnf` claim', `${CA}_024_UF`),
  'wia.exp-missing': wia('wia-format', 'its WIA carries no `exp` claim', `${CA}_024_UF`),
  'wia.sub-missing': wia('wia-format', 'its WIA carries no `sub` claim', `${CA}_024_UF`),
  // Attestation-Based Client Auth draft-12 (issuer catalogue section 8.12): `iat` of the Client Attestation JWT is
  // REQUIRED since draft 12 (section 4); it was OPTIONAL in draft 07 (section 5.1).
  'wia.iat-missing': wia('wia-format', 'its WIA carries no `iat` claim', `${CA}_024_UF`),
  'wia.typ-missing': wia('wia-format', 'the header of its WIA has no `typ` member', `${CA}_024_UF`),
  'wia.exp-string': wia('wia-format', 'the `exp` claim of its WIA is its valid value as a JSON string instead of a JSON number', `${CA}_024_UF`),
  'wia.client-status-missing': { ...wia('wia-format', 'its WIA carries no `client_status` claim, and so no status reference', `${CA}_027_UF`), beforeIssuing: true },
  'wia.status-idx-out-of-range': wia(
    'wia-status',
    'the `idx` of the status reference in the `client_status` claim of its WIA is the number of entries of `SL-WP-A`, one beyond its last entry',
    `${CA}_027_UF`,
  ),
  // Recorded (`INFO`): whether the Provider applies the tolerance it declares is its own choice.
  'wia.exp-within-skew': { ...wia(null, 'the `exp` claim of its WIA is the current time minus half of the `T_skew` the Provider declares (ICS-14), so the WIA has expired by less than the declared clock tolerance', `${CA}_029_UF`), skew: 'within' },
  'wia.exp-beyond-skew': { ...wia('wia-validity', 'the `exp` claim of its WIA is the current time minus the `T_skew` the Provider declares (ICS-14) minus one minute', `${CA}_029_UF`), skew: 'beyond' },

  // Proof of possession of the WIA, sent as `OAuth-Client-Attestation-PoP`.
  'wia-pop.missing': pop(
    'wia-pop',
    'the requests that authenticate the client (the token request, and in the authorization code flow first the pushed authorization request) carry the WIA but no `OAuth-Client-Attestation-PoP` header',
    `${CA}_002_UF`,
  ),
  'wia-pop.other-key': pop('wia-pop', "its WIA's PoP is signed with a newly generated P-256 key instead of the key in the WIA's `cnf` claim", `${CA}_008_UF`),
  'wia-pop.aud-other': pop('wia-pop', "the `aud` claim of its WIA's PoP is `https://other-issuer.example`", `${CA}_009_UF`),
  'wia-pop.iat-stale': pop('wia-pop', "the `iat` claim of its WIA's PoP is the current time minus `T_proof` minus `T_skew` minus one hour", `${CA}_009_UF`),
  'wia-pop.jti-replayed': {
    ...pop('wia-pop', "the `jti` claim of its WIA's PoP is the `jti` of the PoP of an earlier token request of the same Wallet Unit", `${CA}_009_UF`),
    replay: 'jti',
  },
  'wia-pop.typ-jwt': pop('wia-pop', "the `typ` header of its WIA's PoP is `JWT`", `${CA}_011_UF`),

  // Coverage audit of 2026-12-17 (issuer catalogue section 8.5).
  'wia-pop.alg-none': pop('wia-pop', "its WIA's PoP is an unsecured JWT with `alg` `none` and an empty signature", `${CA}_021_UF`),
  'wia-pop.hs256': pop('wia-pop', "its WIA's PoP is protected with `HS256`, keyed with the PEM encoding of the public key in the WIA's `cnf` claim", `${CA}_021_UF`),
  'wia-pop.es256k': pop(
    'wia-pop',
    "its WIA's PoP is signed with `ES256K` by a key on curve secp256k1, which its WIA, signed by `WP-A`'s WIA signer, carries in the `cnf` claim",
    `${CA}_021_UF`,
  ),
  'wia-pop.signature-bitflip': pop('wia-pop', "one bit of the signature value of its WIA's PoP is flipped", `${CA}_022_UF`),
  'wia-pop.payload-modified': pop('wia-pop', "the `jti` claim in the payload of its WIA's PoP is replaced by another fresh value after the PoP was signed, and the signature is not renewed", `${CA}_022_UF`),
  'wia-pop.jwk-header': pop(
    'wia-pop',
    "its WIA's PoP is signed with a newly generated P-256 key and carries that key in a `jwk` header, instead of being signed with the key in the WIA's `cnf` claim",
    `${CA}_022_UF`,
  ),
  'wia-pop.two-part': pop('wia-pop', "its WIA's PoP is a JWT of two parts, header and payload, without the signature part and its separator", `${CA}_023_UF`),
  'wia-pop.four-part': pop('wia-pop', "its WIA's PoP is the valid JWT with a fourth part appended (`.AAAA`)", `${CA}_023_UF`),
  'wia-pop.aud-missing': pop('wia-pop', "its WIA's PoP carries no `aud` claim", `${CA}_025_UF`),
  'wia-pop.jti-missing': pop('wia-pop', "its WIA's PoP carries no `jti` claim", `${CA}_025_UF`),
  'wia-pop.iat-missing': pop('wia-pop', "its WIA's PoP carries no `iat` claim", `${CA}_025_UF`),
  // Not a fault since issuer catalogue section 8.12: draft-ietf-oauth-attestation-based-client-auth-12 defines no `iss`
  // claim of the PoP (section 5.1, `aud`, `jti`, `iat` and `challenge`), and its client_id rule compares the `sub` of the
  // Client Attestation JWT only (sections 7.1, item 7, and 7.5). Draft 07 required it (sections 5.2 and 9, items 3 and
  // 13). `null`: the reference validator accepts either PoP, and the catalogue records the outcome (`INFO`).
  'wia-pop.iss-missing': pop(null, "its WIA's PoP carries no `iss` claim", `${CA}_025_UF`),
  'wia-pop.typ-missing': pop('wia-pop', "the header of its WIA's PoP has no `typ` member", `${CA}_025_UF`),
  'wia-pop.iat-string': pop('wia-pop', "the `iat` claim of its WIA's PoP is its valid value as a JSON string instead of a JSON number", `${CA}_025_UF`),
  'wia-pop.iss-other': pop(null, "the `iss` claim of its WIA's PoP is `other-wallet-unit`, while the request and the WIA's `sub` carry the `client_id` of the Wallet Unit", `${CA}_026_UF`),
  'wia-pop.iat-future': pop('wia-pop', "the `iat` claim of its WIA's PoP is the current time plus `T_skew` plus one hour", `${CA}_026_UF`),

  // KA, sent in the `key_attestation` header of the key proof.
  'ka.missing': ka('ka-format', 'its key proof carries no `key_attestation` header', `${KA}_002_UF`),
  'ka.signature-bitflip': ka('ka-signature', 'one bit of the signature value of its KA is flipped', `${KA}_003_UF`, `${KA}_022_UF`),
  'ka.signer-ca-x': ka('ka-trust', 'its KA is signed by a certificate issued by `CA-X`, which no list of the suite contains', `${KA}_004_UF`, `${KA}_022_UF`),
  'ka.signer-pp-a': ka('ka-trust', "its KA is signed by a certificate under `PP-A`'s issuance CA in `TL-PID`", `${KA}_004_UF`, `${KA}_022_UF`),
  'ka.signer-wp-w': ka(
    'ka-trust',
    'its KA is signed by a certificate under the issuance anchor of the Wallet Provider `WP-W`, whose issuance services are withdrawn: `TL-WP` leaves them out, so it does not publish that anchor',
    `${KA}_004_UF`, `${KA}_022_UF`,
  ),
  'ka.signer-wia-ca': ka(
    null,
    "its KA is signed by a certificate under `WP-A`'s WIA CA, the anchor `TL-WP` lists for `WP-A`'s Wallet Solution (ServiceName `WP-A Wallet`), not for its key attestations",
    `${KA}_004_UF`,
  ),
  'ka.exp-past': ka('ka-validity', 'its KA carries an `exp` claim set to the current time minus `T_skew` minus one hour', `${KA}_005_UF`, `${KA}_022_UF`),
  'ka.nonce-other-session': {
    ...ka('ka-nonce', 'its KA carries a `nonce` claim set to a `c_nonce` the SUT issued to another session, fetched from the Nonce Endpoint outside the issuance of the step and presented in no request before', `${KA}_007_UF`, `${KA}_022_UF`),
    replay: 'other-session-c_nonce',
  },
  'ka.nonce-missing': {
    ...ka('ka-nonce', 'its KA carries no `nonce` claim, while the SUT requires the `c_nonce` in it', `${KA}_007_UF`),
    requiresKeyAttestationNonce: true,
  },
  'ka.key-storage-moderate': ka('ka-levels', 'the `key_storage` claim of its KA is `["iso_18045_moderate"]`', `${KA}_010_UF`, `${KA}_024_UF`),
  'ka.key-storage-basic': ka('ka-levels', 'the `key_storage` claim of its KA is `["iso_18045_basic"]`', `${KA}_010_UF`, `${KA}_024_UF`),
  'ka.key-storage-absent': ka('ka-levels', 'its KA carries no `key_storage` claim', `${KA}_010_UF`, `${KA}_024_UF`),
  'ka.user-authentication-moderate': ka('ka-levels', 'the `user_authentication` claim of its KA is `["iso_18045_moderate"]`', `${KA}_010_UF`, `${KA}_024_UF`),
  'ka.user-authentication-basic': ka('ka-levels', 'the `user_authentication` claim of its KA is `["iso_18045_basic"]`', `${KA}_010_UF`, `${KA}_024_UF`),
  'ka.user-authentication-absent': ka('ka-levels', 'its KA carries no `user_authentication` claim', `${KA}_010_UF`, `${KA}_024_UF`),
  'ka.maintenance-31-days': ka(null, 'the `exp` member of the `key_storage_status` claim of its KA, the end of the revocation maintenance period, is 31 days from now (the minimum TS3 section 2.4.2 guarantees a Wallet Unit can present)', `${KA}_011`),
  'ka.typ-jwt': ka('ka-format', 'the `typ` header of its KA is `JWT`', `${KA}_012_UF`, `${KA}_022_UF`),
  'ka.es256k': ka('ka-signature', "its KA is signed with `ES256K` by a key on curve secp256k1, whose certificate is issued under `WP-A`'s KA anchor and carried in `x5c`", `${KA}_012_UF`),
  'ka.other-unit': ka(
    null,
    'it carries a valid KA of the Wallet Unit `CW-2`, and its key proof is signed with a key that KA attests, while the token request carried the WIA of `CW-1`',
    `${KA}_013_UF`,
  ),
  'ka.ca-x-status-uri': ka(
    'ka-trust',
    'its KA is signed by a certificate issued by `CA-X`, and the `uri` of its status reference points to a URL of the Test Status Provider that no other step uses',
    `${ENC}_004_UF`,
  ),
  'ka.status-uri-private': ka(
    'ka-status',
    'the `uri` of the status reference in the `key_storage_status` claim of its KA is `http://169.254.169.254/latest/meta-data/status`, a link-local address',
    `${ENC}_004_UF`,
  ),
  'ka.status-uri-private-top-level': ka(
    null,
    'its KA additionally carries a top-level `status` claim, the place of the status reference before TS3 1.5 (OpenID4VCI 1.0 Appendix D.1), whose `status_list.uri` is `http://169.254.169.254/latest/meta-data/status`, a link-local address',
    `${ENC}_004_UF`,
  ),
  'ka.jku-header': ka('ka-signature', 'the header of its KA additionally carries a `jku` member pointing to the Test Status Provider', `${ENC}_003_UF`),
  'ka.x5u-header': ka('ka-signature', 'the header of its KA additionally carries an `x5u` member pointing to the Test Status Provider', `${ENC}_003_UF`),

  // Coverage audit of 2026-12-17 (issuer catalogue section 8.5): the signer certificate of the KA under an anchor
  // `TL-WP` publishes, its `x5c`, its algorithm, serialization, claims and `nonce`.
  'ka.signer-cert-expired': ka('ka-trust', "its KA is signed by a certificate issued under `WP-A`'s KA anchor, the anchor `TL-WP` publishes, whose validity period ended one hour ago", `${KA}_014_UF`),
  'ka.signer-cert-not-yet-valid': ka('ka-trust', "its KA is signed by a certificate issued under `WP-A`'s KA anchor, the anchor `TL-WP` publishes, whose validity period begins one day from now", `${KA}_014_UF`),
  'ka.signer-cert-bitflip': ka(
    'ka-trust',
    "the signing certificate in the `x5c` header of its KA is `WP-A`'s valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify; the KA is signed with the key of that certificate",
    `${KA}_014_UF`,
  ),
  'ka.x5c-missing': ka('ka-format', "its KA, signed by `WP-A`'s KA signer, carries no `x5c` header", `${KA}_015_UF`),
  'ka.x5c-other-certificate': ka(
    'ka-signature',
    "its KA is signed with a newly generated P-256 key, while its `x5c` header carries `WP-A`'s valid KA signing certificate, which does not hold that key",
    `${KA}_015_UF`,
  ),
  // HAIP 1.0 section 4.5.1 forbids the wallet to put the trust anchor into `x5c`; no rule has the Credential Issuer
  // refuse such a chain, and the path validates without it: `null`, the catalogue expects `INFO`.
  'ka.x5c-with-anchor': ka(null, "the `x5c` header of its KA carries, after `WP-A`'s KA signing certificate, the certificate of the trust anchor that issued it", `${KA}_015_UF`),
  'ka.signer-cert-key-agreement': ka(
    'ka-trust',
    "its KA is signed by a certificate issued under `WP-A`'s KA anchor whose key usage extension asserts only `keyAgreement`, not `digitalSignature`",
    `${KA}_015_UF`,
  ),
  'ka.intermediate-missing': {
    ...ka('ka-trust', 'the `x5c` header of its KA carries the signing certificate only, without the certificate of the intermediate CA `CA-WP-I-INT` that issued it', `${KA}_017_UF`),
    unit: 'CW-I',
  },
  'ka.intermediate-expired': {
    ...ka(
      'ka-trust',
      "its KA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, expired one day ago; `x5c` carries both certificates",
      `${KA}_017_UF`,
    ),
    unit: 'CW-I',
  },
  // Review of 2026-12-18 (issuer catalogue section 8.9): the rest of the certification path of the KA (RFC 5280 section 6.1).
  'ka.signer-lookalike-ca': ka(
    'ka-trust',
    "its KA is signed by a certificate that names `WP-A`'s KA anchor, the anchor `TL-WP` publishes, as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it",
    `${KA}_014_UF`,
  ),
  'ka.intermediate-not-yet-valid': {
    ...ka('ka-trust', "its KA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, becomes valid only one day from now; `x5c` carries both certificates", `${KA}_017_UF`),
    unit: 'CW-I',
  },
  'ka.intermediate-bitflip': {
    ...ka(
      'ka-trust',
      'the `x5c` header of its KA carries the valid signing certificate and the certificate of the intermediate CA `CA-WP-I-INT` with one bit of the signature value of that certificate flipped, so the signature of the anchor `CA-WP-I` on it does not verify',
      `${KA}_017_UF`,
    ),
    unit: 'CW-I',
  },
  'ka.intermediate-lookalike-ca': {
    ...ka(
      'ka-trust',
      'its KA is signed by a certificate that an intermediate CA issued whose own certificate names the anchor `CA-WP-I` as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it; `x5c` carries both certificates',
      `${KA}_017_UF`,
    ),
    unit: 'CW-I',
  },
  'ka.intermediate-not-ca': {
    ...ka('ka-trust', 'its KA is signed by a certificate issued, under the anchor `CA-WP-I`, by a certificate whose `basicConstraints` have `cA` false; `x5c` carries both certificates', `${KA}_017_UF`),
    unit: 'CW-I',
  },
  'ka.intermediate-no-cert-sign': {
    ...ka(
      'ka-trust',
      'its KA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, asserts the key usage `cRLSign` only, not `keyCertSign`; `x5c` carries both certificates',
      `${KA}_017_UF`,
    ),
    unit: 'CW-I',
  },
  'ka.path-length-exceeded': {
    ...ka(
      'ka-trust',
      'its KA is signed by a certificate at the end of a path of two intermediate CA certificates under the anchor `CA-WP-I`, of which the upper one has a `pathLenConstraint` of 0 and so allows no CA certificate below it; `x5c` carries the three certificates',
      `${KA}_017_UF`,
    ),
    unit: 'CW-I',
  },
  'ka.alg-none': ka('ka-signature', 'its KA is an unsecured JWT with `alg` `none` and an empty signature, with the `x5c` header of the valid KA', `${KA}_018_UF`, `${KA}_022_UF`),
  'ka.hs256': ka('ka-signature', 'its KA is protected with `HS256`, keyed with the PEM encoding of the public key of the signing certificate in its `x5c` header', `${KA}_018_UF`),
  'ka.rs256': ka('ka-signature', "its KA is signed with `RS256` by an RSA key of 2048 bits, whose certificate is issued under `WP-A`'s KA anchor and carried in `x5c`", `${KA}_018_UF`),
  'ka.payload-modified': ka('ka-signature', 'the `certification` claim in the payload of its KA is changed after the KA was signed, and the signature is not renewed', `${KA}_018_UF`),
  'ka.two-part': ka('ka-format', 'its KA is a JWT of two parts, header and payload, without the signature part and its separator', `${KA}_018_UF`),
  'ka.four-part': ka('ka-format', 'its KA is the valid JWT with a fourth part appended (`.AAAA`)', `${KA}_018_UF`),
  'ka.typ-missing': ka('ka-format', 'the header of its KA has no `typ` member', `${KA}_018_UF`),
  'ka.iat-missing': ka('ka-format', 'its KA carries no `iat` claim', `${KA}_019_UF`),
  'ka.exp-missing': ka('ka-format', 'its KA carries no `exp` claim', `${KA}_019_UF`),
  'ka.attested-keys-missing': ka('ka-format', 'its KA carries no `attested_keys` claim', `${KA}_019_UF`),
  'ka.exp-string': ka('ka-format', 'the `exp` claim of its KA is its valid value as a JSON string instead of a JSON number', `${KA}_019_UF`),
  'ka.iat-string': ka('ka-format', 'the `iat` claim of its KA is its valid value as a JSON string instead of a JSON number', `${KA}_019_UF`),
  'ka.iat-future': ka('ka-validity', 'the `iat` claim of its KA is the current time plus `T_skew` plus one hour, and its `exp` 30 days later', `${KA}_019_UF`, `${KA}_022_UF`),
  'ka.key-storage-status-missing': { ...ka('ka-format', 'its KA carries no `key_storage_status` claim, and so no status reference', `${KA}_020_UF`), beforeIssuing: true },
  'ka.status-idx-out-of-range': ka(
    'ka-status',
    'the `idx` of the status reference in the `key_storage_status` claim of its KA is the number of entries of `SL-WP-A`, one beyond its last entry',
    `${KA}_020_UF`,
  ),
  'ka.nonce-random': {
    ...ka('ka-nonce', 'its KA carries a `nonce` claim set to a random value the SUT never issued', `${KA}_022_UF`),
    requiresKeyAttestationNonce: true,
  },
  'ka.nonce-replayed': {
    ...ka('ka-nonce', 'its KA carries a `nonce` claim set to the `c_nonce` of an earlier, answered credential request of the same Wallet Unit', `${KA}_022_UF`),
    requiresKeyAttestationNonce: true,
    replay: 'c_nonce',
  },
  // Recorded (`INFO`): whether the Provider applies the tolerance it declares is its own choice.
  'ka.exp-within-skew': { ...ka(null, 'the `exp` claim of its KA is the current time minus half of the `T_skew` the Provider declares (ICS-14), so the KA has expired by less than the declared clock tolerance', `${KA}_025_UF`), skew: 'within' },
  'ka.exp-beyond-skew': { ...ka('ka-validity', 'the `exp` claim of its KA is the current time minus the `T_skew` the Provider declares (ICS-14) minus one minute', `${KA}_025_UF`), skew: 'beyond' },

  // Key proof (`openid4vci-proof+jwt`) of the credential request.
  'proof.signature-bitflip': proof('proof-signature', 'one bit of the signature value of its key proof is flipped', `${POP}_001_UF`),
  'proof.alg-none': proof('proof-signature', 'its key proof is an unsecured JWT with `alg` `none` and an empty signature', `${POP}_002_UF`),
  'proof.hs256': proof('proof-signature', 'its key proof is protected with `HS256`, keyed with the PEM encoding of the public key in its `jwk` header', `${POP}_002_UF`),
  'proof.es256k': proof(
    'proof-signature',
    "its key proof is signed with `ES256K` by a key on curve secp256k1, which its `jwk` header carries and its KA, signed by `WP-A`'s KA signer, attests",
    `${POP}_002_UF`,
  ),
  'proof.typ-jwt': proof('proof-format', 'the `typ` header of its key proof is `JWT`', `${POP}_003_UF`),
  'proof.typ-missing': proof('proof-format', 'the header of its key proof has no `typ` member', `${POP}_003_UF`),
  'proof.aud-other': proof('proof-claims', 'the `aud` claim of its key proof is `https://other-issuer.example`', `${POP}_004_UF`),
  'proof.aud-missing': proof('proof-claims', 'its key proof carries no `aud` claim', `${POP}_004_UF`),
  'proof.nonce-missing': proof('proof-nonce', 'its key proof carries no `nonce` claim', `${POP}_005_UF`),
  'proof.nonce-random': proof('proof-nonce', 'the `nonce` claim of its key proof is a random value the SUT never issued', `${POP}_005_UF`),
  'proof.nonce-replayed': {
    ...proof('proof-nonce', 'the `nonce` claim of its key proof is the `c_nonce` of an earlier, answered credential request of the same Wallet Unit', `${POP}_005_UF`),
    replay: 'c_nonce',
  },
  'proof.iat-past': proof('proof-claims', 'the `iat` claim of its key proof is the current time minus `T_proof` minus one hour', `${POP}_006_UF`),
  'proof.iat-future': proof('proof-claims', 'the `iat` claim of its key proof is the current time plus `T_skew` plus one hour', `${POP}_006_UF`),
  'proof.iss-other': proof('proof-claims', 'the `iss` claim of its key proof is `other-wallet-unit` instead of the `client_id`', `${POP}_007_UF`),
  'proof.jwk-private': proof('proof-key', 'the `jwk` header of its key proof additionally carries the private key member `d`', `${POP}_008_UF`),
  'proof.jwk-and-x5c': proof('proof-key', 'the header of its key proof carries an `x5c` member with a certificate under `CA-X` next to `jwk`', `${POP}_008_UF`),
  'proof.off-curve': proof('proof-key', 'the `jwk` header of its key proof holds coordinates that are not a point on P-256', `${POP}_009_UF`),
  'proof.p521': proof(
    'proof-signature',
    "its key proof is signed with `ES512` by a key on curve P-521, which its `jwk` header carries and its KA, signed by `WP-A`'s KA signer, attests, while the SUT advertises `ES256` only",
    `${POP}_009_UF`,
  ),
  'proof.key-not-attested': proof('proof-key-attested', 'its key proof is signed with a newly generated P-256 key, carried in its `jwk` header, that its KA does not attest', `${KA}_006_UF`),
  'proof.jku-header': proof('proof-key', 'the header of its key proof additionally carries a `jku` member pointing to the Test Status Provider', `${ENC}_003_UF`),
  'proof.kid-url': proof('proof-key', 'the header of its key proof additionally carries a `kid` member whose value is a URL of the Test Status Provider', `${ENC}_003_UF`),

  // Coverage audit of 2026-12-17 (issuer catalogue section 8.5): the `proofs` member of the credential request
  // (OpenID4VCI 1.0 section 8.2) and the serialization, integrity and `iat` of the key proof.
  'proof.proofs-missing': proof('proofs', 'its credential request carries no `proofs` member, for a configuration that lists `proof_types_supported`', `${POP}_011_UF`),
  'proof.proofs-jwt-empty': proof('proofs', 'the `jwt` member of the `proofs` of its credential request is an empty array', `${POP}_011_UF`),
  'proof.proofs-not-object': proof('proofs', 'the `proofs` member of its credential request is the key proof as a JSON string, not an object', `${POP}_012_UF`),
  'proof.proofs-jwt-not-array': proof('proofs', 'the `jwt` member of the `proofs` of its credential request is the key proof as a JSON string, not an array', `${POP}_012_UF`),
  'proof.proofs-jwt-element-not-string': proof('proofs', 'the element of the `jwt` array in the `proofs` of its credential request is a JSON object `{"jwt": "<key proof>"}`, not a string', `${POP}_012_UF`),
  'proof.type-unknown': proof('proofs', 'the `proofs` member of its credential request carries the key proof under the name `unknown_proof_type`, which OpenID4VCI does not define, instead of `jwt`', `${POP}_012_UF`),
  'proof.type-unadvertised': {
    ...proof('proofs', 'the `proofs` member of its credential request carries the key proof under the name `di_vp`, a proof type of OpenID4VCI 1.0 Appendix F.2 that the credential configuration does not list in `proof_types_supported`, instead of `jwt`', `${POP}_012_UF`),
    proofType: 'di_vp',
  },
  'proof.jwt-and-attestation': {
    ...proof('proofs', 'the `proofs` member of its credential request carries two proof types: the valid key proof under `jwt` and its KA, which carries the `c_nonce`, under `attestation`', `${POP}_012_UF`),
    requiresKeyAttestationNonce: true,
  },
  'proof.two-part': proof('proof-format', 'its key proof is a JWT of two parts, header and payload, without the signature part and its separator', `${POP}_013_UF`),
  'proof.four-part': proof('proof-format', 'its key proof is the valid JWT with a fourth part appended (`.AAAA`)', `${POP}_013_UF`),
  'proof.payload-modified': proof('proof-signature', 'the `iat` claim in the payload of its key proof is increased by one second after the proof was signed, and the signature is not renewed', `${POP}_013_UF`),
  'proof.jwk-not-signing-key': proof(
    'proof-signature',
    'its key proof is signed with a newly generated P-256 key, while its `jwk` header carries the key its KA attests',
    `${POP}_013_UF`,
  ),
  'proof.iat-missing': proof('proof-claims', 'its key proof carries no `iat` claim', `${POP}_014_UF`),
  'proof.iat-string': proof('proof-claims', 'the `iat` claim of its key proof is its valid value as a JSON string instead of a JSON number', `${POP}_014_UF`),
  // Recorded (`INFO`): whether the Provider applies the tolerance it declares is its own choice.
  'proof.iat-within-skew': { ...proof(null, 'the `iat` claim of its key proof is the current time plus half of the `T_skew` the Provider declares (ICS-14), in the future by less than the declared clock tolerance', `${POP}_014_UF`), skew: 'within' },
  'proof.iat-beyond-skew': { ...proof('proof-claims', 'the `iat` claim of its key proof is the current time plus the `T_skew` the Provider declares (ICS-14) plus one minute', `${POP}_014_UF`), skew: 'beyond' },
} as const satisfies Record<string, IssuerFaultInfo>;

export type IssuerFaultId = keyof typeof ISSUER_FAULTS;

export const ISSUER_FAULT_IDS = Object.keys(ISSUER_FAULTS) as IssuerFaultId[];

export function issuerFaultInfo(id: IssuerFaultId): IssuerFaultInfo {
  const info = ISSUER_FAULTS[id] as IssuerFaultInfo | undefined;
  if (!info) throw new Error(`unknown issuer fault ${id}`);
  return info;
}

/**
 * Every stimulus of the catalogue tables `PP_WS_SM_ClientAttestation`, `PP_WS_SM_KeyAttestation` and
 * `PP_WS_SM_ProofOfPossession` (and the `PP_WS_SH_Encoding` stimuli the design puts at these points): the faults that
 * implement it, or why it is not a fault of this layer.
 */
export interface IssuerStimulus {
  testCase: string;
  stimulus: string;
  faults: IssuerFaultId[];
  /** Why the stimulus has no fault here, and where it is implemented instead. */
  leftOut?: string;
}

const VALID = 'the valid issuance (no fault): every valid artifact of every Wallet Unit passes every check';
const STATUS_LIST =
  'a Status List Token fault of the RP harness served as `SL-WP-A` (design section 5.2): the checks are the existing status list checks, applied by the `status-list` point';
const REVOCATION = 'a `wallet-event` step, not a fault: the Test Wallet Provider revokes the entry in `SL-WP-A`; `wia-status` / `ka-status` fail on it (shown in the self-validation)';
const BATCH = 'the batch faults `batch.over-size`, `batch.one-bad-proof` and `batch.same-key-twice` of `SESSION_FAULTS` (./session-faults.ts)';
const OUTPUT = 'a `CONF` check of the issued credential (`holder-binding` of `OBS-CRED`, issue 17), not of the request';
const VALID_CW_I = 'the valid issuance of `CW-I` (no fault): the WIA and KA of `WP-I`, whose signers an intermediate CA issued, pass every check';
const SUSPENSION =
  'a `wallet-event` step, not a fault: the Test Wallet Provider sets the entry to 0x02 (SUSPENDED) in a two-bit version of `SL-WP-A`; `wia-status` / `ka-status` fail on it (shown in the self-validation)';

export const ISSUER_REQUEST_STIMULI: IssuerStimulus[] = [
  { testCase: `${CA}_001`, stimulus: 'SCN-I', faults: [], leftOut: VALID },
  { testCase: `${CA}_002_UF`, stimulus: 'Omit both headers', faults: ['wia.missing'] },
  { testCase: `${CA}_002_UF`, stimulus: 'omit PoP', faults: ['wia-pop.missing'] },
  { testCase: `${CA}_003_UF`, stimulus: 'Corrupt signature', faults: ['wia.signature-bitflip'] },
  { testCase: `${CA}_004_UF`, stimulus: '(a) `CA-X`', faults: ['wia.signer-ca-x'] },
  { testCase: `${CA}_004_UF`, stimulus: "(b) `PP-A`'s issuance CA in `TL-PID`", faults: ['wia.signer-pp-a'] },
  { testCase: `${CA}_004_UF`, stimulus: '(c) `AC-A`', faults: ['wia.signer-ac-a'] },
  { testCase: `${CA}_005_UF`, stimulus: 'Signed under `WP-W`', faults: ['wia.signer-wp-w'] },
  { testCase: `${CA}_006_UF`, stimulus: 'Wrong service anchor', faults: ['wia.signer-ka-ca'] },
  { testCase: `${CA}_007_UF`, stimulus: '`exp` past', faults: ['wia.exp-past'] },
  { testCase: `${CA}_007_UF`, stimulus: '`nbf` future (beyond `T_skew`)', faults: ['wia.nbf-future'] },
  { testCase: `${CA}_008_UF`, stimulus: 'Other key', faults: ['wia-pop.other-key'] },
  { testCase: `${CA}_009_UF`, stimulus: 'wrong `aud`', faults: ['wia-pop.aud-other'] },
  { testCase: `${CA}_009_UF`, stimulus: 'stale `iat`', faults: ['wia-pop.iat-stale'] },
  { testCase: `${CA}_009_UF`, stimulus: 'replayed `jti`', faults: ['wia-pop.jti-replayed'] },
  { testCase: `${CA}_010_UF`, stimulus: 'Other `client_id`', faults: ['wia.sub-other'] },
  { testCase: `${CA}_011_UF`, stimulus: '`typ` `JWT` (WIA or PoP)', faults: ['wia.typ-jwt', 'wia-pop.typ-jwt'] },
  { testCase: `${CA}_012_UF`, stimulus: 'Status set in `SL-WP-A`', faults: [], leftOut: REVOCATION },
  { testCase: `${CA}_013_UF`, stimulus: "Each TSP mutation of the RP catalogue's `RP_PP_SM_Revocation`", faults: [], leftOut: STATUS_LIST },
  { testCase: `${CA}_014_UF`, stimulus: 'ES256K', faults: ['wia.es256k'] },
  { testCase: `${CA}_014_UF`, stimulus: 'HS256', faults: ['wia.hs256'] },
  { testCase: `${CA}_015`, stimulus: 'WIA with maintenance period ending in 31 days', faults: ['wia.maintenance-31-days'] },
  { testCase: `${CA}_016_UF`, stimulus: 'Maintenance period ending tomorrow', faults: ['wia.maintenance-tomorrow'] },

  { testCase: `${CA}_017_UF`, stimulus: 'Signer certificate expired; not yet valid; its signature broken', faults: ['wia.signer-cert-expired', 'wia.signer-cert-not-yet-valid', 'wia.signer-cert-bitflip'] },
  { testCase: `${CA}_017_UF`, stimulus: 'issued by a CA with the name of the anchor and another key', faults: ['wia.signer-lookalike-ca'] },
  { testCase: `${CA}_018_UF`, stimulus: 'No `x5c`; `x5c` of another key', faults: ['wia.x5c-missing', 'wia.x5c-other-certificate'] },
  { testCase: `${CA}_018_UF`, stimulus: 'trust anchor in `x5c`; key usage without `digitalSignature`', faults: ['wia.x5c-with-anchor', 'wia.signer-cert-key-agreement'] },
  { testCase: `${CA}_019`, stimulus: 'SCN-I with `CW-I`', faults: [], leftOut: VALID_CW_I },
  { testCase: `${CA}_020_UF`, stimulus: 'Intermediate CA certificate missing; expired', faults: ['wia.intermediate-missing', 'wia.intermediate-expired'] },
  {
    testCase: `${CA}_020_UF`,
    stimulus: 'Intermediate CA certificate not yet valid; its signature broken; issued by a CA with the name of the anchor; without `cA`; without `keyCertSign`; path length exceeded',
    faults: ['wia.intermediate-not-yet-valid', 'wia.intermediate-bitflip', 'wia.intermediate-lookalike-ca', 'wia.intermediate-not-ca', 'wia.intermediate-no-cert-sign', 'wia.path-length-exceeded'],
  },
  { testCase: `${CA}_021_UF`, stimulus: 'WIA `none`, RS256; PoP `none`, HS256, ES256K', faults: ['wia.alg-none', 'wia.rs256', 'wia-pop.alg-none', 'wia-pop.hs256', 'wia-pop.es256k'] },
  { testCase: `${CA}_022_UF`, stimulus: 'Payload changed after signing; PoP signature corrupted; PoP key in a `jwk` header', faults: ['wia.payload-modified', 'wia-pop.signature-bitflip', 'wia-pop.payload-modified', 'wia-pop.jwk-header'] },
  { testCase: `${CA}_023_UF`, stimulus: 'Two parts; four parts', faults: ['wia.two-part', 'wia.four-part', 'wia-pop.two-part', 'wia-pop.four-part'] },
  { testCase: `${CA}_024_UF`, stimulus: 'WIA without `cnf`, `exp`, `sub`, `typ`; `exp` as a string', faults: ['wia.cnf-missing', 'wia.exp-missing', 'wia.sub-missing', 'wia.typ-missing', 'wia.exp-string'] },
  { testCase: `${CA}_024_UF`, stimulus: 'WIA without `iat` (draft 12, §8.12)', faults: ['wia.iat-missing'] },
  { testCase: `${CA}_025_UF`, stimulus: 'PoP without `aud`, `jti`, `iat`, `iss`, `typ`; `iat` as a string', faults: ['wia-pop.aud-missing', 'wia-pop.jti-missing', 'wia-pop.iat-missing', 'wia-pop.iss-missing', 'wia-pop.typ-missing', 'wia-pop.iat-string'] },
  { testCase: `${CA}_026_UF`, stimulus: 'PoP `iss` other than the `client_id`; `iat` in the future', faults: ['wia-pop.iss-other', 'wia-pop.iat-future'] },
  { testCase: `${CA}_027_UF`, stimulus: 'No `client_status`; `idx` beyond the list', faults: ['wia.client-status-missing', 'wia.status-idx-out-of-range'] },
  { testCase: `${CA}_028_UF`, stimulus: 'Status set to suspended in `SL-WP-A`', faults: [], leftOut: SUSPENSION },
  { testCase: `${CA}_029_UF`, stimulus: '`exp` past by half of `T_skew`; by `T_skew` plus one minute', faults: ['wia.exp-within-skew', 'wia.exp-beyond-skew'] },

  { testCase: `${KA}_001`, stimulus: "SCN-I; KA in the proof's `key_attestation` header", faults: [], leftOut: VALID },
  {
    testCase: `${KA}_001`,
    stimulus: 'KA as `attestation` proof type where supported',
    faults: [],
    leftOut: 'not a fault: the valid KA sent alone as proof type `attestation` (`IssuanceAction.proofType`), step 2 of the test case',
  },
  { testCase: `${KA}_002_UF`, stimulus: 'Omit KA', faults: ['ka.missing'] },
  { testCase: `${KA}_003_UF`, stimulus: 'Corrupt signature', faults: ['ka.signature-bitflip'] },
  { testCase: `${KA}_004_UF`, stimulus: '(a) `CA-X`', faults: ['ka.signer-ca-x'] },
  { testCase: `${KA}_004_UF`, stimulus: '(b) `PP-A`', faults: ['ka.signer-pp-a'] },
  { testCase: `${KA}_004_UF`, stimulus: '(c) `WP-W`', faults: ['ka.signer-wp-w'] },
  { testCase: `${KA}_004_UF`, stimulus: "(d) `WP-A`'s WIA CA", faults: ['ka.signer-wia-ca'] },
  { testCase: `${KA}_005_UF`, stimulus: '`exp` past', faults: ['ka.exp-past'] },
  { testCase: `${KA}_006_UF`, stimulus: 'Fresh key', faults: ['proof.key-not-attested'] },
  { testCase: `${KA}_007_UF`, stimulus: 'Nonce from another session', faults: ['ka.nonce-other-session'] },
  { testCase: `${KA}_007_UF`, stimulus: 'no nonce', faults: ['ka.nonce-missing'] },
  { testCase: `${KA}_008_UF`, stimulus: 'Status set in `SL-WP-A`', faults: [], leftOut: REVOCATION },
  { testCase: `${KA}_009_UF`, stimulus: 'As `ClientAttestation_013_UF`', faults: [], leftOut: STATUS_LIST },
  {
    testCase: `${KA}_010_UF`,
    stimulus: '`iso_18045_moderate`; `iso_18045_basic`; absent',
    faults: ['ka.key-storage-moderate', 'ka.key-storage-basic', 'ka.key-storage-absent', 'ka.user-authentication-moderate', 'ka.user-authentication-basic', 'ka.user-authentication-absent'],
  },
  { testCase: `${KA}_011`, stimulus: 'KA maintenance period ending in 31 days', faults: ['ka.maintenance-31-days'] },
  { testCase: `${KA}_012_UF`, stimulus: '`typ` `JWT`', faults: ['ka.typ-jwt'] },
  { testCase: `${KA}_012_UF`, stimulus: 'ES256K', faults: ['ka.es256k'] },
  { testCase: `${KA}_013_UF`, stimulus: 'KA of `CW-2`, WIA of `CW-1`', faults: ['ka.other-unit'] },

  { testCase: `${KA}_014_UF`, stimulus: 'Signer certificate expired; not yet valid; its signature broken', faults: ['ka.signer-cert-expired', 'ka.signer-cert-not-yet-valid', 'ka.signer-cert-bitflip'] },
  { testCase: `${KA}_014_UF`, stimulus: 'issued by a CA with the name of the anchor and another key', faults: ['ka.signer-lookalike-ca'] },
  { testCase: `${KA}_015_UF`, stimulus: 'No `x5c`; `x5c` of another key', faults: ['ka.x5c-missing', 'ka.x5c-other-certificate'] },
  { testCase: `${KA}_015_UF`, stimulus: 'trust anchor in `x5c`; key usage without `digitalSignature`', faults: ['ka.x5c-with-anchor', 'ka.signer-cert-key-agreement'] },
  { testCase: `${KA}_016`, stimulus: 'SCN-I with `CW-I`', faults: [], leftOut: VALID_CW_I },
  { testCase: `${KA}_017_UF`, stimulus: 'Intermediate CA certificate missing; expired', faults: ['ka.intermediate-missing', 'ka.intermediate-expired'] },
  {
    testCase: `${KA}_017_UF`,
    stimulus: 'Intermediate CA certificate not yet valid; its signature broken; issued by a CA with the name of the anchor; without `cA`; without `keyCertSign`; path length exceeded',
    faults: ['ka.intermediate-not-yet-valid', 'ka.intermediate-bitflip', 'ka.intermediate-lookalike-ca', 'ka.intermediate-not-ca', 'ka.intermediate-no-cert-sign', 'ka.path-length-exceeded'],
  },
  { testCase: `${KA}_018_UF`, stimulus: '`none`, HS256, RS256; payload changed after signing; two parts, four parts; no `typ`', faults: ['ka.alg-none', 'ka.hs256', 'ka.rs256', 'ka.payload-modified', 'ka.two-part', 'ka.four-part', 'ka.typ-missing'] },
  { testCase: `${KA}_019_UF`, stimulus: 'KA without `iat`, `exp`, `attested_keys`; `exp`, `iat` as a string; `iat` in the future', faults: ['ka.iat-missing', 'ka.exp-missing', 'ka.attested-keys-missing', 'ka.exp-string', 'ka.iat-string', 'ka.iat-future'] },
  { testCase: `${KA}_020_UF`, stimulus: 'No `key_storage_status`; `idx` beyond the list', faults: ['ka.key-storage-status-missing', 'ka.status-idx-out-of-range'] },
  { testCase: `${KA}_021_UF`, stimulus: 'Status set to suspended in `SL-WP-A`', faults: [], leftOut: SUSPENSION },
  {
    testCase: `${KA}_022_UF`,
    stimulus: 'As the `attestation` proof type: corrupt signature; `CA-X`, `PP-A`, `WP-W`; `exp` past; `iat` in the future; `typ` `JWT`; `none`; nonce random, of another session, replayed',
    faults: ['ka.signature-bitflip', 'ka.signer-ca-x', 'ka.signer-pp-a', 'ka.signer-wp-w', 'ka.exp-past', 'ka.iat-future', 'ka.typ-jwt', 'ka.alg-none', 'ka.nonce-random', 'ka.nonce-other-session', 'ka.nonce-replayed'],
  },
  { testCase: `${KA}_023_UF`, stimulus: 'As the `attestation` proof type: status set in `SL-WP-A`', faults: [], leftOut: REVOCATION },
  {
    testCase: `${KA}_024_UF`,
    stimulus: 'As the `attestation` proof type: `iso_18045_moderate`; `iso_18045_basic`; absent',
    faults: ['ka.key-storage-moderate', 'ka.key-storage-basic', 'ka.key-storage-absent', 'ka.user-authentication-moderate', 'ka.user-authentication-basic', 'ka.user-authentication-absent'],
  },
  { testCase: `${KA}_025_UF`, stimulus: '`exp` past by half of `T_skew`; by `T_skew` plus one minute', faults: ['ka.exp-within-skew', 'ka.exp-beyond-skew'] },

  { testCase: `${POP}_001_UF`, stimulus: 'Corrupt signature', faults: ['proof.signature-bitflip'] },
  { testCase: `${POP}_002_UF`, stimulus: '`none`; HS256; ES256K', faults: ['proof.alg-none', 'proof.hs256', 'proof.es256k'] },
  { testCase: `${POP}_003_UF`, stimulus: '`JWT`; absent', faults: ['proof.typ-jwt', 'proof.typ-missing'] },
  { testCase: `${POP}_004_UF`, stimulus: 'Other issuer; absent', faults: ['proof.aud-other', 'proof.aud-missing'] },
  { testCase: `${POP}_005_UF`, stimulus: 'Missing; random; replay a used proof', faults: ['proof.nonce-missing', 'proof.nonce-random', 'proof.nonce-replayed'] },
  { testCase: `${POP}_006_UF`, stimulus: '`iat` −1 h; +1 h', faults: ['proof.iat-past', 'proof.iat-future'] },
  { testCase: `${POP}_007_UF`, stimulus: 'Other `iss`', faults: ['proof.iss-other'] },
  { testCase: `${POP}_008_UF`, stimulus: '`jwk` with `d`; `jwk` and `x5c`', faults: ['proof.jwk-private', 'proof.jwk-and-x5c'] },
  { testCase: `${POP}_009_UF`, stimulus: 'Off-curve point; P-521 if not advertised', faults: ['proof.off-curve', 'proof.p521'] },
  { testCase: `${POP}_010`, stimulus: 'SCN-I', faults: [], leftOut: OUTPUT },

  { testCase: `${POP}_011_UF`, stimulus: 'No `proofs`; empty `proofs.jwt`', faults: ['proof.proofs-missing', 'proof.proofs-jwt-empty'] },
  {
    testCase: `${POP}_012_UF`,
    stimulus: '`proofs` not an object; `proofs.jwt` not an array; element not a string; unknown proof type; proof type not listed; `jwt` and `attestation`',
    faults: ['proof.proofs-not-object', 'proof.proofs-jwt-not-array', 'proof.proofs-jwt-element-not-string', 'proof.type-unknown', 'proof.type-unadvertised', 'proof.jwt-and-attestation'],
  },
  { testCase: `${POP}_013_UF`, stimulus: 'Two parts; four parts; payload changed after signing; `jwk` not the signing key', faults: ['proof.two-part', 'proof.four-part', 'proof.payload-modified', 'proof.jwk-not-signing-key'] },
  { testCase: `${POP}_014_UF`, stimulus: 'No `iat`; `iat` as a string; `iat` ahead by half of `T_skew`; by `T_skew` plus one minute', faults: ['proof.iat-missing', 'proof.iat-string', 'proof.iat-within-skew', 'proof.iat-beyond-skew'] },
  // Catalogue section 8.6: the lifetime of a `c_nonce` is a session fault, since the step waits between the nonce and the token request.
  {
    testCase: `${POP}_015_UF`,
    stimulus: 'Nonce request; wait the declared lifetime; credential request with that `c_nonce`',
    faults: [],
    leftOut: 'the session fault `proof.nonce-expired` (`SESSION_FAULTS`, ./session-faults.ts), which fails `proof-nonce` once the declared lifetime of the `c_nonce` has passed',
  },

  { testCase: `${ENC}_003_UF`, stimulus: '`jku`, `x5u` or a `kid` URL in a proof, WIA or KA header', faults: ['wia.jku-header', 'wia.x5u-header', 'ka.jku-header', 'ka.x5u-header', 'proof.jku-header', 'proof.kid-url'] },
  { testCase: `${ENC}_004_UF`, stimulus: 'WIA by `CA-X` with `uri` = TSP', faults: ['wia.ca-x-status-uri', 'ka.ca-x-status-uri'] },
  { testCase: `${ENC}_004_UF`, stimulus: '`uri` = `http://169.254.169.254/…`', faults: ['wia.status-uri-private', 'ka.status-uri-private', 'wia.status-uri-private-top-level', 'ka.status-uri-private-top-level'] },

  { testCase: 'PP_WS_IA_Batch', stimulus: 'one bad proof; one key twice; `batch_size` + 1 proofs', faults: [], leftOut: BATCH },
];
