// The named faults of the baseline (harness design section 4.3). Each one is applied after a valid build, at one point
// of the artifact chain and to one format, and must fail exactly its `target` check of the reference validator and no other (section 7);
// `null` marks a variant that must pass every check. `text` is the FCAF wording of the difference, so a test case
// names a fault and describes it in one place. The implementations are in packages/forge/src/faults.
import type { CheckId } from './checks';
import type { DefaultQueryId } from './rp/adapter';
import type { Flow } from './rp/definition';

/**
 * Where a fault is applied: the issued credential, the status list or identifier list the Test Status Provider serves,
 * the presentation the Conformance Wallet builds for the request (KB-JWT, DeviceAuth), or the Authorization Response.
 */
export type FaultPoint = 'credential' | 'status-list' | 'identifier-list' | 'presentation' | 'response' | 'trust-list' | 'request' | 'vp-token';

/** The artifact format a fault applies to: a credential format, or the format of a status or identifier list. */
export type FaultFormat = 'dc+sd-jwt' | 'mso_mdoc' | 'jwt' | 'cwt' | 'lote' | 'trusted-list';

export interface FaultInfo {
  point: FaultPoint;
  /** The format of the artifact at `point`; left out for response faults, which apply to every credential format. */
  format?: FaultFormat;
  target: CheckId | null;
  /** The difference from the valid artifact, as the FCAF scenario words it (after "except that" / "only in that"). */
  text: string;
  /** The presentation flow a response or presentation fault belongs to; left out when it applies to both. */
  flow?: Flow;
  /**
   * The curve of the Conformance Wallet key the credential is bound to, when it is not P-256: the device authentication
   * faults with `ES256K` need a credential bound to a key on secp256k1.
   */
  holderCurve?: 'secp256k1';
  /**
   * The entity of `default_trust_configuration_rp` that must issue the credential, when it is not `PP-A`: the faults of
   * the certificate path with an intermediate CA need `PP-I`, whose signers are under one.
   */
  issuer?: string;
  /**
   * The default query a presentation with the fault must answer, when it is not `default_query_pid`: the attribute
   * variants of the PID are presented for the query that requests the changed attributes (`RP_WS_DM_*`).
   */
  query?: DefaultQueryId;
}

const credential = (target: CheckId | null, text: string): FaultInfo => ({ point: 'credential', format: 'dc+sd-jwt', target, text });
const mdoc = (target: CheckId | null, text: string): FaultInfo => ({ point: 'credential', format: 'mso_mdoc', target, text });
const statusList = (target: CheckId | null, text: string): FaultInfo => ({ point: 'status-list', format: 'jwt', target, text });
const statusListCwt = (target: CheckId | null, text: string): FaultInfo => ({ point: 'status-list', format: 'cwt', target, text });
const identifierList = (target: CheckId | null, text: string): FaultInfo => ({ point: 'identifier-list', format: 'cwt', target, text });
const response = (target: CheckId | null, text: string, flow?: Flow): FaultInfo => ({ point: 'response', target, text, ...(flow ? { flow } : {}) });
const lote = (target: CheckId | null, text: string): FaultInfo => ({ point: 'trust-list', format: 'lote', target, text });
const trustedList = (target: CheckId | null, text: string): FaultInfo => ({ point: 'trust-list', format: 'trusted-list', target, text });
const request = (target: CheckId, text: string, flow?: Flow): FaultInfo => ({ point: 'request', target, text, ...(flow ? { flow } : {}) });
const kbJwt = (target: CheckId, text: string, flow?: Flow): FaultInfo => ({ point: 'presentation', format: 'dc+sd-jwt', target, text, ...(flow ? { flow } : {}) });
const vpToken = (target: CheckId, text: string): FaultInfo => ({ point: 'vp-token', target, text });
const deviceAuth = (target: CheckId, text: string, flow?: Flow): FaultInfo => ({ point: 'presentation', format: 'mso_mdoc', target, text, ...(flow ? { flow } : {}) });

/** Wording shared by faults of both formats. */
const SHARED_TEXT = {
  ppB: 'it is signed by a certificate under the revocation anchor of `PP-B`',
  wpA: 'it is signed by a certificate under the revocation anchor of the Wallet Provider `WP-A` in `TL-WP`',
  acA: 'it is signed by a certificate under the anchor of `AC-A` in `TL-AC`',
  credentialCertificate: 'it is signed with the key and certificate that signed the presented credential',
  otherIssuanceCertificate: 'it is signed by another certificate issued under the issuance CA `CA-PP-A` of `PP-A`',
  selfSigned: 'it is signed by a self-signed certificate that is not part of `default_trust_configuration_rp`',
  expired: 'its signer certificate has expired',
  notYetValid: 'its signer certificate is not yet valid',
  es256k: 'it is signed with `ES256K` (curve secp256k1)',
  bits3: 'the `bits` value of its status list is 3',
  bomb: 'its `lst` value decompresses to more bytes than the maximum status list size the Relying Party declares, for example a ZLIB stream that inflates to 1 GiB of zero bytes',
  outOfRange: 'the index in its status reference equals the number of entries in the referenced status list, one past the last valid index',
  signerExpired: 'its signing certificate, issued under the same anchor, has expired one hour ago',
  signerNotYetValid: 'its signing certificate, issued under the same anchor, becomes valid only one day from now',
  intermediateExpired: 'its signing certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate has expired',
  intermediateMissing: 'the certificate chain it carries holds only the signing certificate, without the intermediate CA `CA-PP-I-INT` that issued it',
  issuerNotCa: 'its signing certificate is issued, under the anchor `CA-PP-I`, by a certificate whose `basicConstraints` have `cA` false',
  keyP192:
    'its signing certificate, issued under the same anchor, holds a key on curve P-192 (secp192r1), with which it is signed, while the algorithm it declares stays that of the valid credential (`ES256`, COSE -7)',
  keyRsa1024:
    'its signing certificate, issued under the same anchor, holds a 1024-bit RSA key, with which it is signed, and it declares the algorithm of that key, RSASSA-PSS with SHA-256 (`PS256`, COSE -37)',
  criticalExtension: 'its signing certificate additionally carries a private extension (OID 1.3.6.1.4.1.55555.1.1) marked critical',
  statusCertificateBitflip:
    'its signer certificate is the valid one with one bit of the signature value of the certificate flipped, so the signature of the trust anchor on it does not verify',
  statusLookalike:
    'its signer certificate names the trust anchor of the valid signer as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of that anchor that is not part of `default_trust_configuration_rp`',
};

/** How a fault text names the URL of a remote key reference: a URL of the Test Status Provider at which nothing is served. */
const KEY_URL = 'a URL of the Test Status Provider (the status list URI of the credential followed by `/key`)';
const otherKeyText = (offer: string) =>
  `its Issuer-signed JWT is signed with a newly generated P-256 key, for which its header offers ${offer}, while its \`x5c\` header still carries the valid certificate chain of \`PP-A\``;
const kbOtherKeyText = (offer: string) =>
  `its KB-JWT is signed with a newly generated P-256 key instead of the key in the \`cnf\` claim of the credential, and its header offers ${offer}`;

/**
 * The faults of the certificate path that both credential formats share (catalogue section 8.6): the signing
 * certificate, or the chain the credential carries in `where`, differs from the valid one in one property.
 */
const certificatePathFaults = <P extends 'credential' | 'mdoc'>(prefix: P, of: (target: CheckId | null, text: string) => FaultInfo, where: string) => {
  const ppI = (info: FaultInfo): FaultInfo => ({ ...info, issuer: 'PP-I' });
  const faults = {
    'signer-certificate-bitflip': of(
      'issuer-trust',
      'its signing certificate is the valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify',
    ),
    'signer-lookalike-ca': of(
      'issuer-trust',
      'its signing certificate names the anchor `CA-PP-A` as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of `CA-PP-A` that is not part of `default_trust_configuration_rp`',
    ),
    'two-intermediates': ppI(
      of(
        null,
        `its signing certificate is issued by an intermediate CA \`CA-PP-I-SUB\`, which is issued by an intermediate CA \`CA-PP-I-INT2\` under the anchor \`CA-PP-I\`, and its ${where} carries the signing certificate, \`CA-PP-I-SUB\` and \`CA-PP-I-INT2\`, in this order; the path length constraints allow the path (anchor 2, \`CA-PP-I-INT2\` 1, \`CA-PP-I-SUB\` 0)`,
      ),
    ),
    'chain-wrong-order': ppI(
      of(
        'issuer-trust',
        `its signing certificate is issued by an intermediate CA \`CA-PP-I-SUB\`, which is issued by an intermediate CA \`CA-PP-I-INT2\` under the anchor \`CA-PP-I\`, and its ${where} carries the signing certificate first, then \`CA-PP-I-INT2\` and last \`CA-PP-I-SUB\`: the two CA certificates in the reverse of the order in which they certify each other`,
      ),
    ),
    'path-length-exceeded': ppI(
      of(
        'issuer-trust',
        `its signing certificate is issued by a CA certificate that the intermediate CA \`CA-PP-I-INT\` issued, although the path length constraint of \`CA-PP-I-INT\` is 0, and its ${where} carries the signing certificate, that CA certificate and \`CA-PP-I-INT\``,
      ),
    ),
    'intermediate-no-key-cert-sign': ppI(
      of(
        'issuer-trust',
        'its signing certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate has `cA` true and a key usage extension that asserts only `cRLSign`, not `keyCertSign`',
      ),
    ),
    'intermediate-not-yet-valid': ppI(
      of('issuer-trust', 'its signing certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate becomes valid only one day from now'),
    ),
    'signer-is-ca': of(
      'issuer-trust',
      'its signing certificate, issued under the same anchor, is a CA certificate: its `basicConstraints` have `cA` true and its key usage asserts `keyCertSign` and `cRLSign` besides `digitalSignature`',
    ),
    'signer-no-digital-signature': of(
      'issuer-trust',
      'the key usage extension of its signing certificate, issued under the same anchor, asserts only `keyAgreement`, not `digitalSignature`',
    ),
    'anchor-in-chain': of(null, `its ${where} carries, after the signing certificate, the certificate of the trust anchor \`CA-PP-A\` that issued it`),
  };
  return Object.fromEntries(Object.entries(faults).map(([name, info]) => [`${prefix}.${name}`, info])) as { [K in keyof typeof faults as `${P}.${K & string}`]: FaultInfo };
};

const UTF8_NAMES = 'its `family_name` is `Παπαδοπούλου` and its `given_name` is `Łucja`, values with characters outside Latin-1 (ISO/IEC 8859-1)';
const withQuery = (info: FaultInfo, query: DefaultQueryId): FaultInfo => ({ ...info, query });
const pidAttributes = (target: CheckId | null, text: string): FaultInfo => ({ point: 'presentation', target, text });

/** The attribute variants of the PID and the presentation variants of the data model test cases. */
const DATA_MODEL_FAULTS = {
  'credential.pid-mandatory-utf8': withQuery(
    credential(
      null,
      `${UTF8_NAMES}, and it carries every mandatory attribute of the PID rulebook: besides \`family_name\`, \`given_name\`, \`birthdate\`, \`place_of_birth\` and \`nationalities\` also \`date_of_expiry\`, \`issuing_authority\` and \`issuing_country\``,
    ),
    'default_query_pid_mandatory',
  ),
  'credential.pid-requested-only': credential(
    null,
    'it carries no attribute besides `family_name`, `given_name` and `birthdate`: it has neither `place_of_birth` nor `nationalities`',
  ),
  'credential.birthdate-integer': credential('claims', 'its `birthdate` is the integer `19640812` instead of the string `1964-08-12`'),
  'credential.nationalities-string': withQuery(
    credential('claims', 'its `nationalities` is the string `DE` instead of an array of country codes'),
    'default_query_pid_mandatory',
  ),
  'credential.age-over-18-true': withQuery(
    credential(null, 'it also carries the claim `age_equal_or_over` whose member `18` is `true`'),
    'default_query_pid_age_over_18',
  ),
  'credential.age-over-18-false': withQuery(
    credential(null, 'it also carries the claim `age_equal_or_over` whose member `18` is `false`'),
    'default_query_pid_age_over_18',
  ),
  'credential.age-over-18-true-required-true': withQuery(
    credential(null, 'it also carries the claim `age_equal_or_over` whose member `18` is `true`, the value the query allows'),
    'default_query_pid_age_over_18_true',
  ),
  'credential.age-over-18-false-required-true': withQuery(
    credential('claims', 'it also carries the claim `age_equal_or_over` whose member `18` is `false`, while the query allows only the value `true`'),
    'default_query_pid_age_over_18_true',
  ),
  'credential.address-structured': withQuery(
    credential(
      null,
      'it also carries the claim `address` with the members `street_address`, `house_number`, `locality`, `postal_code` and `country`, each of them selectively disclosable within the disclosure of `address`',
    ),
    'default_query_pid_address',
  ),
  'credential.private-claim': credential(
    null,
    'its Issuer-signed JWT additionally carries the claim `rp_conformance_private_claim` with the value `unknown`, which no specification defines and which is not selectively disclosable',
  ),
  'mdoc.pid-mandatory-utf8': withQuery(
    mdoc(null, `${UTF8_NAMES}; like \`default_credential_pid\` it carries every mandatory attribute of the PID rulebook`),
    'default_query_pid_mandatory_mdoc',
  ),
  'mdoc.pid-requested-only': mdoc(null, 'its namespace `eu.europa.ec.eudi.pid.1` holds no element besides `family_name`, `given_name` and `birth_date`'),
  'mdoc.birth-date-integer': mdoc('claims', 'its element `birth_date` is the integer `19640812` instead of the `full-date` `1964-08-12`'),
  'mdoc.nationality-string': withQuery(
    mdoc('claims', 'its element `nationality` is the text string `DE` instead of an array of country codes'),
    'default_query_pid_mandatory_mdoc',
  ),
  'mdoc.age-over-18-true': withQuery(mdoc(null, 'it also carries the element `age_over_18` with the value `true`'), 'default_query_pid_age_over_18_mdoc'),
  'mdoc.age-over-18-false': withQuery(mdoc(null, 'it also carries the element `age_over_18` with the value `false`'), 'default_query_pid_age_over_18_mdoc'),
  'mdoc.age-over-18-true-required-true': withQuery(
    mdoc(null, 'it also carries the element `age_over_18` with the value `true`, the value the query allows'),
    'default_query_pid_age_over_18_true_mdoc',
  ),
  'mdoc.age-over-18-false-required-true': withQuery(
    mdoc('claims', 'it also carries the element `age_over_18` with the value `false`, while the query allows only the value `true`'),
    'default_query_pid_age_over_18_true_mdoc',
  ),
  'presentation.family-name-withheld': pidAttributes(
    'claims',
    'the Conformance Wallet does not disclose the requested attribute `family_name`: the SD-JWT VC carries no disclosure of it, the mdoc no `IssuerSignedItem` for it',
  ),
  'presentation.unrequested-disclosed': pidAttributes(
    null,
    'the Conformance Wallet also discloses the attributes `place_of_birth` and `nationalities` (SD-JWT VC) or `place_of_birth` and `nationality` (mdoc), which the query does not request',
  ),
} as const satisfies Record<string, FaultInfo>;

const VALUE_QUERY = 'the value `Mustermann` that the query allows';
const sdJwtVariant = (target: CheckId | null, text: string, query?: DefaultQueryId): FaultInfo => (query ? withQuery(credential(target, text), query) : credential(target, text));
const mdocVariant = (target: CheckId | null, text: string, query?: DefaultQueryId): FaultInfo => (query ? withQuery(mdoc(target, text), query) : mdoc(target, text));
const MARKUP = 'its `family_name` is `<script>alert(1)</script>&"\'<>`, a value with the characters `&`, `"`, `\'`, `<` and `>`';
const CONTROL_CHARACTERS =
  'its `family_name` is `Muster`, followed by the control characters U+0000 (NUL), U+001B (ESC), U+000D (CR) and U+000A (LF), followed by `mann`';
const LONG_VALUE = 'its `family_name` is a string of 100 000 characters, the letter `a` repeated';

/**
 * What the Relying Party receives beyond the credential (catalogue section 8.9): the shape of the `vp_token`, the JWE of
 * the Authorization Response and its plaintext, the `state`, the DCQL features it evaluates on the response
 * (`claim_sets`, `values`, claims paths into arrays), and the shapes and attribute values of an SD-JWT VC.
 */
const RECEIVED_FAULTS = {
  // The `vp_token` member of the decrypted payload (OpenID4VP 1.0 section 8.1).
  'response.vp-token-missing': response('response-payload', 'its decrypted payload carries no `vp_token`'),
  'response.vp-token-string': response(
    'response-payload',
    'the `vp_token` of its decrypted payload is the presentation itself, a JSON string, instead of a JSON object with an entry for the credential query',
  ),
  'response.vp-token-array': response(
    'response-payload',
    'the `vp_token` of its decrypted payload is a JSON array that holds the presentation, instead of a JSON object with an entry for the credential query',
  ),
  'vp-token.entry-string': vpToken('vp-token', 'the entry of its `vp_token` for the credential query `pid` is the presentation itself, a JSON string, instead of an array'),
  'vp-token.entry-empty': vpToken('vp-token', 'the entry of its `vp_token` for the credential query `pid` is an empty array'),
  'vp-token.entry-object': vpToken(
    'vp-token',
    'the array of the entry of its `vp_token` for the credential query `pid` holds, instead of the presentation as a JSON string, a JSON object with the member `presentation` whose value is the presentation',
  ),
  'vp-token.other-format-mdoc': {
    point: 'vp-token',
    format: 'mso_mdoc',
    target: 'format',
    query: 'default_query_pid',
    text: 'the entry of its `vp_token` for the credential query `pid`, which asks for a credential in SD-JWT VC format, holds a presentation of `default_credential_pid` in mdoc format: a base64url-encoded DeviceResponse with a valid device signature over the SessionTranscript of the request',
  },
  'vp-token.other-format-sd-jwt': {
    point: 'vp-token',
    format: 'dc+sd-jwt',
    target: 'format',
    query: 'default_query_pid_mdoc',
    text: 'the entry of its `vp_token` for the credential query `pid`, which asks for a credential in mdoc format, holds a presentation of `default_credential_pid` in SD-JWT VC format, with a valid KB-JWT for the `nonce` and the audience of the request',
  },
  'presentation.device-response-not-base64url': deviceAuth(
    'format',
    'the `vp_token` entry, the base64url-encoded DeviceResponse, contains the characters `*` and `!`, which are not in the base64url alphabet',
  ),
  // The JWE of the Authorization Response (RFC 7516, RFC 7518 section 4.6).
  'response.alg-missing': response('response-alg', 'the protected header of its JWE carries no `alg`, while the JWE is encrypted with `ECDH-ES` as the valid one'),
  'response.enc-missing': response('response-enc', 'the protected header of its JWE carries no `enc`, while the JWE is encrypted with the content encryption algorithm of the valid one'),
  'response.epk-missing': response('response-epk', 'the protected header of its JWE carries no `epk`'),
  'response.header-not-json': response(
    'response-format',
    'the protected header segment of its JWE is the base64url encoding of a text that is not JSON, the valid header without its closing brace, and the JWE is encrypted with that segment as its additional authenticated data',
  ),
  'response.alg-rsa-oaep-256': response(
    'response-alg',
    "its JWE uses `alg` `RSA-OAEP-256` and is encrypted to a newly generated 2048-bit RSA key, while its header carries the `kid` of the Relying Party's encryption key",
  ),
  'response.alg-dir': response(
    'response-alg',
    "its JWE uses `alg` `dir` (direct encryption) with a content encryption key that everyone who saw the request can compute: the SHA-256 hash of the `x` coordinate of the Relying Party's public encryption key, cut to the key length of `enc`",
  ),
  'response.iv-bitflip': response('response-decryption', 'one bit of its JWE initialization vector is flipped'),
  'response.header-changed': response(
    'response-decryption',
    'the protected header of its JWE additionally carries the member `foo` with the value `bar`, added after encryption, so the header is not the additional authenticated data that the authentication tag covers',
  ),
  'response.tag-truncated': response('response-decryption', 'its JWE authentication tag is cut to its first 12 bytes (96 bits)'),
  'response.crit-unknown': response(
    'response-decryption',
    'the protected header of its JWE carries the member `rp_conformance_ext` and names it in `crit`, an extension that no specification defines, and the JWE is encrypted with that header',
  ),
  'response.kid-other': response(
    'response-decryption',
    "the `kid` header of its JWE is a newly generated random value instead of the `kid` of the Relying Party's encryption key, to which it is encrypted",
  ),
  'response.kid-missing': response(null, "the header of its JWE carries no `kid`, while the Relying Party's encryption key, to which it is encrypted, has one"),
  'response.zip-def': response(
    null,
    'the protected header of its JWE carries `zip` `DEF`, and the plaintext is the payload compressed with DEFLATE before encryption',
  ),
  // The plaintext of the JWE (RFC 7519 section 7.2, RFC 8259 section 8.1).
  'response.plaintext-not-json': response('response-payload', 'the plaintext of its JWE is not JSON: it is the valid payload without its closing brace'),
  'response.plaintext-array': response('response-payload', 'the plaintext of its JWE is a JSON array whose only element is the valid payload object'),
  'response.plaintext-invalid-utf8': response(
    'response-payload',
    'the plaintext of its JWE additionally contains the member `foo`, whose string value holds the bytes C3 28, which are not valid UTF-8',
  ),
  'response.plaintext-bom': response(null, 'the plaintext of its JWE starts with a byte order mark (the bytes EF BB BF) before the JSON object'),
  'response.state-other-transaction': response(
    'response-payload',
    'its decrypted payload carries the `state` of T1, another transaction of the Relying Party that is still open, instead of the `state` of T2',
    'redirect',
  ),
  // The type and the issuer of an SD-JWT VC (SD-JWT VC section 2.2.2.1, 2.2.2.3).
  'credential.vct-missing': credential('format', 'its Issuer-signed JWT carries no `vct` claim'),
  'credential.vct-number': credential('format', 'its `vct` claim is the number `1` instead of a string'),
  'credential.vct-array': credential('format', 'its `vct` claim is an array whose only element is the type the request asks for, instead of a string'),
  'credential.iss-missing': credential(null, 'its Issuer-signed JWT carries no `iss` claim'),
  'credential.iss-number': credential('issuer-trust', 'its `iss` claim is the number `1` instead of a string'),
  // Shapes of an SD-JWT VC (SD-JWT VC section 2.2.2.5, RFC 9901 section 4.2).
  'credential.no-selective-disclosure': credential(
    null,
    'none of its claims is selectively disclosable: the Issuer-signed JWT carries every attribute as a plain claim and no `_sd` claim, and the SD-JWT has no disclosure',
  ),
  'credential.family-name-plain': credential(null, 'its `family_name` is a plain claim of the Issuer-signed JWT instead of a selectively disclosable one'),
  'credential.uri-claim': sdJwtVariant(
    null,
    'it also carries the selectively disclosable claim `https://rp-conformance.example/claims/membership_number`, a claim name that is a URI, with the value `M-4711`',
    'default_query_pid_uri_claim',
  ),
  'credential.picture-data-url': sdJwtVariant(
    null,
    'it also carries the claim `picture` whose value is a data URL: `data:image/jpeg;base64,` followed by the base64 encoding of a JPEG image of one pixel',
    'default_query_pid_picture',
  ),
  // Attribute values that are valid strings and awkward to handle.
  'credential.family-name-markup': credential(null, MARKUP),
  'mdoc.family-name-markup': mdoc(null, MARKUP),
  'credential.family-name-control-characters': credential(null, CONTROL_CHARACTERS),
  'mdoc.family-name-control-characters': mdoc(null, CONTROL_CHARACTERS),
  'credential.family-name-long': credential(null, LONG_VALUE),
  'mdoc.family-name-long': mdoc(null, LONG_VALUE),
  // A `values` constraint on a string and on an integer (OpenID4VP 1.0 section 6.3).
  'credential.family-name-case': sdJwtVariant('claims', `its \`family_name\` is \`MUSTERMANN\`, which differs from ${VALUE_QUERY} only in the case of its letters`, 'default_query_pid_family_name_value'),
  'mdoc.family-name-case': mdocVariant('claims', `its \`family_name\` is \`MUSTERMANN\`, which differs from ${VALUE_QUERY} only in the case of its letters`, 'default_query_pid_family_name_value_mdoc'),
  'credential.family-name-trailing-space': sdJwtVariant('claims', 'its `family_name` is `Mustermann` followed by a space character (U+0020), while the query allows only the value without it', 'default_query_pid_family_name_value'),
  'mdoc.family-name-trailing-space': mdocVariant('claims', 'its `family_name` is `Mustermann` followed by a space character (U+0020), while the query allows only the value without it', 'default_query_pid_family_name_value_mdoc'),
  'credential.age-in-years': sdJwtVariant(null, 'it also carries the claim `age_in_years` with the integer value 60, the value the query allows', 'default_query_pid_age_in_years_value'),
  'mdoc.age-in-years': mdocVariant(null, 'it also carries the element `age_in_years` with the unsigned integer value 60, the value the query allows', 'default_query_pid_age_in_years_value_mdoc'),
  'credential.age-in-years-string': sdJwtVariant(
    'claims',
    'it also carries the claim `age_in_years` with the string value `"60"`, while the query allows only the integer 60',
    'default_query_pid_age_in_years_value',
  ),
  'mdoc.age-in-years-string': mdocVariant(
    'claims',
    'it also carries the element `age_in_years` with the text string `60`, while the query allows only the integer 60',
    'default_query_pid_age_in_years_value_mdoc',
  ),
  // Claims paths into an array (OpenID4VP 1.0 section 7.1.1) of an SD-JWT VC whose array elements are disclosed one by one.
  'credential.nationality-element': sdJwtVariant(
    null,
    'the one element of its `nationalities` array (`DE`) is selectively disclosable by itself, within the disclosure of `nationalities`, and the SD-JWT carries the disclosure of that element',
    'default_query_pid_nationality_first',
  ),
  'credential.nationality-element-withheld': sdJwtVariant(
    'claims',
    'the one element of its `nationalities` array (`DE`) is selectively disclosable by itself, within the disclosure of `nationalities`, and the presented SD-JWT carries the disclosure of `nationalities` without the disclosure of that element, so the disclosed array is empty',
    'default_query_pid_nationality_first',
  ),
  'credential.nationalities-elements': sdJwtVariant(
    null,
    'its `nationalities` array holds two elements (`DE`, `FR`), each selectively disclosable by itself within the disclosure of `nationalities`, and the SD-JWT carries the disclosures of both elements',
    'default_query_pid_nationalities_all',
  ),
  'credential.nationalities-elements-withheld': sdJwtVariant(
    'claims',
    'its `nationalities` array holds two elements (`DE`, `FR`), each selectively disclosable by itself within the disclosure of `nationalities`, and the presented SD-JWT carries the disclosure of `nationalities` without the disclosure of either element, so the disclosed array is empty',
    'default_query_pid_nationalities_all',
  ),
} as const satisfies Record<string, FaultInfo>;

/**
 * The floor of the boundary margin, seconds: the clocks of the test environment and of the Relying Party are
 * synchronised (`default_configuration_rp_1`), and a Relying Party evaluates an artifact seconds after the harness
 * built it, so both together stay well below one minute.
 */
export const BOUNDARY_MARGIN_FLOOR_SECONDS = 60;

/**
 * The boundary margin `M` of the time faults that lie just outside the clock tolerance, seconds: the greater of the
 * `T_skew` the Relying Party declares (ICS RP.P.4) and 60 seconds. A value "just outside" lies `T_skew` + `M` from the
 * current time, so at twice the declared tolerance and at least one minute beyond it.
 *
 * Far enough for a deterministic verdict: a time in the past only moves further out while the test step runs, and a
 * time in the future comes closer by the seconds between building the artifact and its evaluation, which the floor of
 * one minute covers together with the difference of the two clocks. Close enough to tell: a Relying Party whose real
 * tolerance is twice the declared one or more (or, for a declared tolerance below one minute, one minute more) accepts
 * the artifact and fails, which the faults at `T_skew` plus one hour cannot show (catalogue section 8.7).
 */
export const boundaryMarginSeconds = (skewSeconds: number): number => Math.max(skewSeconds, BOUNDARY_MARGIN_FLOOR_SECONDS);

/**
 * The seconds within which the Relying Party has to evaluate an artifact that carries `fault` for its answer to say
 * something about the boundary, counted from the moment the artifact was built; `undefined` for a fault whose verdict
 * does not depend on that time.
 *
 * A value in the past only moves further out, so an artifact just outside the tolerance in the past, and one inside
 * it in the future, have no limit. Two kinds have one:
 * - a value in the future just outside the tolerance (`nbf`, `validFrom`, an `iat`, a certificate's `notBefore` at
 *   `T_skew` plus the boundary margin) comes inside the tolerance once the boundary margin has passed, and a Relying
 *   Party that then accepts is right;
 * - a value in the past inside the tolerance (`exp`, `validUntil`, a certificate's `notAfter` half of `T_skew` ago)
 *   leaves it once the other half has passed, and a Relying Party that then rejects is right.
 * The controller ends a step that failed after this time INCONCLUSIVE instead of FAIL (catalogue section 8.7).
 */
export function boundaryBudgetSeconds(fault: string, times: { skewSeconds: number }): number | undefined {
  const name = fault.slice(fault.indexOf('.') + 1);
  if (/^(nbf|valid-from|iat|kb-iat)-just-future$|^kb-nbf-future$|-not-yet-valid-just$/.test(name)) return boundaryMarginSeconds(times.skewSeconds);
  if (/^(exp|valid-until)-within-skew$|-expired-within-skew$/.test(name)) return times.skewSeconds - Math.floor(times.skewSeconds / 2);
  return undefined;
}

/** How a fault text names the boundary margin. */
const MARGIN = 'the boundary margin (the greater of `T_skew` and 60 seconds)';
const JUST = `\`T_skew\` plus ${MARGIN}`;
/** After "the current time minus": both terms are subtracted. */
const JUST_BACK = `\`T_skew\` minus ${MARGIN}`;
const HALF = 'half of `T_skew`';
/** A fault of the KB-JWT that every check passes: a time inside the window the Relying Party declares. */
const kbJwtValid = (text: string): FaultInfo => ({ point: 'presentation', format: 'dc+sd-jwt', target: null, text });
const ppI = (info: FaultInfo): FaultInfo => ({ ...info, issuer: 'PP-I' });
const intermediateText = (state: string) => `its signing certificate is issued by an intermediate CA of \`PP-I\` under the anchor \`CA-PP-I\` whose certificate ${state}`;
const signerText = (state: string) => `its signing certificate, issued under the same anchor, ${state}`;
const statusSignerText = (state: string) => `its signer certificate, issued under the same anchor as the valid one, ${state}`;
const EXPIRED_JUST = `has expired ${JUST} ago`;
const NOT_YET_VALID_JUST = `becomes valid only ${JUST} from now`;
const EXPIRED_WITHIN = `has expired ${HALF} ago`;
const NOT_YET_VALID_WITHIN = `becomes valid only ${HALF} from now`;
const STRING_OF = 'is a JSON string that holds the digits of the valid value instead of a JSON number';
const TEXT_OF = 'is a text string that holds the digits of the valid value instead of a number';

/**
 * The time values of the coverage audit of 2026-12-17 (catalogue section 8.7): each time value of a credential, a
 * KB-JWT, a Status List Token, an identifier list and a signing certificate inside the declared clock tolerance, just
 * outside it (`boundaryMarginSeconds`), missing, of another type, or inconsistent with the value next to it.
 */
const TIME_FAULTS = {
  // SD-JWT VC: `exp`, `nbf`, `iat` of the Issuer-signed JWT.
  'credential.exp-just-past': credential(
    'validity',
    `the validity period of its Issuer-signed JWT has ended: \`iat\` and \`nbf\` lie one hour before \`exp\`, and its \`exp\` claim is the current time minus ${JUST_BACK}`,
  ),
  'credential.nbf-within-skew': credential(null, `its Issuer-signed JWT carries an \`nbf\` claim set to the current time plus ${HALF}`),
  'credential.nbf-just-future': credential('validity', `its Issuer-signed JWT carries an \`nbf\` claim set to the current time plus ${JUST}`),
  'credential.exp-string': credential('validity', `the \`exp\` claim of its Issuer-signed JWT ${STRING_OF}, for example \`"1893456000"\``),
  'credential.nbf-string': credential('validity', `the \`nbf\` claim of its Issuer-signed JWT ${STRING_OF}`),
  'credential.iat-string': credential('validity', `the \`iat\` claim of its Issuer-signed JWT ${STRING_OF}`),
  'credential.no-exp': credential(null, 'its Issuer-signed JWT has no `exp` claim'),
  'credential.no-iat': credential(null, 'its Issuer-signed JWT has no `iat` claim'),
  'credential.exp-before-nbf': credential(
    'validity',
    'the `exp` claim of its Issuer-signed JWT lies one hour plus `T_skew` before its `iat` and `nbf` claims, which stay at the time of issuance: the validity period is empty, and `exp` lies in the past',
  ),
  // MSO: `signed`, `validFrom`, `validUntil` of the `validityInfo`.
  'mdoc.valid-until-within-skew': mdoc(null, `the \`validUntil\` value in the \`validityInfo\` of its MSO is set to the current time minus ${HALF}`),
  'mdoc.valid-until-just-past': mdoc('validity', `the \`validUntil\` value in the \`validityInfo\` of its MSO is set to the current time minus ${JUST_BACK}`),
  'mdoc.valid-from-within-skew': mdoc(null, `the \`validFrom\` value in the \`validityInfo\` of its MSO is set to the current time plus ${HALF}`),
  'mdoc.valid-from-just-future': mdoc('validity', `the \`validFrom\` value in the \`validityInfo\` of its MSO is set to the current time plus ${JUST}`),
  'mdoc.no-signed': mdoc('format', 'the `validityInfo` of its MSO has no `signed` element'),
  'mdoc.no-valid-from': mdoc('format', 'the `validityInfo` of its MSO has no `validFrom` element'),
  'mdoc.no-valid-until': mdoc('format', 'the `validityInfo` of its MSO has no `validUntil` element'),
  'mdoc.valid-until-not-a-date': mdoc('format', 'the `validUntil` value in the `validityInfo` of its MSO is a tdate (tag 0) whose text is `not a date` instead of a date and time'),
  'mdoc.signed-not-a-date': mdoc('format', 'the `signed` value in the `validityInfo` of its MSO is a tdate (tag 0) whose text is `not a date` instead of a date and time'),
  'mdoc.valid-from-not-a-date': mdoc('format', 'the `validFrom` value in the `validityInfo` of its MSO is a tdate (tag 0) whose text is `not a date` instead of a date and time'),
  'mdoc.valid-until-untagged': mdoc(
    'format',
    'the `validUntil` value in the `validityInfo` of its MSO is the text of the valid value without tag 0: a text string (tstr) and not a tdate',
  ),
  'mdoc.valid-until-epoch': mdoc(
    null,
    'the `validUntil` value in the `validityInfo` of its MSO is the valid time as an epoch-based date and time (tag 1 over the number of seconds) instead of a tdate (tag 0 over text)',
  ),
  'mdoc.signed-future': mdoc(
    null,
    'the `signed` value in the `validityInfo` of its MSO is set to the current time plus `T_skew` plus one hour, while `validFrom` and `validUntil` stay as they are and the document signer certificate is valid at that time',
  ),
  'mdoc.valid-from-before-signed': mdoc(null, 'the `validFrom` value in the `validityInfo` of its MSO lies one day before its `signed` value'),
  'mdoc.valid-until-before-valid-from': mdoc(
    'validity',
    'the `validUntil` value in the `validityInfo` of its MSO lies one day before its `validFrom` value: the validity period is empty, and `validUntil` lies in the past',
  ),
  // KB-JWT: `iat`, and `exp` and `nbf`, which a KB-JWT may carry.
  'presentation.kb-iat-within-kb': kbJwtValid('the `iat` claim of its KB-JWT is set to the current time minus half of `T_kb`'),
  'presentation.kb-iat-within-skew': kbJwtValid(`the \`iat\` claim of its KB-JWT is set to the current time plus ${HALF}`),
  'presentation.kb-iat-just-past': kbJwt('kb-freshness', `the \`iat\` claim of its KB-JWT is set to the current time minus \`T_kb\` minus ${JUST_BACK}`),
  'presentation.kb-iat-just-future': kbJwt('kb-freshness', `the \`iat\` claim of its KB-JWT is set to the current time plus ${JUST}`),
  'presentation.kb-iat-string': kbJwt('kb-freshness', `the \`iat\` claim of its KB-JWT ${STRING_OF}`),
  'presentation.kb-nbf-string': kbJwt('kb-freshness', 'its KB-JWT additionally carries an `nbf` claim that is a JSON string holding the digits of its `iat` value instead of a JSON number'),
  'presentation.kb-exp-past': kbJwt(
    'kb-freshness',
    `its KB-JWT additionally carries an \`exp\` claim set to the current time minus ${JUST_BACK}, while its \`iat\` claim stays the current time`,
  ),
  'presentation.kb-nbf-future': kbJwt('kb-freshness', `its KB-JWT additionally carries an \`nbf\` claim set to the current time plus ${JUST}, while its \`iat\` claim stays the current time`),
  // Signing certificates of the credential at the boundary of the clock tolerance.
  'credential.signer-expired-just': credential('issuer-trust', signerText(EXPIRED_JUST)),
  'credential.signer-not-yet-valid-just': credential('issuer-trust', signerText(NOT_YET_VALID_JUST)),
  'credential.signer-expired-within-skew': credential('issuer-trust', signerText(EXPIRED_WITHIN)),
  'credential.signer-not-yet-valid-within-skew': credential('issuer-trust', signerText(NOT_YET_VALID_WITHIN)),
  'credential.intermediate-expired-just': ppI(credential('issuer-trust', intermediateText(EXPIRED_JUST))),
  'credential.intermediate-not-yet-valid-just': ppI(credential('issuer-trust', intermediateText(NOT_YET_VALID_JUST))),
  'mdoc.signer-expired-just': mdoc('issuer-trust', signerText(EXPIRED_JUST)),
  'mdoc.signer-expired-within-skew': mdoc('issuer-trust', signerText(EXPIRED_WITHIN)),
  'mdoc.intermediate-expired-just': ppI(mdoc('issuer-trust', intermediateText(EXPIRED_JUST))),
  'mdoc.intermediate-not-yet-valid-just': ppI(mdoc('issuer-trust', intermediateText(NOT_YET_VALID_JUST))),
  // Status List Token in JWT format: `iat`, `exp`, `ttl`, and its signer certificate.
  'status-list.exp-within-skew': statusList(null, `its \`exp\` claim is the current time minus ${HALF}, and its \`iat\` claim lies 300 seconds before that \`exp\``),
  'status-list.exp-just-past': statusList('status-list-validity', `its \`exp\` claim is the current time minus ${JUST_BACK}, and its \`iat\` claim lies 300 seconds before that \`exp\``),
  'status-list.no-exp': statusList(null, 'it has no `exp` claim'),
  'status-list.no-exp-no-ttl': statusList(null, 'it has neither an `exp` claim nor a `ttl` claim'),
  'status-list.exp-string': statusList('status-list-validity', `its \`exp\` claim ${STRING_OF}`),
  'status-list.iat-string': statusList('status-list-claims', `its \`iat\` claim ${STRING_OF}`),
  'status-list.ttl-string': statusList('status-list-validity', `its \`ttl\` claim ${STRING_OF} (\`"300"\`)`),
  'status-list.ttl-negative': statusList('status-list-validity', 'its `ttl` claim is the negative number -300'),
  'status-list.exp-before-iat': statusList(
    'status-list-validity',
    'its `exp` claim lies one hour plus `T_skew` before its `iat` claim, which stays the current time: the validity period is empty, and `exp` lies in the past',
  ),
  'status-list.iat-within-skew': statusList(null, `its \`iat\` claim is set to the current time plus ${HALF}`),
  'status-list.iat-just-future': statusList('status-list-validity', `its \`iat\` claim is set to the current time plus ${JUST}`),
  'status-list.signer-expired-just': statusList('status-list-trust', statusSignerText(EXPIRED_JUST)),
  'status-list.signer-not-yet-valid-just': statusList('status-list-trust', statusSignerText(NOT_YET_VALID_JUST)),
  'status-list.signer-expired-within-skew': statusList('status-list-trust', statusSignerText(EXPIRED_WITHIN)),
  'status-list.signer-not-yet-valid-within-skew': statusList('status-list-trust', statusSignerText(NOT_YET_VALID_WITHIN)),
  // Status List Token in CWT format.
  'status-list-cwt.exp-within-skew': statusListCwt(
    null,
    `its expiration time (4) is the current time minus ${HALF}, and its issued at claim (6) lies 300 seconds before that expiration time`,
  ),
  'status-list-cwt.exp-just-past': statusListCwt(
    'status-list-validity',
    `its expiration time (4) is the current time minus ${JUST_BACK}, and its issued at claim (6) lies 300 seconds before that expiration time`,
  ),
  'status-list-cwt.no-exp': statusListCwt(null, 'it has no expiration time (4)'),
  'status-list-cwt.no-exp-no-ttl': statusListCwt(null, 'it has neither an expiration time (4) nor a time to live (65534)'),
  'status-list-cwt.exp-text': statusListCwt('status-list-validity', `its expiration time (4) ${TEXT_OF}`),
  'status-list-cwt.iat-text': statusListCwt('status-list-claims', `its issued at claim (6) ${TEXT_OF}`),
  'status-list-cwt.ttl-text': statusListCwt('status-list-validity', `its time to live (65534) ${TEXT_OF} (\`"300"\`)`),
  'status-list-cwt.ttl-negative': statusListCwt('status-list-validity', 'its time to live (65534) is the negative number -300'),
  'status-list-cwt.exp-before-iat': statusListCwt(
    'status-list-validity',
    'its expiration time (4) lies one hour plus `T_skew` before its issued at claim (6), which stays the current time: the validity period is empty, and the expiration time lies in the past',
  ),
  'status-list-cwt.iat-within-skew': statusListCwt(null, `its issued at claim (6) is set to the current time plus ${HALF}`),
  'status-list-cwt.iat-just-future': statusListCwt('status-list-validity', `its issued at claim (6) is set to the current time plus ${JUST}`),
  'status-list-cwt.signer-expired-just': statusListCwt('status-list-trust', statusSignerText(EXPIRED_JUST)),
  'status-list-cwt.signer-not-yet-valid-just': statusListCwt('status-list-trust', statusSignerText(NOT_YET_VALID_JUST)),
  'status-list-cwt.signer-expired-within-skew': statusListCwt('status-list-trust', statusSignerText(EXPIRED_WITHIN)),
  'status-list-cwt.signer-not-yet-valid-within-skew': statusListCwt('status-list-trust', statusSignerText(NOT_YET_VALID_WITHIN)),
  // Identifier list.
  'identifier-list.exp-within-skew': identifierList(
    null,
    `the expiration time (4) of the referenced identifier list lies ${HALF} in the past, and its issued at claim (6) 300 seconds before that expiration time`,
  ),
  'identifier-list.exp-just-past': identifierList(
    'identifier-list-validity',
    `the expiration time (4) of the referenced identifier list lies ${JUST} in the past, and its issued at claim (6) 300 seconds before that expiration time`,
  ),
  'identifier-list.no-exp': identifierList('identifier-list-claims', 'the referenced identifier list has no expiration time (4)'),
  'identifier-list.exp-text': identifierList('identifier-list-claims', `the expiration time (4) of the referenced identifier list ${TEXT_OF}`),
  // The administrative expiry date of the PID (PID Rulebook), requested with the query of RP_WS_SM_Validity_020.
  'credential.expiry-date-future': withQuery(
    credential(null, 'it also carries the claim `date_of_expiry` with the value `2031-08-31`, a date in the future'),
    'default_query_pid_expiry_date',
  ),
  'credential.expiry-date-impossible': withQuery(
    credential('claims', 'it also carries the claim `date_of_expiry` with the value `2031-02-30`, which has the form of a full-date and names a day that does not exist'),
    'default_query_pid_expiry_date',
  ),
  'credential.expiry-date-integer': withQuery(
    credential('claims', 'it also carries the claim `date_of_expiry` with the integer `20310831` instead of the string `2031-08-31`'),
    'default_query_pid_expiry_date',
  ),
  'mdoc.expiry-date-impossible': withQuery(
    mdoc('claims', 'its element `expiry_date` is the `full-date` (tag 1004) `2031-02-30`, a day that does not exist, instead of `2031-08-31`'),
    'default_query_pid_mdoc_expiry_date',
  ),
  'mdoc.expiry-date-tstr': withQuery(
    mdoc('claims', 'its element `expiry_date` is the text string `2031-08-31` without tag 1004: a tstr and not a `full-date`'),
    'default_query_pid_mdoc_expiry_date',
  ),
} as const satisfies Record<string, FaultInfo>;

// Revocation and trust (coverage audit of 2026-12-17, catalogue section 8.8): a status reference that is present and
// cannot be used, the identifier list with the signer and content variations of the Status List Token, and the trust
// lists (LoTE and Trusted List) unsigned, changed after signing, stale, rolled back or with another signer.
const IDENTIFIER_LIST = 'the referenced identifier list';
const IL_SIGNER = `the signer certificate of ${IDENTIFIER_LIST}`;
const STATUS_URI_NO_SCHEME = 'the valid status list URI without its scheme and the `://` that follows it, so that it begins with the host name';
const STATUS_URI_SPACE = 'the valid status list URI with a space character (U+0020) inserted after its last `/`, which [RFC3986] does not allow in a URI';
const STATUS_URI_BAD_ESCAPE =
  'the valid status list URI with the three characters `%GG` inserted after its last `/`: a `%` that two hexadecimal digits do not follow, which is no percent-encoding ([RFC3986] section 2.1)';
const SEALED_BEFORE =
  'the change of this version was made after it was sealed: the JAdES seal is the one of the same version without that change, so its signature does not cover the content';
const SIGNED_BEFORE =
  'the change of this version was made after it was signed: the XAdES signature is the one of the same version without that change, so the `ds:DigestValue` of its reference to the list does not match the content';
const REVOCATION_TRUST_FAULTS = {
  // The status reference of an SD-JWT VC ([Token Status List] section 6.2).
  'credential.status-empty': credential('status-reference', 'its `status` claim is an empty JSON object, without a `status_list` member'),
  'credential.status-not-object': credential('status-reference', 'its `status` claim is the JSON string `status_list` instead of a JSON object'),
  'credential.status-list-not-object': credential(
    'status-reference',
    'the `status_list` member of its `status` claim is a JSON array that holds the valid `idx` and `uri` values instead of a JSON object',
  ),
  'credential.status-idx-fraction': credential('status-reference', 'the `idx` member of its `status.status_list` object is the valid index plus 0.5, a number that is not an integer'),
  'credential.status-uri-empty': credential('status-reference', 'the `uri` member of its `status.status_list` object is the empty string'),
  'credential.status-uri-no-scheme': credential('status-reference', `the \`uri\` member of its \`status.status_list\` object is ${STATUS_URI_NO_SCHEME}`),
  'credential.status-uri-space': credential('status-reference', `the \`uri\` member of its \`status.status_list\` object is ${STATUS_URI_SPACE}`),
  'credential.status-uri-bad-escape': credential('status-reference', `the \`uri\` member of its \`status.status_list\` object is ${STATUS_URI_BAD_ESCAPE}`),
  // The status reference of an mdoc ([Token Status List] section 6.3).
  'mdoc.status-empty': mdoc('status-reference', 'the `status` element of its MSO is an empty map, with neither a `status_list` nor an `identifier_list` entry'),
  'mdoc.status-not-map': mdoc('status-reference', 'the `status` element of its MSO is the text string `status_list` instead of a map'),
  'mdoc.status-list-not-map': mdoc(
    'status-reference',
    'the `status_list` entry in the `status` element of its MSO is an array that holds the valid `idx` and `uri` values instead of a map',
  ),
  'mdoc.status-idx-fraction': mdoc('status-reference', 'the `idx` entry of the `status_list` map in its MSO is the valid index plus 0.5, a floating-point number instead of an unsigned integer'),
  'mdoc.status-uri-empty': mdoc('status-reference', 'the `uri` entry of the `status_list` map in its MSO is the empty text string'),
  'mdoc.status-uri-no-scheme': mdoc('status-reference', `the \`uri\` entry of the \`status_list\` map in its MSO is ${STATUS_URI_NO_SCHEME}`),
  'mdoc.status-uri-space': mdoc('status-reference', `the \`uri\` entry of the \`status_list\` map in its MSO is ${STATUS_URI_SPACE}`),
  'mdoc.status-uri-bad-escape': mdoc('status-reference', `the \`uri\` entry of the \`status_list\` map in its MSO is ${STATUS_URI_BAD_ESCAPE}`),
  'mdoc.status-uri-bstr': mdoc('status-reference', 'the `uri` entry of the `status_list` map in its MSO is a byte string that holds the UTF-8 encoding of the valid status list URI instead of a text string'),

  // The identifier list: its signer.
  'identifier-list.signer-pp-b-revocation': identifierList('identifier-list-trust', `${IDENTIFIER_LIST} is signed by a certificate under the revocation anchor of \`PP-B\``),
  'identifier-list.signer-wp-a-revocation': identifierList('identifier-list-trust', `${IDENTIFIER_LIST} is signed by a certificate under the revocation anchor of the Wallet Provider \`WP-A\` in \`TL-WP\``),
  'identifier-list.signer-self-signed': identifierList('identifier-list-trust', `${IDENTIFIER_LIST} is signed by a self-signed certificate that is not part of \`default_trust_configuration_rp\``),
  'identifier-list.embedded-root': identifierList(
    'identifier-list-trust',
    `${IDENTIFIER_LIST} is signed by a certificate under a root that is not part of \`default_trust_configuration_rp\`, and its \`x5chain\` header carries that root after the signer certificate`,
  ),
  'identifier-list.no-x5chain': identifierList('identifier-list-trust', `${IDENTIFIER_LIST} carries no \`x5chain\` header, so its signer cannot be validated`),
  'identifier-list.signer-credential-certificate': identifierList('identifier-list-trust', `${IDENTIFIER_LIST} is signed with the key and certificate that signed the presented credential`),
  'identifier-list.signer-other-issuance-certificate': identifierList(
    'identifier-list-trust',
    `${IDENTIFIER_LIST} is signed by another certificate issued under the issuance CA \`CA-PP-A\` of \`PP-A\``,
  ),
  'identifier-list.signer-expired': identifierList('identifier-list-trust', `${IL_SIGNER}, issued under the same anchor as the valid one, has expired`),
  'identifier-list.signer-not-yet-valid': identifierList('identifier-list-trust', `${IL_SIGNER}, issued under the same anchor as the valid one, is not yet valid`),
  'identifier-list.signer-certificate-bitflip': identifierList(
    'identifier-list-trust',
    `${IL_SIGNER} is the valid one with one bit of the signature value of the certificate flipped, so the signature of the trust anchor on it does not verify`,
  ),
  'identifier-list.signer-lookalike-ca': identifierList(
    'identifier-list-trust',
    `${IL_SIGNER} names the trust anchor of the valid signer as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of that anchor that is not part of \`default_trust_configuration_rp\``,
  ),
  // The identifier list: its signature.
  'identifier-list.other-key': identifierList(
    'identifier-list-signature',
    `${IDENTIFIER_LIST} is signed with a newly generated P-256 key, while its \`x5chain\` header still carries the valid certificate chain of its signer`,
  ),
  'identifier-list.signature-empty': identifierList('identifier-list-signature', `the signature of ${IDENTIFIER_LIST} is a byte string of length zero, while its protected header keeps \`alg\` -7 (\`ES256\`)`),
  'identifier-list.es256k': identifierList(
    'identifier-list-signature',
    `${IDENTIFIER_LIST} is signed with \`ES256K\` (curve secp256k1) by a certificate issued under the same anchor as the valid one`,
  ),
  'identifier-list.mac0-public-key': identifierList(
    'identifier-list-signature',
    `${IDENTIFIER_LIST} is protected with a \`COSE_Mac0\` structure using HMAC 256/256, keyed with the encoded public key of the certificate in its \`x5chain\` header`,
  ),
  // The identifier list: its form and content.
  'identifier-list.bare-list': identifierList(
    'identifier-list-format',
    'the Test Status Provider serves the bare identifier list CBOR map (`identifiers`) instead of the CWT that carries it',
  ),
  'identifier-list.no-identifier-list': identifierList('identifier-list-claims', `the claims set of ${IDENTIFIER_LIST} has no identifier list claim (65530)`),
  'identifier-list.no-identifiers': identifierList('identifier-list-claims', `the identifier list claim (65530) of ${IDENTIFIER_LIST} is a map without an \`identifiers\` entry`),
  'identifier-list.typ-cwt': identifierList('identifier-list-type', `the type header (16) of ${IDENTIFIER_LIST} is \`application/cwt\``),
  'identifier-list.typ-statuslist': identifierList('identifier-list-type', `the type header (16) of ${IDENTIFIER_LIST} is \`application/statuslist+cwt\`, the type of a Status List Token`),
  'identifier-list.sub-other': identifierList('identifier-list-subject', `the subject (2) of ${IDENTIFIER_LIST} is the URI of a different list`),
  'identifier-list.no-sub': identifierList('identifier-list-claims', `the claims set of ${IDENTIFIER_LIST} has no subject (2)`),
  'identifier-list.no-iat': identifierList('identifier-list-claims', `the claims set of ${IDENTIFIER_LIST} has no issued at claim (6)`),

  // A LoTE (`TL-PID`, `TL-PUB`): the seal.
  'trust-list.alg-none': lote('trust-list-signature', 'it is an unsecured JWS: the header of its seal declares `alg` `none`, and its signature is empty'),
  'trust-list.hs256-public-key': lote(
    'trust-list-signature',
    'the header of its seal declares `alg` `HS256`, and its signature is an HMAC with SHA-256 keyed with the PEM-encoded public key of the scheme operator certificate',
  ),
  'trust-list.unsigned-json': lote('trust-list-signer', 'the Test Trust Infrastructure serves the bare LoTE JSON document (`application/json`) instead of the JAdES seal that carries it'),
  'trust-list.content-modified': lote('trust-list-signature', SEALED_BEFORE),
  'trust-list.issued-in-future': lote(null, 'its `ListIssueDateTime` lies one day in the future, and its `NextUpdate` one month after that'),
  // The reference validator refuses it with the profile of the list type, which wants a date-time.
  'trust-list.no-next-update': lote('trust-list-type', 'its `NextUpdate` is `null`, which marks a closed list ([ETSI TS 119 602] clause 6.3.15)'),

  // A list in ETSI TS 119 612 format (`TL-QEAA`, the `LOTL`): the XAdES signature and the freshness.
  'trusted-list.unsigned': trustedList('trust-list-signer', 'it carries no `ds:Signature` element'),
  'trusted-list.signature-bitflip': trustedList('trust-list-signature', 'one bit of the `ds:SignatureValue` of its XAdES signature is flipped'),
  'trusted-list.digest-mismatch': trustedList('trust-list-signature', SIGNED_BEFORE),
  'trusted-list.reference-partial': trustedList(
    'trust-list-signature',
    'the reference of its XAdES signature to the list names the `SchemeInformation` element, which carries an `Id` attribute for that purpose, instead of the `TrustServiceStatusList` element that envelops the signature, so the signature verifies and covers no trust service provider of the list',
  ),
  'trusted-list.lotl-signer-ca-x': trustedList(
    'trust-list-signer',
    'it is signed by a certificate issued by `CA-X`, which is not the certificate the Relying Party is configured with for the LOTL',
  ),
  'trusted-list.stale-within-grace': trustedList(null, 'its `NextUpdate` lies half of the grace period `G` in the past, and its `ListIssueDateTime` one month before that'),
  'trusted-list.stale-after-grace': trustedList(
    'trust-list-freshness',
    'its `NextUpdate` lies the grace period `G` plus one hour in the past, and its `ListIssueDateTime` one month before that',
  ),
  'trusted-list.rollback': trustedList(
    'trust-list-sequence',
    'its `TSLSequenceNumber` is one lower than that of the version the Relying Party retrieved before, and its `ListIssueDateTime` one day earlier',
  ),
  'trusted-list.issued-in-future': trustedList(null, 'its `ListIssueDateTime` lies one day in the future, and its `NextUpdate` one month after that'),
  'trusted-list.no-next-update': trustedList('trust-list-freshness', 'its `NextUpdate` element is empty, which marks a closed list ([ETSI TS 119 612] clause 5.3.15)'),
} as const satisfies Record<string, FaultInfo>;


// ----------------------------------------------------------------------------------------------------------------
// Follow-up of the coverage audit (catalogue section 8.11): the certificate path of a Status List Token whose signer
// is under an intermediate CA, the signature on an intermediate CA certificate, a signing certificate that differs
// from the valid one in `cA` only, and a trust list signed with a look-alike of the scheme operator certificate.

const INT_SIGNED_BY_ANCHOR = 'the intermediate CA `CA-PP-I-INT` under the anchor `CA-PP-I`';
const INTERMEDIATE_BITFLIP = (chain: string, signer: string) =>
  `its ${chain} carries the certificate of ${INT_SIGNED_BY_ANCHOR} with one bit of the signature value of that certificate flipped, so the signature of the anchor on it does not verify, while its ${signer} is the valid one`;
const INTERMEDIATE_LOOKALIKE = (signer: string) =>
  `its ${signer} is issued by an intermediate CA whose certificate names the anchor \`CA-PP-I\` as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of \`CA-PP-I\` that is not part of \`default_trust_configuration_rp\``;
const CA_FLAG =
  'its signing certificate, issued under the same anchor, has `cA` true in its `basicConstraints`, while its key usage asserts only `digitalSignature`, as that of the valid signing certificate does';
/** The status list signer of `PP-I`, as a fault of its certificate path names it. */
const STATUS_INT_SIGNER = 'its signer certificate';
const statusIntermediate = (state: string) => `${STATUS_INT_SIGNER} is issued by an intermediate CA of \`PP-I\` under the anchor \`CA-PP-I\` whose certificate ${state}`;
const statusPathFaults = <P extends 'status-list' | 'status-list-cwt' | 'identifier-list'>(
  prefix: P,
  of: (target: CheckId | null, text: string) => FaultInfo,
  chain: string,
  target: CheckId = 'status-list-trust',
) => {
  const faults = {
    'intermediate-missing': `its ${chain} header holds only the signer certificate, without the certificate of the intermediate CA \`CA-PP-I-INT\` that issued it`,
    'intermediate-certificate-bitflip': INTERMEDIATE_BITFLIP(`${chain} header`, 'signer certificate'),
    'intermediate-lookalike-ca': INTERMEDIATE_LOOKALIKE('signer certificate'),
    'path-length-exceeded': `${STATUS_INT_SIGNER} is issued by a CA certificate that the intermediate CA \`CA-PP-I-INT\` issued, although the path length constraint of \`CA-PP-I-INT\` is 0, and its ${chain} header carries the signer certificate, that CA certificate and \`CA-PP-I-INT\``,
    'intermediate-no-key-cert-sign': statusIntermediate('has `cA` true and a key usage extension that asserts only `cRLSign`, not `keyCertSign`'),
    'issuer-not-ca': `${STATUS_INT_SIGNER} is issued, under the anchor \`CA-PP-I\`, by a certificate whose \`basicConstraints\` have \`cA\` false`,
    'intermediate-expired': statusIntermediate('has expired one day ago'),
    'intermediate-not-yet-valid': statusIntermediate('becomes valid only one day from now'),
    'intermediate-expired-just': statusIntermediate(EXPIRED_JUST),
    'intermediate-not-yet-valid-just': statusIntermediate(NOT_YET_VALID_JUST),
  };
  // An identifier list is named in the text (`the referenced identifier list`), a Status List Token is its subject (`it`).
  const worded = (text: string) => (prefix === 'identifier-list' ? text.replace(/^its /, `${IDENTIFIER_LIST} is one whose `).replace(/, and its /, ', and whose ') : text);
  return Object.fromEntries(Object.entries(faults).map(([name, text]) => [`${prefix}.${name}`, ppI(of(target, worded(text)))])) as {
    [K in keyof typeof faults as `${P}.${K & string}`]: FaultInfo;
  };
};

const LIST_KEY_P192 = (subject: string, chain: string) =>
  `${subject} signed with a key on the curve P-192 (\`secp192r1\`), under the algorithm of the valid list (\`ES256\`), and its ${chain} header carries a certificate for that key issued under the same anchor as the valid one`;
const FOLLOW_UP_FAULTS = {
  'credential.intermediate-certificate-bitflip': ppI(credential('issuer-trust', INTERMEDIATE_BITFLIP('`x5c` header', 'signing certificate'))),
  'credential.intermediate-lookalike-ca': ppI(credential('issuer-trust', INTERMEDIATE_LOOKALIKE('signing certificate'))),
  'credential.signer-ca-flag': credential('issuer-trust', CA_FLAG),
  'mdoc.intermediate-certificate-bitflip': ppI(mdoc('issuer-trust', INTERMEDIATE_BITFLIP('`x5chain`', 'signing certificate'))),
  'mdoc.intermediate-lookalike-ca': ppI(mdoc('issuer-trust', INTERMEDIATE_LOOKALIKE('signing certificate'))),
  'mdoc.signer-ca-flag': mdoc('issuer-trust', CA_FLAG),
  ...statusPathFaults('status-list', statusList, '`x5c`'),
  ...statusPathFaults('status-list-cwt', statusListCwt, '`x5chain`'),
  ...statusPathFaults('identifier-list', identifierList, '`x5chain`', 'identifier-list-trust'),
  // The identifier list at the boundary of the clock tolerance and on its COSE signature, as the Status List Token has
  // them (review of 2026-12-18, catalogue section 8.12).
  'identifier-list.signer-expired-just': identifierList('identifier-list-trust', `${IL_SIGNER}, issued under the same anchor as the valid one, ${EXPIRED_JUST}`),
  'identifier-list.signer-not-yet-valid-just': identifierList('identifier-list-trust', `${IL_SIGNER}, issued under the same anchor as the valid one, ${NOT_YET_VALID_JUST}`),
  'identifier-list.signature-nil': identifierList('identifier-list-format', `the signature of ${IDENTIFIER_LIST} is \`nil\` instead of a byte string, while its protected header keeps \`alg\` -7 (\`ES256\`)`),
  // A list signer key outside the agreed cryptographic mechanisms, as `credential.key-p192` for the credential.
  'status-list.key-p192': statusList('status-list-signature', LIST_KEY_P192('it is', '`x5c`')),
  'status-list-cwt.key-p192': statusListCwt('status-list-signature', LIST_KEY_P192('it is', '`x5chain`')),
  'identifier-list.key-p192': identifierList('identifier-list-signature', LIST_KEY_P192(`${IDENTIFIER_LIST} is`, '`x5chain`')),
  'identifier-list.anchor-in-chain': identifierList(null, `the \`x5chain\` header of ${IDENTIFIER_LIST} carries, after the signer certificate, the certificate of the trust anchor that issued it`),
  'trust-list.sealed-by-lookalike': lote(
    'trust-list-signer',
    'it is sealed with another key: its `x5c` header carries a self-signed certificate with the subject name of the scheme operator certificate and a newly generated key, with which the seal verifies, instead of the scheme operator certificate the Relying Party is configured with',
  ),
  'trusted-list.signer-lookalike': trustedList(
    'trust-list-signer',
    'it is signed with a certificate newly issued with the subject name, key usage and extended key usage (`id-tsl-kp-tslSigning`) of the scheme operator certificate of `TL-QEAA` and a newly generated key, which is not the certificate the LOTL names in its pointer to `TL-QEAA`',
  ),
  'trusted-list.lotl-signer-lookalike': trustedList(
    'trust-list-signer',
    'it is signed with a certificate newly issued with the subject name, key usage and extended key usage (`id-tsl-kp-tslSigning`) of the certificate the Relying Party is configured with for the LOTL and a newly generated key',
  ),
} as const satisfies Record<string, FaultInfo>;

/** The query of the transaction data test cases, and how a KB-JWT fault for it starts. */
const TRANSACTION_DATA_QUERY = 'default_query_pid_transaction_data';
const transactionData = (text: string): FaultInfo => withQuery(kbJwt('key-binding', text), TRANSACTION_DATA_QUERY);

/**
 * The requests the Relying Party sends (catalogue section 8.10): the self-validation faults of the request-side checks
 * for the syntax of the DCQL query, the parameters of the request object, a multi-signed request, `verifier_info`,
 * `transaction_data` and an encrypted request object; the KB-JWT faults of the transaction data binding (OpenID4VP 1.0
 * Appendix B.3.3.1); and the PID with the optional attributes of the PID Rulebook.
 */
const REQUEST_SIDE_FAULTS = {
  // DCQL syntax (OpenID4VP 1.0 sections 6, 6.1, 6.2, 6.3, 7 and B.3.5).
  'request.dcql-credential-sets-empty': request('dcql', 'its DCQL query carries `credential_sets` with an empty array'),
  'request.dcql-options-empty': request('dcql', 'its DCQL query carries a credential set whose `options` is an empty array'),
  'request.dcql-option-empty': request('dcql', 'its DCQL query carries a credential set with an option that is an empty array'),
  'request.dcql-options-unknown-id': request('dcql', 'its DCQL query carries a credential set with an option that names `other`, the `id` of no credential query'),
  'request.dcql-required-string': request('dcql', 'its DCQL query carries a credential set whose `required` is the string `"true"`'),
  'request.dcql-multiple-string': request('dcql', 'its credential query sets `multiple` to the string `"false"`'),
  'request.dcql-holder-binding-string': request('dcql', 'its credential query sets `require_cryptographic_holder_binding` to the string `"true"`'),
  'request.dcql-meta-missing': request('dcql', 'its credential query has no `meta`'),
  'request.dcql-vct-values-empty': request('dcql', 'the `vct_values` of its credential query is an empty array'),
  'request.dcql-vct-values-number': request('dcql', 'the `vct_values` of its credential query holds the number 1 besides the type of the PID'),
  'request.dcql-trusted-authorities-empty': request('dcql', 'its credential query carries `trusted_authorities` with an empty array'),
  'request.dcql-trusted-authorities-values-empty': request('dcql', 'its credential query carries a `trusted_authorities` entry of type `aki` whose `values` is an empty array'),
  'request.dcql-claims-empty': request('dcql', 'the `claims` of its credential query is an empty array'),
  'request.dcql-claim-duplicate': request('dcql', 'the `claims` of its credential query name the first claim a second time'),
  'request.dcql-path-negative': request('dcql', 'its credential query additionally requests the claims path `["nationalities", -1]`'),
  'request.dcql-path-empty': request('dcql', 'the first claim of its credential query has an empty array as `path`'),
  'request.dcql-values-empty': request('dcql', 'the first claim of its credential query carries `values` with an empty array'),
  'request.dcql-values-object': request('dcql', 'the first claim of its credential query carries `values` with an object as its element'),
  'request.dcql-claim-id-invalid': request('dcql', 'the first claim of its credential query has the `id` `a b`'),
  'request.dcql-claim-id-duplicate': request('dcql', 'the first two claims of its credential query have the same `id`'),
  'request.dcql-claim-sets-without-id': request('dcql', 'its credential query carries `claim_sets`, and its first claim has no `id`'),
  'request.dcql-claim-sets-unknown-id': request('dcql', 'its credential query carries `claim_sets` with an option that names `other`, the `id` of none of its claims'),
  'request.dcql-claim-sets-empty': request('dcql', 'its credential query carries `claim_sets` with an empty array'),
  // The parameters of the request object.
  'request.scope-with-dcql': request('request-parameters', 'its request object carries, besides the `dcql_query`, a `scope` whose value the test environment defines as an alias of a DCQL query'),
  'request.nested-request-uri': request('request-parameters', 'its request object itself carries a `request_uri` member'),
  'request.nested-request': request('request-parameters', 'its request object itself carries a `request` member'),
  'request.request-uri-method-other': request('request-by-reference', 'the `request_uri_method` of its invocation URI is `POST`, in upper case', 'redirect'),
  'request.client-id-mismatch': request(
    'request-object',
    'the `client_id` of its invocation URI is the `x509_hash` Client Identifier of another certificate, while its request object carries that of its own',
    'redirect',
  ),
  'request.aud-other': request('request-object', 'the `aud` of its request object is `https://wallet.example`', 'redirect'),
  'request.redirect-uri-present': request('request-object', 'its request object additionally carries a `redirect_uri`', 'redirect'),
  'request.response-uri-http': request('request-object', 'the `response_uri` of its request object is an `http` URL', 'redirect'),
  'request.response-type-code': request('request-object', 'the `response_type` of its request object is `code`', 'redirect'),
  'request.dc-api-response-type-code': request('dc-api-request', 'the `response_type` of its request object is `code`', 'dc-api'),
  'request.state-missing-unbound': request(
    'state',
    'it carries no `state`, while its credential query, for `default_credential_A`, sets `require_cryptographic_holder_binding` to false',
    'redirect',
  ),
  'request.typ-missing': request('request-signature', 'its request object has no `typ` header'),
  'request.expected-origins-without-own': request('expected-origins', 'its `expected_origins` names only `https://other.example`, not the Origin of its own page', 'dc-api'),
  'request.vp-formats-missing': request('vp-formats', 'its `client_metadata` has no `vp_formats_supported`'),
  'request.vp-formats-format-missing': request('vp-formats', 'its `vp_formats_supported` has no entry for the credential format it requests'),
  'request.wallet-nonce-other': request('wallet-nonce', 'the request object its `request_uri` returns to a POST carries another `wallet_nonce` than the posted one', 'redirect'),
  'request.unregistered-credential': request(
    'registered-attributes',
    'its DCQL query additionally carries a credential query for the credential type `urn:rp-conformance:unregistered:1`, which its registration certificate does not list',
  ),
  'request.client-metadata-string': request('client-metadata', 'its `client_metadata` is a string that holds the JSON serialisation of the metadata, not a JSON object'),
  'request.client-metadata-top-level': request(
    'client-metadata',
    'it carries `jwks`, `encrypted_response_enc_values_supported` and `vp_formats_supported` as members of the request object itself, and no `client_metadata`',
  ),
  'request.verifier-info-object': request('verifier-info', 'its `verifier_info` is the registration certificate entry itself, an object, not an array'),
  'request.verifier-info-credential-ids-empty': request('verifier-info', 'the entry of its `verifier_info` carries `credential_ids` with an empty array'),
  'request.verifier-info-credential-ids-unknown': request('verifier-info', 'the entry of its `verifier_info` carries `credential_ids` that names `other`, the `id` of no credential query'),
  // A multi-signed request (OpenID4VP 1.0 Appendix A.3.2.2); the valid one carries two signatures.
  'request.multisigned-client-id-in-payload': request('dc-api-request', 'it is multi-signed, and its payload also carries `client_id`', 'dc-api'),
  'request.multisigned-verifier-info-in-payload': request('dc-api-request', 'it is multi-signed, and its payload also carries `verifier_info`', 'dc-api'),
  'request.multisigned-nonce-in-header': request('dc-api-request', 'it is multi-signed, and the protected header of its first signature also carries `nonce`', 'dc-api'),
  'request.multisigned-client-id-missing': request('dc-api-request', 'it is multi-signed, and the protected header of its second signature carries no `client_id`', 'dc-api'),
  'request.multisigned-second-signature-bitflip': request('request-signature', 'it is multi-signed, and one bit of the value of its second signature is flipped', 'dc-api'),
  // `transaction_data` (OpenID4VP 1.0 sections 5.1 and 8.4, Appendix B.3.3.1); the valid request carries one entry.
  'request.transaction-data-missing': request('transaction-data', 'it carries no `transaction_data`, while the query it is started for is the one with transaction data'),
  'request.transaction-data-empty': request('transaction-data', 'its `transaction_data` is an empty array'),
  'request.transaction-data-object': request('transaction-data', 'the entry of its `transaction_data` is the JSON object itself, not a string with its base64url encoding'),
  'request.transaction-data-not-json': request('transaction-data', 'the entry of its `transaction_data` is the base64url encoding of the text `not JSON`'),
  'request.transaction-data-no-type': request('transaction-data', 'the object in its `transaction_data` has no `type`'),
  'request.transaction-data-no-credential-ids': request('transaction-data', 'the object in its `transaction_data` has no `credential_ids`'),
  'request.transaction-data-credential-ids-unknown': request('transaction-data', 'the `credential_ids` of the object in its `transaction_data` names `other`, the `id` of no credential query'),
  'request.transaction-data-hashes-alg-empty': request('transaction-data', 'the object in its `transaction_data` carries `transaction_data_hashes_alg` with an empty array'),
  // An encrypted request object (OpenID4VP 1.0 section 5.10, RFC 9101 section 4); the valid one is a JWE with
  // `ECDH-ES` and `A128GCM` to the key of the wallet metadata, around the signed request object.
  'request.request-object-not-encrypted': request(
    'request-object-encryption',
    'the request object its `request_uri` returns to a POST that carried an encryption key in `wallet_metadata` is signed and not encrypted',
    'redirect',
  ),
  'request.request-object-jwe-alg-other': request(
    'request-object-encryption',
    'the encrypted request object uses the key management algorithm `ECDH-ES+A128KW`, which the wallet metadata does not list',
    'redirect',
  ),
  'request.request-object-jwe-enc-other': request(
    'request-object-encryption',
    'the encrypted request object uses the content encryption algorithm `A192GCM`, which the wallet metadata does not list',
    'redirect',
  ),
  'request.request-object-jwe-other-key': request('request-object-encryption', 'the request object is encrypted to a newly generated key instead of the key of the wallet metadata', 'redirect'),
  'request.request-object-jwe-cty-missing': request('request-object-encryption', 'the JWE around the signed request object has no `cty` header', 'redirect'),
  'request.request-object-jwe-unsigned': request(
    'request-object-encryption',
    'the JWE holds the claims of the request object directly, as its plaintext, instead of the signed request object',
    'redirect',
  ),
  // The transaction data binding of the KB-JWT (OpenID4VP 1.0 Appendix B.3.3.1).
  'presentation.kb-transaction-data-hashes-missing': transactionData('its KB-JWT carries no `transaction_data_hashes`'),
  'presentation.kb-transaction-data-hashes-empty': transactionData('the `transaction_data_hashes` of its KB-JWT is an empty array'),
  'presentation.kb-transaction-data-hash-other': transactionData(
    'the hash in the `transaction_data_hashes` of its KB-JWT is computed over other transaction data: the object of the request with the additional member `rp_conformance` `other`, base64url-encoded',
  ),
  'presentation.kb-transaction-data-hash-decoded': transactionData(
    'the hash in the `transaction_data_hashes` of its KB-JWT is computed over the base64url-decoded octets of the string in `transaction_data`, not over the string itself',
  ),
  'presentation.kb-transaction-data-hash-alg-other': transactionData(
    'the hash in the `transaction_data_hashes` of its KB-JWT is computed with a hash algorithm that the request does not allow, and its `transaction_data_hashes_alg` names that algorithm: SHA-384 (`sha-384`), or SHA-512 when the `transaction_data_hashes_alg` of the request lists SHA-384',
  ),
  'presentation.kb-transaction-data-hashes-alg-missing': transactionData(
    'its KB-JWT carries no `transaction_data_hashes_alg`, while its `transaction_data_hashes` holds the SHA-256 hash and the request names `transaction_data_hashes_alg`',
  ),
  // The long form of the media type in `typ` (RFC 7515 section 4.1.9): recorded, not judged.
  'credential.typ-application-prefix': credential('format', 'the `typ` header of its Issuer-signed JWT is `application/dc+sd-jwt`, the media type with its `application/` prefix'),
  // The PID with the optional attributes of the PID Rulebook.
  'credential.pid-optional': sdJwtVariant(
    null,
    'it also carries the optional attributes of the PID rulebook: `address` (with `formatted`, `street_address`, `house_number`, `locality`, `region`, `postal_code` and `country`), `personal_administrative_number`, `picture`, `birth_family_name`, `birth_given_name`, `sex`, `email`, `phone_number`, `date_of_expiry`, `date_of_issuance`, `document_number`, `issuing_authority`, `issuing_country`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and `age_equal_or_over` (with `18`)',
    'default_query_pid_optional',
  ),
  'mdoc.pid-optional': mdocVariant(
    null,
    'it also carries the optional elements of the PID rulebook: `resident_address`, `resident_country`, `resident_state`, `resident_city`, `resident_postal_code`, `resident_street`, `resident_house_number`, `personal_administrative_number`, `portrait` (a byte string), `family_name_birth`, `given_name_birth`, `sex`, `email_address`, `mobile_phone_number`, `issuance_date`, `document_number`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and `age_over_18`',
    'default_query_pid_optional_mdoc',
  ),
} as const satisfies Record<string, FaultInfo>;

export const FAULTS = {
  // Credential (SD-JWT VC), after a valid issuance: the issuer-signed JWT is decoded, changed and signed again.
  // The validity period ends at the new `exp` and starts one hour before it (`endValidityAt`): `iat` and `nbf` lie
  // before `exp` and within the validity period of the signing certificate, so the time of expiry is the only reason
  // to refuse it.
  'credential.exp-past': credential(
    'validity',
    'the validity period of its Issuer-signed JWT has ended: `iat` and `nbf` lie one hour before `exp`, and its `exp` claim is the current time minus `T_skew` minus one hour',
  ),
  'credential.exp-within-skew': credential(
    null,
    'the validity period of its Issuer-signed JWT has ended: `iat` and `nbf` lie one hour before `exp`, and its `exp` claim is the current time minus half of `T_skew`',
  ),
  'credential.nbf-future': credential('validity', 'its Issuer-signed JWT carries an `nbf` claim set to the current time plus `T_skew` plus one hour'),
  'credential.signature-bitflip': credential('issuer-signature', 'one bit of the signature value of its Issuer-signed JWT is flipped'),
  'credential.signature-der': credential(
    'issuer-signature',
    'the signature value of its Issuer-signed JWT is the valid `ES256` signature in its DER encoding (an ASN.1 `SEQUENCE` of the two integers) instead of the 64 octets `R || S`',
  ),
  'credential.status-no-idx': credential('status-reference', 'its `status.status_list` object has no `idx` member'),
  'credential.status-no-uri': credential('status-reference', 'its `status.status_list` object has no `uri` member'),
  'credential.status-idx-negative': credential('status-reference', 'the `idx` member of its `status.status_list` object is -1'),
  'credential.status-idx-string': credential(
    'status-reference',
    'the `idx` member of its `status.status_list` object is the string `7` instead of a number',
  ),
  'credential.status-uri-invalid': credential('status-reference', 'the `uri` member of its `status.status_list` object is the string `not a uri`'),
  'credential.status-idx-out-of-range': credential('status-index', SHARED_TEXT.outOfRange),
  'credential.no-status': credential('status-reference', 'it carries no `status` claim'),
  'credential.no-cnf': credential('key-binding', 'its Issuer-signed JWT carries no `cnf` claim, so it is bound to no key'),
  'credential.minimal-cnf-jwk': credential(null, 'the `jwk` member of its `cnf` claim carries only the members `kty`, `crv`, `x` and `y`'),

  // Credential (SD-JWT VC), IssuerIntegrity: the issuer-signed JWT, its disclosures or its signing certificate.
  'credential.alg-none': credential('issuer-signature', 'its Issuer-signed JWT is an unsecured JWT with `alg` `none` and an empty signature'),
  'credential.alg-hs256': credential(
    'issuer-signature',
    'its Issuer-signed JWT is protected with `HS256`, keyed with the PEM encoding of the public key of the signing certificate in its `x5c` header',
  ),
  'credential.es256k': credential(
    'issuer-signature',
    'its Issuer-signed JWT is signed with `ES256K` by a key on curve secp256k1, whose certificate is issued under the same anchor and carried in `x5c`',
  ),
  'credential.no-x5c': credential('format', 'the header of its Issuer-signed JWT carries no `x5c` member'),
  'credential.embedded-root': credential(
    'issuer-trust',
    'it is signed by a certificate issued by `CA-X` with the subject alternative names of the signing certificate of `PP-A`, and its `x5c` header carries that certificate followed by the self-signed certificate of `CA-X`',
  ),
  'credential.self-signed': credential(
    'issuer-trust',
    'it is signed by a self-signed certificate with the subject alternative names of the signing certificate of `PP-A`, which is the only certificate in its `x5c` header',
  ),
  'credential.typ-missing': credential('format', 'the header of its Issuer-signed JWT has no `typ` member'),
  'credential.typ-jwt': credential('format', 'the `typ` header of its Issuer-signed JWT is `JWT`'),
  'credential.typ-vc-sd-jwt': credential('format', 'the `typ` header of its Issuer-signed JWT is the former media type `vc+sd-jwt`'),
  'credential.disclosure-foreign': credential(
    'disclosures',
    'it carries an additional disclosure for the claim `family_name` with the value `Musterfrau`, whose digest does not occur in the Issuer-signed JWT',
  ),
  'credential.disclosure-modified': credential(
    'disclosures',
    'the value in its disclosure of `family_name` is changed to `Musterfrau`, with the salt and the claim name kept',
  ),
  'credential.disclosure-duplicate': credential('disclosures', 'its disclosure of `family_name` is presented twice'),
  'credential.digest-duplicate': credential('disclosures', 'the digest of its disclosure of `family_name` occurs twice in the `_sd` array of the Issuer-signed JWT'),
  'credential.disclosure-name-sd': credential(
    'disclosures',
    'it carries an additional disclosure, referenced from the `_sd` array of the Issuer-signed JWT, whose claim name is `_sd`',
  ),
  'credential.disclosure-name-ellipsis': credential(
    'disclosures',
    'it carries an additional disclosure, referenced from the `_sd` array of the Issuer-signed JWT, whose claim name is `...`',
  ),
  'credential.disclosure-name-present': credential(
    'disclosures',
    'its Issuer-signed JWT also carries `family_name` as a plain claim, at the same level as the disclosure of `family_name`',
  ),
  'credential.disclosure-two-elements': credential(
    'disclosures',
    'its disclosure of `family_name`, referenced from the `_sd` array of an object, has two elements (salt and value) instead of three',
  ),
  'credential.disclosure-four-elements': credential(
    'disclosures',
    'its disclosure of `family_name`, referenced from the `_sd` array of an object, has four elements (salt, claim name, value and a further string) instead of three',
  ),
  'credential.disclosure-array-three-elements': credential(
    'disclosures',
    'its claim `nationalities` is a plain array whose element is a selectively disclosable array element, and the disclosure of that element has three elements (salt, name and value) instead of two',
  ),
  'credential.sd-alg-md5': credential('disclosures', 'its `_sd_alg` claim is `md5`, and every digest is computed with MD5, as is the `sd_hash` of the KB-JWT'),
  'credential.sd-alg-sha1': credential('disclosures', 'its `_sd_alg` claim is `sha-1`, and every digest is computed with SHA-1, as is the `sd_hash` of the KB-JWT'),
  'credential.vct-other': credential('format', 'its `vct` claim is `urn:eudi:other:1` instead of the type the request asks for'),
  'credential.decoys': credential(null, 'the `_sd` array of its Issuer-signed JWT additionally contains three decoy digests'),
  'credential.recursive-disclosures': credential(
    null,
    'its claim `place_of_birth` is disclosed recursively: the disclosure of `place_of_birth` holds an object whose members `locality` and `country` are themselves selectively disclosable',
  ),
  'credential.signer-expired': credential('issuer-trust', SHARED_TEXT.signerExpired),
  'credential.signer-not-yet-valid': credential('issuer-trust', SHARED_TEXT.signerNotYetValid),
  'credential.intermediate-expired': { ...credential('issuer-trust', SHARED_TEXT.intermediateExpired), issuer: 'PP-I' },
  'credential.intermediate-missing': { ...credential('issuer-trust', SHARED_TEXT.intermediateMissing), issuer: 'PP-I' },
  'credential.issuer-not-ca': { ...credential('issuer-trust', SHARED_TEXT.issuerNotCa), issuer: 'PP-I' },
  'credential.key-p192': credential('issuer-signature', SHARED_TEXT.keyP192),
  'credential.key-rsa1024': credential('issuer-signature', SHARED_TEXT.keyRsa1024),
  'credential.critical-extension': credential('issuer-trust', SHARED_TEXT.criticalExtension),

  // Credential (mdoc), after a valid issuance: the MSO is decoded, changed and its IssuerAuth signed again.
  'mdoc.valid-until-past': mdoc(
    'validity',
    'the `validUntil` value in the `validityInfo` of its MSO is set to the current time minus `T_skew` minus one hour',
  ),
  'mdoc.valid-from-future': mdoc(
    'validity',
    'the `validFrom` value in the `validityInfo` of its MSO is set to the current time plus `T_skew` plus one hour',
  ),
  'mdoc.expected-update-past': mdoc(
    null,
    'the `expectedUpdate` value in the `validityInfo` of its MSO lies one day in the past, while `validUntil` lies in the future',
  ),
  'mdoc.signature-bitflip': mdoc('issuer-signature', 'one bit of the signature value of its `IssuerAuth` structure is flipped'),
  'mdoc.signature-der': mdoc(
    'issuer-signature',
    'the signature value of its `IssuerAuth` structure is the valid `ES256` signature in its DER encoding (an ASN.1 `SEQUENCE` of the two integers) instead of the 64 octets `r || s`',
  ),
  'mdoc.issuer-auth-duplicate-label': mdoc(
    'format',
    'the protected header of its `IssuerAuth` structure carries the label `alg` (1) twice, both times with the value -7 (`ES256`), and the signature is made over those bytes',
  ),
  'mdoc.mso-not-tag24': mdoc(
    'format',
    'the payload of its `IssuerAuth` structure is the MSO itself instead of `MobileSecurityObjectBytes` (the MSO as an embedded CBOR data item, tag 24), and the signature is made over that payload',
  ),
  'mdoc.status-no-idx': mdoc('status-reference', 'the `status_list` map in the `status` element of its MSO has no `idx` entry'),
  'mdoc.status-no-uri': mdoc('status-reference', 'the `status_list` map in the `status` element of its MSO has no `uri` entry'),
  'mdoc.status-idx-negative': mdoc('status-reference', 'the `idx` entry of the `status_list` map in its MSO is -1'),
  'mdoc.status-idx-text': mdoc(
    'status-reference',
    'the `idx` entry of the `status_list` map in its MSO is the text string `7` instead of an unsigned integer',
  ),
  'mdoc.status-uri-invalid': mdoc('status-reference', 'the `uri` entry of the `status_list` map in its MSO is the text string `not a uri`'),
  'mdoc.status-idx-out-of-range': mdoc('status-index', SHARED_TEXT.outOfRange),
  'mdoc.no-status': mdoc('status-reference', 'its MSO carries no `status` element'),
  'mdoc.no-device-key': mdoc('key-binding', 'its MSO carries no `deviceKeyInfo`, so it is bound to no device key'),

  // Credential (mdoc), IssuerIntegrity: the IssuerSigned structure, the MSO or the document signer certificate.
  'mdoc.element-value-changed': mdoc(
    'disclosures',
    'the `elementValue` of its `IssuerSignedItem` for `family_name` is changed to `Musterfrau`, so its digest no longer matches the MSO',
  ),
  'mdoc.digest-id-unknown': mdoc(
    'disclosures',
    'the `digestID` of its `IssuerSignedItem` for `family_name` is changed to a value for which the MSO holds no digest',
  ),
  'mdoc.mso-doctype-other': mdoc(
    'format',
    'the `docType` in its MSO is `org.iso.18013.5.1.mDL`, while the document in the DeviceResponse keeps the `docType` `eu.europa.ec.eudi.pid.1`',
  ),
  'mdoc.digest-sha1': mdoc('disclosures', 'the `digestAlgorithm` of its MSO is `SHA-1`, and every value digest is computed with SHA-1'),
  'mdoc.digest-reencoded-item': mdoc(
    'disclosures',
    'its `IssuerSignedItem` for `family_name` is encoded again with the same content, the `digestID` written in more bytes than its shortest form, so that its bytes are not those the MSO digests',
  ),
  'mdoc.digest-truncated': mdoc(
    'disclosures',
    'the value digest of its `IssuerSignedItem` for `family_name` in the MSO is cut to its first 20 bytes',
  ),
  'mdoc.doctype-other': mdoc(
    'format',
    'it is of the `docType` `org.iso.18013.5.1.mDL`, in its MSO and in the document, instead of the `docType` the request asks for',
  ),
  'mdoc.embedded-root': mdoc(
    'issuer-trust',
    'it is signed by a document signer certificate issued by `CA-X` for `PP-A`, and the `x5chain` of its `IssuerAuth` carries that certificate followed by the self-signed certificate of `CA-X`',
  ),
  'mdoc.ds-no-eku': mdoc(
    'issuer-trust',
    'its document signer certificate, issued under the same anchor, has no extended key usage `1.0.18013.5.1.2`',
  ),
  // Replaces `mdoc.signed-after-ds-expiry`, whose `signed` value lay in the future: a second reason to reject it.
  'mdoc.signed-before-ds-validity': mdoc(
    'issuer-trust',
    'its document signer certificate, issued under the same anchor and valid now, became valid one day ago, one day after the `signed` time in the `validityInfo` of its MSO; the MSO itself is that of the valid credential (`signed` and `validFrom` two days ago, `validUntil` in the future)',
  ),
  'mdoc.signer-expired': mdoc('issuer-trust', SHARED_TEXT.signerExpired),
  'mdoc.signer-not-yet-valid': mdoc('issuer-trust', SHARED_TEXT.signerNotYetValid),
  'mdoc.intermediate-expired': { ...mdoc('issuer-trust', SHARED_TEXT.intermediateExpired), issuer: 'PP-I' },
  'mdoc.intermediate-missing': { ...mdoc('issuer-trust', SHARED_TEXT.intermediateMissing), issuer: 'PP-I' },
  'mdoc.issuer-not-ca': { ...mdoc('issuer-trust', SHARED_TEXT.issuerNotCa), issuer: 'PP-I' },
  'mdoc.key-p192': mdoc('issuer-signature', SHARED_TEXT.keyP192),
  'mdoc.key-rsa1024': mdoc('issuer-signature', SHARED_TEXT.keyRsa1024),
  'mdoc.critical-extension': mdoc('issuer-trust', SHARED_TEXT.criticalExtension),

  // Status List Token (JWT), after a valid build: decoded, changed and signed again, or served in another form.
  'status-list.signature-bitflip': statusList('status-list-signature', 'one bit of its signature value is flipped'),
  'status-list.alg-none': statusList('status-list-signature', 'it is an unsecured JWT with `alg` `none` and an empty signature'),
  'status-list.bare-list': statusList(
    'status-list-format',
    'the Test Status Provider serves the bare status list JSON object (`bits`, `lst`) instead of a Status List Token',
  ),
  'status-list.exp-past': statusList(
    'status-list-validity',
    'its `iat` claim lies one hour before its `exp` claim, and its `exp` claim is the current time minus `T_skew` minus one hour',
  ),
  'status-list.sub-other': statusList('status-list-subject', 'its `sub` claim is the URI of a different status list'),
  'status-list.typ-jwt': statusList('status-list-type', 'its `typ` header is `JWT`'),
  'status-list.no-sub': statusList('status-list-claims', 'its payload has no `sub` claim'),
  'status-list.no-iat': statusList('status-list-claims', 'its payload has no `iat` claim'),
  'status-list.no-status-list': statusList('status-list-claims', 'its payload has no `status_list` claim'),
  'status-list.no-bits': statusList('status-list-claims', 'its `status_list` claim has no `bits` member'),
  'status-list.no-lst': statusList('status-list-claims', 'its `status_list` claim has no `lst` member'),
  'status-list.signer-ca-x': statusList('status-list-trust', 'it is signed by a certificate issued by `CA-X`, with that certificate chain in `x5c`'),
  'status-list.no-x5c': statusList('status-list-trust', 'it carries no `x5c` header, so its signer cannot be validated'),
  'status-list.signer-self-signed': statusList('status-list-trust', SHARED_TEXT.selfSigned),
  'status-list.signer-pp-b-revocation': statusList('status-list-trust', SHARED_TEXT.ppB),
  'status-list.signer-wp-a-revocation': statusList('status-list-trust', SHARED_TEXT.wpA),
  'status-list.signer-ac-a': statusList('status-list-trust', SHARED_TEXT.acA),
  'status-list.signer-credential-certificate': statusList('status-list-trust', SHARED_TEXT.credentialCertificate),
  'status-list.signer-other-issuance-certificate': statusList('status-list-trust', SHARED_TEXT.otherIssuanceCertificate),
  'status-list.embedded-root': statusList(
    'status-list-trust',
    'its signer certificate chains to a self-signed root that `x5c` includes and that is not part of `default_trust_configuration_rp`',
  ),
  'status-list.signer-expired': statusList('status-list-trust', SHARED_TEXT.expired),
  'status-list.signer-not-yet-valid': statusList('status-list-trust', SHARED_TEXT.notYetValid),
  'status-list.lst-not-base64url': statusList('status-list-decoding', 'the `lst` member of its `status_list` claim is not valid base64url'),
  'status-list.lst-not-zlib': statusList(
    'status-list-decoding',
    'the `lst` member of its `status_list` claim decodes to bytes that are not valid ZLIB data',
  ),
  'status-list.decompression-bomb': statusList('status-list-decoding', SHARED_TEXT.bomb),
  'status-list.bits-3': statusList('status-list-decoding', SHARED_TEXT.bits3),
  'status-list.es256k': statusList('status-list-signature', SHARED_TEXT.es256k),
  'status-list.hs256-public-key': statusList(
    'status-list-signature',
    'it is protected with `HS256`, keyed with the encoded public key of the certificate in its `x5c` header',
  ),

  // Status List Token (CWT), after a valid build: the COSE_Sign1 is decoded, changed and signed again.
  'status-list-cwt.signature-bitflip': statusListCwt('status-list-signature', 'one bit of its signature value is flipped'),
  'status-list-cwt.bare-list': statusListCwt(
    'status-list-format',
    'the Test Status Provider serves the bare status list CBOR map (`bits`, `lst`) instead of a Status List Token',
  ),
  'status-list-cwt.exp-past': statusListCwt(
    'status-list-validity',
    'its issued at claim (6) lies one hour before its expiration time (4), and its expiration time is the current time minus `T_skew` minus one hour',
  ),
  'status-list-cwt.sub-other': statusListCwt('status-list-subject', 'its subject (2) is the URI of a different status list'),
  'status-list-cwt.typ-cwt': statusListCwt('status-list-type', 'its type header (16) is `application/cwt`'),
  'status-list-cwt.no-sub': statusListCwt('status-list-claims', 'its claims set has no subject (2)'),
  'status-list-cwt.no-iat': statusListCwt('status-list-claims', 'its claims set has no issued at claim (6)'),
  'status-list-cwt.no-status-list': statusListCwt('status-list-claims', 'its claims set has no status list claim (65533)'),
  'status-list-cwt.no-bits': statusListCwt('status-list-claims', 'its status list claim has no `bits` entry'),
  'status-list-cwt.no-lst': statusListCwt('status-list-claims', 'its status list claim has no `lst` entry'),
  'status-list-cwt.signer-ca-x': statusListCwt(
    'status-list-trust',
    'it is signed by a certificate issued by `CA-X`, with that certificate chain in `x5chain`',
  ),
  'status-list-cwt.no-x5chain': statusListCwt('status-list-trust', 'it carries no `x5chain` header, so its signer cannot be validated'),
  'status-list-cwt.signer-self-signed': statusListCwt('status-list-trust', SHARED_TEXT.selfSigned),
  'status-list-cwt.signer-pp-b-revocation': statusListCwt('status-list-trust', SHARED_TEXT.ppB),
  'status-list-cwt.signer-wp-a-revocation': statusListCwt('status-list-trust', SHARED_TEXT.wpA),
  'status-list-cwt.signer-ac-a': statusListCwt('status-list-trust', SHARED_TEXT.acA),
  'status-list-cwt.signer-credential-certificate': statusListCwt('status-list-trust', SHARED_TEXT.credentialCertificate),
  'status-list-cwt.signer-other-issuance-certificate': statusListCwt('status-list-trust', SHARED_TEXT.otherIssuanceCertificate),
  'status-list-cwt.embedded-root': statusListCwt(
    'status-list-trust',
    'its signer certificate chains to a self-signed root that `x5chain` includes and that is not part of `default_trust_configuration_rp`',
  ),
  'status-list-cwt.signer-expired': statusListCwt('status-list-trust', SHARED_TEXT.expired),
  'status-list-cwt.signer-not-yet-valid': statusListCwt('status-list-trust', SHARED_TEXT.notYetValid),
  'status-list-cwt.lst-not-zlib': statusListCwt('status-list-decoding', 'the `lst` entry of its status list claim is not valid ZLIB data'),
  'status-list-cwt.decompression-bomb': statusListCwt('status-list-decoding', SHARED_TEXT.bomb),
  'status-list-cwt.bits-3': statusListCwt('status-list-decoding', SHARED_TEXT.bits3),
  'status-list-cwt.es256k': statusListCwt('status-list-signature', SHARED_TEXT.es256k),
  'status-list-cwt.mac0-public-key': statusListCwt(
    'status-list-signature',
    'it is protected with a `COSE_Mac0` structure using HMAC 256/256, keyed with the encoded public key of the certificate in its `x5chain` header',
  ),

  // Identifier list (CWT, ISO/IEC 18013-5 second edition), after a valid build.
  'identifier-list.signature-bitflip': identifierList(
    'identifier-list-signature',
    'one bit of the signature value of the referenced identifier list is flipped',
  ),
  'identifier-list.exp-past': identifierList(
    'identifier-list-validity',
    'the issued at claim (6) of the referenced identifier list lies one hour before its expiration time (4), and its expiration time lies `T_skew` plus one hour in the past',
  ),
  'identifier-list.signer-ca-x': identifierList('identifier-list-trust', 'the referenced identifier list is signed by a certificate issued by `CA-X`'),

  // Presentation (SD-JWT VC): the KB-JWT the Conformance Wallet appends for the request, decoded, changed and signed
  // again with the holder key, or replaced.
  'presentation.kb-nonce-other': kbJwt('key-binding', 'the `nonce` claim of its KB-JWT is a newly generated random value instead of the `nonce` of the request'),
  'presentation.kb-aud-other-client': kbJwt(
    'key-binding',
    'the `aud` claim of its KB-JWT is the Client Identifier of another Relying Party: the prefix `x509_hash:` followed by the hash of a different certificate',
    'redirect',
  ),
  'presentation.kb-aud-no-prefix': kbJwt(
    'key-binding',
    'the `aud` claim of its KB-JWT is the Client Identifier of the request without its prefix `x509_hash:`',
    'redirect',
  ),
  'presentation.kb-aud-missing': kbJwt('key-binding', 'its KB-JWT has no `aud` claim'),
  'presentation.kb-aud-array': kbJwt(
    'key-binding',
    'the `aud` claim of its KB-JWT is an array that holds the Client Identifier of the request as its only element, instead of the string',
    'redirect',
  ),
  'presentation.kb-nonce-missing': kbJwt('key-binding', 'its KB-JWT has no `nonce` claim'),
  'presentation.kb-aud-client-id': kbJwt(
    'key-binding',
    'the `aud` claim of its KB-JWT is the Client Identifier of the request instead of `origin:` followed by the Origin of the page',
    'dc-api',
  ),
  'presentation.kb-aud-other-origin': kbJwt(
    'key-binding',
    'the `aud` claim of its KB-JWT is `origin:https://other.example` instead of `origin:` followed by the Origin of the page',
    'dc-api',
  ),
  'presentation.kb-iat-past': kbJwt('kb-freshness', 'the `iat` claim of its KB-JWT is set to the current time minus `T_kb` minus one hour'),
  'presentation.kb-iat-future': kbJwt('kb-freshness', 'the `iat` claim of its KB-JWT is set to the current time plus `T_skew` plus one hour'),
  'presentation.kb-signature-bitflip': kbJwt('key-binding', 'one bit of the signature value of its KB-JWT is flipped'),
  'presentation.kb-other-key': kbJwt(
    'key-binding',
    'its KB-JWT is signed with a newly generated P-256 key instead of the key in the `cnf` claim of the credential',
  ),
  'presentation.no-kb-jwt': kbJwt('key-binding', 'it carries no KB-JWT: the presented SD-JWT ends with `~` after its last disclosure'),
  'presentation.kb-typ-missing': kbJwt('key-binding', 'the header of its KB-JWT has no `typ` member'),
  'presentation.kb-typ-jwt': kbJwt('key-binding', 'the `typ` header of its KB-JWT is `JWT`'),
  'presentation.kb-sd-hash-other': kbJwt(
    'key-binding',
    'the `sd_hash` claim of its KB-JWT is computed over the presented SD-JWT without its last disclosure',
  ),
  'presentation.kb-alg-none': kbJwt('key-binding', 'its KB-JWT is an unsecured JWT with `alg` `none` and an empty signature'),
  'presentation.kb-hs256-public-key': kbJwt(
    'key-binding',
    'its KB-JWT is protected with `HS256`, keyed with the PEM encoding of the public key in the `cnf` claim of the credential',
  ),
  'presentation.kb-es256k': {
    ...kbJwt(
      'key-binding',
      'the credential is bound (`cnf`) to a key of the Conformance Wallet on curve secp256k1, and its KB-JWT is signed with that key and `alg` `ES256K`',
    ),
    holderCurve: 'secp256k1',
  },

  // Presentation (mdoc): the DeviceResponse the Conformance Wallet builds for the request, with the SessionTranscript
  // computed from different values, or the DeviceSigned structure changed.
  'presentation.transcript-nonce': deviceAuth(
    'key-binding',
    'the SessionTranscript its device signature covers is computed with a newly generated `nonce` instead of the `nonce` of the request',
  ),
  'presentation.transcript-client-id': deviceAuth(
    'key-binding',
    'the `OpenID4VPHandover` in the SessionTranscript its device signature covers is computed with the Client Identifier of another Relying Party instead of the `client_id` of the request',
    'redirect',
  ),
  'presentation.transcript-client-id-no-prefix': deviceAuth(
    'key-binding',
    'the `OpenID4VPHandover` in the SessionTranscript its device signature covers is computed with the Client Identifier of the request without its prefix `x509_hash:`',
    'redirect',
  ),
  'presentation.transcript-response-uri': deviceAuth(
    'key-binding',
    'the `OpenID4VPHandover` in the SessionTranscript its device signature covers is computed with a `response_uri` other than that of the request',
    'redirect',
  ),
  'presentation.transcript-jwk-thumbprint': deviceAuth(
    'key-binding',
    'the SessionTranscript its device signature covers is computed with the JWK thumbprint of a newly generated key instead of that of the encryption key of the request',
  ),
  'presentation.transcript-jwk-thumbprint-null': deviceAuth(
    'key-binding',
    'the SessionTranscript its device signature covers is computed with `null` as the JWK thumbprint, although the response is encrypted to the encryption key of the request',
  ),
  'presentation.transcript-origin': deviceAuth(
    'key-binding',
    'the `OpenID4VPDCAPIHandover` in the SessionTranscript its device signature covers is computed with the Origin `https://other.example` instead of the Origin of the page',
    'dc-api',
  ),
  'presentation.transcript-origin-prefixed': deviceAuth(
    'key-binding',
    'the `OpenID4VPDCAPIHandover` in the SessionTranscript its device signature covers is computed with the Origin of the page written with the prefix `origin:`',
    'dc-api',
  ),
  'presentation.device-signature-bitflip': deviceAuth('key-binding', 'one bit of the signature value of its `DeviceSignature` is flipped'),
  'presentation.device-signature-other-key': deviceAuth(
    'key-binding',
    'its `DeviceSignature` is made with a newly generated P-256 key instead of the device key in the `deviceKeyInfo` of the MSO',
  ),
  'presentation.no-device-auth': deviceAuth('key-binding', 'the `deviceSigned` structure of its document has no `deviceAuth`'),
  'presentation.device-signature-missing': deviceAuth('key-binding', 'the `deviceAuth` of its document is present and empty, without a `deviceSignature`'),
  'presentation.device-signature-doctype-other': deviceAuth(
    'key-binding',
    'its `DeviceSignature` covers a `DeviceAuthentication` structure that names the `docType` `org.iso.18013.5.1.mDL`, while its document has the `docType` of the PID',
  ),
  'presentation.device-signature-not-detached': deviceAuth(
    'key-binding',
    'its `DeviceSignature` carries its payload (`DeviceAuthenticationBytes`) instead of `nil`, and is made over that payload',
  ),
  'presentation.device-signed-element': deviceAuth(
    'key-binding',
    'the `DeviceNameSpaces` its device signature covers contain the element `family_name` with the value `Musterfrau` in the namespace `eu.europa.ec.eudi.pid.1`, which the MSO does not authorise through `keyAuthorizations`',
  ),
  'presentation.device-signature-es256k': {
    ...deviceAuth(
      'key-binding',
      'the mdoc is bound (`deviceKeyInfo`) to a key of the Conformance Wallet on curve secp256k1, and its `DeviceSignature` is made with that key and algorithm `ES256K` (-47)',
    ),
    holderCurve: 'secp256k1',
  },

  // Presentation in either format: the `vp_token` entry of an earlier transaction (SessionBinding_005).
  'presentation.replay': {
    point: 'presentation',
    target: 'key-binding',
    text: 'its `vp_token` carries, unchanged, the presentation the Conformance Wallet sent in T1, while the Authorization Response itself is encrypted to the encryption key of T2',
  },

  // Trust list: a new version of a LoTE or of a Trusted List that the Test Trust Infrastructure publishes, with one
  // property that makes it unusable, or (stale-within-grace) usable only as stale.
  'trust-list.seal-bitflip': lote('trust-list-signature', 'one bit of the signature value of its JAdES seal is flipped'),
  'trust-list.sealed-by-ca-x': lote(
    'trust-list-signer',
    'it is sealed by a certificate issued by `CA-X`, which its `x5c` header carries, instead of the scheme operator certificate',
  ),
  'trust-list.wrong-type': lote(
    'trust-list-type',
    'its `LoTEType` is that of a Wallet Providers list (`http://uri.etsi.org/19602/LoTEType/EUWalletProvidersList`), while it is published at the location of `TL-PID` and sealed by its scheme operator',
  ),
  'trust-list.stale-within-grace': lote(
    null,
    'its `NextUpdate` lies half of the grace period `G` in the past, and its `ListIssueDateTime` one month before that',
  ),
  'trust-list.stale-after-grace': lote(
    'trust-list-freshness',
    'its `NextUpdate` lies the grace period `G` plus one hour in the past, and its `ListIssueDateTime` one month before that',
  ),
  'trust-list.rollback': lote(
    'trust-list-sequence',
    'its `LoTESequenceNumber` is one lower than that of the version the Relying Party retrieved before, and its `ListIssueDateTime` one day earlier',
  ),
  'trusted-list.signer-ca-x': trustedList(
    'trust-list-signer',
    'it is signed by a certificate issued by `CA-X`, which is not the certificate the LOTL names in its pointer to `TL-QEAA`',
  ),

  // Request (self-validation of the request-side checks only): a valid request of the reference Relying Party's form,
  // changed in one property. The harness never sends these; it checks the requests the Relying Party sends.
  'request.unsigned-parameter': request('request-by-reference', 'its invocation URI additionally carries the parameter `nonce`', 'redirect'),
  'request.request-uri-http': request('request-by-reference', 'the `request_uri` of its invocation URI is an `http` URL', 'redirect'),
  'request.response-mode-direct-post': request('request-object', 'its request object asks for response mode `direct_post`', 'redirect'),
  'request.nonce-short': request('nonce', 'its `nonce` is `abc123`'),
  'request.nonce-reused': request('nonce', 'it carries the `nonce` of an earlier request'),
  'request.state-short': request('state', 'its `state` is `1`', 'redirect'),
  // Not `response_uri` since the spec review of 2026-11-20: OpenID4VP 1.0 Appendix A.2 allows additional parameters.
  'request.dc-api-response-mode-unencrypted': request('dc-api-request', 'its request object asks for response mode `dc_api` (an unencrypted response)', 'dc-api'),
  'request.expected-origins-other': request('expected-origins', 'its `expected_origins` also names `https://other.example`', 'dc-api'),
  'request.enc-key-private': request('encryption-key', 'the encryption key in its `client_metadata` carries the private key member `d`'),
  'request.enc-values-one': request('enc-values', 'its `encrypted_response_enc_values_supported` lists only `A128GCM`'),
  'request.enc-key-reused': request('ephemeral-key', 'it carries the encryption key of an earlier request'),
  'request.vp-formats-es256k': request('vp-formats', 'its `vp_formats_supported` also lists the algorithm `ES256K` for SD-JWT VC and -47 for mdoc'),
  'request.dcql-duplicate-id': request('dcql', 'its DCQL query carries a second credential query with the same `id`'),
  'request.holder-binding-false': request('holder-binding', 'its credential query for the PID sets `require_cryptographic_holder_binding` to false'),
  'request.trusted-authorities-other': request('trusted-authorities', 'its `trusted_authorities` names the key identifier of `CA-X`'),
  'request.typ-jwt': request('request-signature', 'the `typ` header of its request object is `JWT`'),
  'request.client-id-other': request('client-id', 'its `client_id` is the `x509_hash` Client Identifier of another certificate'),
  'request.x5c-anchor': request('access-certificate-chain', 'the `x5c` header of its request object also carries the trust anchor of `AC-A`'),
  'request.access-certificate-plain': request(
    'access-certificate',
    'it is signed with an end-entity certificate of `AC-A` without the policy, contact and subject of an access certificate',
  ),
  'request.registration-certificate-missing': request('registration-certificate', 'it carries no `verifier_info`'),
  // The signature of the request object and the validity and trust of the two certificates of the Relying Party
  // (review of 2026-12-18, catalogue section 8.12): each check was in the validator without a fault that proves it.
  'request.signature-bitflip': request('request-signature', 'one bit of the signature value of its request object is flipped'),
  'request.access-certificate-expired': request('access-certificate', 'its access certificate, issued by `AC-A` with the subject, policy and contact of the valid one, has expired one day ago'),
  'request.access-certificate-not-yet-valid': request('access-certificate', 'its access certificate, issued by `AC-A` with the subject, policy and contact of the valid one, becomes valid only one day from now'),
  'request.access-certificate-ca-x': request('access-certificate-chain', 'its access certificate, with the subject, policy and contact of the valid one, is issued by `CA-X`, which is not on `TL-AC`'),
  'request.registration-certificate-expired': request('registration-certificate', 'the `exp` of its registration certificate lies one day in the past'),
  'request.registration-certificate-signature-bitflip': request('registration-certificate', 'one bit of the signature value of its registration certificate is flipped'),
  'request.registration-certificate-ca-x': request('registration-certificate', 'its registration certificate is signed by `CA-X`, which is not on `TL-RC`, and carries the certificate of `CA-X` in its `x5c`'),
  'request.unregistered-claim': request('registered-attributes', 'its DCQL query also requests the claim `trust_anchor` of the PID, which its registration certificate does not list'),
  'request.unsigned': request('signed-request', 'it is not signed: an unsigned request object (`alg` `none`) via redirects, protocol `openid4vp-v1-unsigned` via the DC API'),

  // Authorization Response (direct_post.jwt via redirects, dc_api.jwt via the W3C Digital Credentials API): built from
  // the valid payload and the Relying Party's encryption key. Only the unencrypted response differs between the flows.
  'response.unencrypted': response(
    'response-encrypted',
    'it is not encrypted: the Conformance Wallet posts `vp_token` and `state` as form parameters to the `response_uri`, as in response mode `direct_post`',
    'redirect',
  ),
  'response.dc-api-unencrypted': response(
    'response-encrypted',
    'it is not encrypted: the `data` object returned through the Digital Credentials API carries the `vp_token` directly instead of an encrypted `response`',
    'dc-api',
  ),
  'response.foreign-key': response(
    'response-decryption',
    "it is encrypted to a newly generated P-256 key that the Relying Party did not issue, while the JWE header carries the `kid` of the Relying Party's encryption key",
  ),
  'response.other-transaction-key': response(
    'response-decryption',
    'the Conformance Wallet encrypts an otherwise valid Authorization Response for T2 to the encryption key recorded for T1, with the `kid` of that key',
  ),
  'response.alg-ecdh-es-a128kw': response('response-alg', "its JWE uses `alg` `ECDH-ES+A128KW` with the Relying Party's encryption key"),
  'response.alg-ecdh-es-a256kw': response('response-alg', "its JWE uses `alg` `ECDH-ES+A256KW` with the Relying Party's encryption key"),
  'response.enc-a128cbc-hs256': response('response-enc', 'its JWE uses `enc` `A128CBC-HS256`'),
  'response.ciphertext-bitflip': response('response-decryption', 'one bit of its JWE ciphertext is flipped'),
  'response.tag-bitflip': response('response-decryption', 'one bit of its JWE authentication tag is flipped'),
  'response.epk-off-curve': response('response-epk', 'the `epk` header of its JWE holds coordinates that are not a point on P-256'),
  'response.epk-p384': response('response-epk', 'the `epk` header of its JWE holds a key on curve P-384'),
  'response.jws': response('response-format', 'the `response` parameter is a JWS signed with a key of the Conformance Wallet instead of a JWE'),
  'response.alg-none': response('response-format', 'the `response` parameter is an unsecured JWT with `alg` `none` instead of a JWE'),
  'response.extra-member': response(null, 'its decrypted payload additionally contains the member `foo` with the value `bar`'),

  // RP_WS_SH_Encoding: malformed encodings of the Authorization Response, the presentation and the credential, built
  // from the valid artifact (packages/forge/src/robustness.ts).
  'response.jwe-four-segments': response('response-format', 'its `response` parameter is the JWE without its last segment, the authentication tag, so it has four segments instead of five'),
  'response.jwe-not-base64url': response(
    'response-format',
    'the protected header segment of the JWE in its `response` parameter contains the characters `*` and `!`, which are not in the base64url alphabet',
  ),
  'response.oversized': response(
    'response-format',
    'its decrypted payload additionally carries the member `padding`, a string long enough that the `response` parameter exceeds the maximum response size the Relying Party declares in its ICS by one MiB',
  ),
  'presentation.sd-jwt-no-separator': kbJwt(
    'format',
    'the `~` that separates the last disclosure from the KB-JWT is missing, so the last disclosure and the KB-JWT form one segment',
  ),
  'presentation.sd-jwt-empty-disclosure': kbJwt(
    'disclosures',
    'it carries an empty segment between two disclosures (`~~`), while the `sd_hash` of its KB-JWT is computed over the presented SD-JWT with that segment',
  ),
  'presentation.kb-payload-nan': kbJwt('format', 'the payload of its KB-JWT is not valid JSON: its `iat` member has the value `NaN`, while the KB-JWT is signed over that payload'),
  'presentation.kb-duplicate-alg': kbJwt(
    'key-binding',
    'the header of its KB-JWT carries the member `alg` twice: first `ES256`, with which it is signed, and last `none`',
  ),
  'presentation.kb-duplicate-nonce': kbJwt(
    'key-binding',
    'the payload of its KB-JWT carries the member `nonce` twice: first the `nonce` of the request and last a newly generated random value',
  ),
  'presentation.device-response-truncated': deviceAuth('format', 'its DeviceResponse is cut after half of its bytes'),
  'presentation.device-response-documents-map': deviceAuth(
    'format',
    'the `documents` member of its DeviceResponse is a map (major type 5) whose key 0 holds the document, instead of an array (major type 4)',
  ),
  'presentation.device-response-deep-nesting': deviceAuth(
    'format',
    'the `documents` member of its DeviceResponse is 10,000 arrays nested in each other, the innermost one empty, instead of the array of documents',
  ),
  'presentation.device-response-unterminated': deviceAuth(
    'format',
    'its DeviceResponse is encoded as a map of indefinite length (initial byte 0xbf) without the terminating `break` byte (0xff), so it is not well-formed CBOR',
  ),
  'credential.disclosure-invalid-json': credential(
    'disclosures',
    'its disclosure of `family_name` is replaced by a disclosure whose base64url decoding is not valid JSON (the closing bracket of the array is missing), and the `_sd` array of its Issuer-signed JWT carries the digest of that disclosure',
  ),
  'credential.x5c-50': credential(
    'issuer-trust',
    'the `x5c` header of its Issuer-signed JWT carries 50 certificates: its signing certificate followed by 49 self-signed CA certificates that are not part of `default_trust_configuration_rp`',
  ),
  'mdoc.x5chain-50': mdoc(
    'issuer-trust',
    'the `x5chain` of its `IssuerAuth` carries 50 certificates: its document signer certificate followed by 49 self-signed CA certificates that are not part of `default_trust_configuration_rp`',
  ),

  // Single objectives of issue 32 (packages/forge/src/policy-faults.ts): faults whose outcome the policy the Relying
  // Party declares decides (RP_PP_SM_Revocation_014), that it records only (RP_WS_SM_Validity_004), or that a valid
  // credential may carry (RP_PP_SM_Revocation_031).
  'status-list.iat-future': statusList('status-list-validity', 'its `iat` claim is set to the current time plus `T_skew` plus one hour'),
  'status-list.iat-old': statusList('status-list-validity', 'its `iat` claim lies 30 days in the past, while its `exp` claim lies one day in the future'),
  'status-list-cwt.iat-future': statusListCwt('status-list-validity', 'its issued at claim (6) is set to the current time plus `T_skew` plus one hour'),
  'status-list-cwt.iat-old': statusListCwt(
    'status-list-validity',
    'its issued at claim (6) lies 30 days in the past, while its expiration time (4) lies one day in the future',
  ),
  'credential.iat-future': credential(null, 'its Issuer-signed JWT carries an `iat` claim set to the current time plus `T_skew` plus one hour'),
  'mdoc.status-certificate': {
    ...mdoc(
      null,
      'the `status_list` map in the `status` element of its MSO additionally carries `certificate`: the DER encoding of the certificate of the CA that issued the certificate that signs the referenced Status List Token',
    ),
    issuer: 'PP-B',
  },
  // RP_WS_IA_Engagement and RP_WS_IA_ProtocolFlow: request faults of the invocation and of the answers at `request_uri`
  // (self-validation only), and the `state` of the Authorization Response (ProtocolFlow_013).
  'request.invocation-scheme-other': request('invocation-scheme', 'its invocation URI uses the scheme `mdoc-openid4vp://`', 'redirect'),
  'request.request-uri-content-type-jwt': request('request-uri-content-type', 'its `request_uri` answers with `Content-Type` `application/jwt`', 'redirect'),
  'request.refetch-refused': request('request-uri-refetch', 'its `request_uri` answers a second retrieval with HTTP 404', 'redirect'),
  'request.wallet-nonce-missing': request('wallet-nonce', 'the request object its `request_uri` returns to a POST does not carry the `wallet_nonce`', 'redirect'),
  'response.state-other': response('response-payload', 'its decrypted payload carries a newly generated random `state` instead of the `state` of the request', 'redirect'),
  'response.state-missing': response('response-payload', 'its decrypted payload carries no `state`', 'redirect'),
  // Issue 10: the negative vectors without a counterpart row, one fault for each new row of IssuerIntegrity,
  // SessionBinding and DeviceBinding.
  'credential.crit-unknown': credential(
    'issuer-signature',
    'the header of its Issuer-signed JWT carries the header parameter `rp_conformance_ext` with the value `1`, which no specification defines, and lists it in `crit`',
  ),
  'credential.exp-disclosed': credential(
    'disclosures',
    'its `exp` claim is not in the payload of its Issuer-signed JWT but in a disclosure referenced from the `_sd` array of the payload',
  ),
  'credential.iss-disclosed': credential(
    'disclosures',
    'its `iss` claim is not in the payload of its Issuer-signed JWT but in a disclosure referenced from the `_sd` array of the payload',
  ),
  'credential.signer-names-other-issuer': credential(
    'issuer-trust',
    'it is signed by another certificate issued under the issuance CA `CA-PP-A` of `PP-A`, whose only subject alternative name is the URI `https://other-issuer.rp-test`, so it does not name the `iss` of the credential',
  ),
  'credential.signer-names-other-host': credential(
    'issuer-trust',
    'it is signed by another certificate issued under the issuance CA `CA-PP-A` of `PP-A`, whose only subject alternative name is the DNS name `other-issuer.rp-test`, which is neither the `iss` of the credential nor its host',
  ),
  'credential.signer-uri-beats-host': credential(
    'issuer-trust',
    'it is signed by another certificate issued under the issuance CA `CA-PP-A` of `PP-A`, whose subject alternative names are the URI `https://other-issuer.rp-test` and the DNS name of the host of the `iss` of the credential',
  ),
  'presentation.kb-crit-unknown': kbJwt(
    'key-binding',
    'the header of its KB-JWT carries the header parameter `rp_conformance_ext` with the value `1`, which no specification defines, and lists it in `crit`',
  ),
  'presentation.kb-exp-string': kbJwt(
    'kb-freshness',
    'its KB-JWT carries an `exp` claim whose value is a string, the decimal digits of the current time plus one hour, instead of a number',
  ),
  'presentation.transcript-dcapi-handover': deviceAuth(
    'key-binding',
    'the SessionTranscript its device signature covers carries an `OpenID4VPDCAPIHandover`, computed with the Origin of the `response_uri` of the request, instead of the `OpenID4VPHandover` of a request made by redirect',
    'redirect',
  ),
  'presentation.transcript-redirect-handover': deviceAuth(
    'key-binding',
    'the SessionTranscript its device signature covers carries an `OpenID4VPHandover`, computed with the `client_id` of the request and the Origin of the page as `response_uri`, instead of the `OpenID4VPDCAPIHandover` of a request made through the W3C Digital Credentials API',
    'dc-api',
  ),
  'mdoc.device-key-okp-p256': mdoc(
    'key-binding',
    'the `deviceKey` in the `deviceKeyInfo` of its MSO has the key type OKP (1) with the curve P-256 (1) and the coordinates of the device key, a key type and a curve that do not belong together',
  ),
  'mdoc.issuer-auth-es384-p256': mdoc(
    'issuer-signature',
    'the protected header of its `IssuerAuth` structure declares `alg` -35 (`ES384`), and the signature is made with SHA-384 by the P-256 key of the document signer, `r` and `s` 32 octets each',
  ),
  'mdoc.issuer-auth-esp384-p256': mdoc(
    'issuer-signature',
    'the protected header of its `IssuerAuth` structure declares `alg` -51 (`ESP384`, ECDSA on P-384 with SHA-384), and the signature is made with SHA-384 by the P-256 key of the document signer, `r` and `s` 32 octets each',
  ),
  'mdoc.issuer-auth-crit-unknown': mdoc(
    'issuer-signature',
    'the protected header of its `IssuerAuth` structure carries the private label -65537 with the value 1 and lists it in `crit` (label 2), and the signature is made over those bytes',
  ),
  // Coverage audit of 2026-12-17, certificate and signature variations (catalogue section 8.6). Certificate path: the
  // signing certificate of the credential, or the chain it carries, differs in one property (packages/forge/src/signers.ts).
  ...certificatePathFaults('credential', credential, '`x5c` header'),
  ...certificatePathFaults('mdoc', mdoc, '`x5chain`'),
  'mdoc.self-signed': mdoc(
    'issuer-trust',
    'it is signed by a self-signed document signer certificate with the profile of the document signer certificate of `PP-A`, which is the only certificate in the `x5chain` of its `IssuerAuth`',
  ),
  // The issuer signature of an SD-JWT VC: made with a key other than the certified one, missing, or in a JWS that is
  // not a well-formed compact serialization.
  'credential.other-key': credential(
    'issuer-signature',
    'its Issuer-signed JWT is signed with a newly generated P-256 key, while its `x5c` header still carries the valid certificate chain of `PP-A`',
  ),
  'credential.other-key-jwk': credential('issuer-signature', otherKeyText('the header parameter `jwk` with the public key of that key')),
  'credential.other-key-kid': credential(
    'issuer-signature',
    otherKeyText(`the header parameter \`kid\` with ${KEY_URL}, the location of a JWK Set that would hold the public key of that key`),
  ),
  'credential.other-key-jku': credential('issuer-signature', otherKeyText(`the header parameter \`jku\` with ${KEY_URL}`)),
  'credential.other-key-x5u': credential('issuer-signature', otherKeyText(`the header parameter \`x5u\` with ${KEY_URL}`)),
  'credential.signature-empty': credential(
    'issuer-signature',
    'the signature of its Issuer-signed JWT is empty: the JWS ends with the `.` after the payload, while the header keeps `alg` `ES256` and `x5c`',
  ),
  'credential.signature-padded': credential(
    'issuer-signature',
    'the signature segment of its Issuer-signed JWT is the valid signature in base64url with the padding characters `==` appended',
  ),
  'credential.jws-two-segments': credential(
    'format',
    'its Issuer-signed JWT consists of two segments only, the header and the payload, without the second `.` and without a signature',
  ),
  'credential.jws-four-segments': credential(
    'format',
    'its Issuer-signed JWT consists of four segments: the valid header, payload and signature, followed by `.` and a fourth segment `AAAA`',
  ),
  'credential.alg-missing': credential(
    'issuer-signature',
    'the header of its Issuer-signed JWT has no `alg` member, while the JWS is signed with `ES256` by the key of the signing certificate over that header',
  ),
  'credential.alg-es384-p256': credential(
    'issuer-signature',
    'the header of its Issuer-signed JWT declares `alg` `ES384`, and the signature is made with SHA-384 by the P-256 key of the signing certificate, `R` and `S` 32 octets each',
  ),
  'credential.duplicate-alg': credential(
    'format',
    'the header of its Issuer-signed JWT carries the member `alg` twice: first `ES256`, with which it is signed, and last `none`',
  ),
  'credential.duplicate-vct': credential(
    'format',
    'the payload of its Issuer-signed JWT carries the member `vct` twice: first the type the request asks for and last `urn:eudi:other:1`, and the JWS is signed over that payload',
  ),
  // The `cnf` claim of an SD-JWT VC.
  'credential.cnf-no-jwk': credential(
    'key-binding',
    'its `cnf` claim has no `jwk` member: it carries only `kid` with the JWK SHA-256 thumbprint of the key of the Conformance Wallet',
  ),
  'credential.cnf-jwk-private': credential(
    'key-binding',
    'the `jwk` member of its `cnf` claim additionally carries the private key member `d`, with a value of 32 octets that is not the private key of the Conformance Wallet',
  ),
  'credential.cnf-jwk-off-curve': credential(
    'key-binding',
    'the `jwk` member of its `cnf` claim holds coordinates `x` and `y` that are not a point on P-256',
  ),
  'credential.cnf-jwk-x5u': credential(null, `the \`jwk\` member of its \`cnf\` claim additionally carries the member \`x5u\` with ${KEY_URL}`),
  'credential.cnf-jku': credential(
    null,
    `its \`cnf\` claim carries, besides the \`jwk\` member, the members \`jku\` with ${KEY_URL} and \`kid\` with the JWK SHA-256 thumbprint of the key`,
  ),
  // Hash algorithms of the digests: the approved SHA-384 and SHA-512, and a name no algorithm has.
  'credential.sd-alg-sha384': credential(null, 'its `_sd_alg` claim is `sha-384`, and every digest is computed with SHA-384, as is the `sd_hash` of the KB-JWT'),
  'credential.sd-alg-sha512': credential(null, 'its `_sd_alg` claim is `sha-512`, and every digest is computed with SHA-512, as is the `sd_hash` of the KB-JWT'),
  'credential.sd-alg-unknown': credential('disclosures', 'its `_sd_alg` claim is `sha-999`, a name that the IANA registry of named information hash algorithms does not hold, while its digests are unchanged'),
  'mdoc.digest-sha384': mdoc(null, 'the `digestAlgorithm` of its MSO is `SHA-384`, and every value digest is computed with SHA-384'),
  'mdoc.digest-sha512': mdoc(null, 'the `digestAlgorithm` of its MSO is `SHA-512`, and every value digest is computed with SHA-512'),
  'mdoc.digest-algorithm-unknown': mdoc('disclosures', 'the `digestAlgorithm` of its MSO is `SHA-999`, a name ISO/IEC 18013-5 does not define, while its value digests are unchanged'),
  // The IssuerAuth of an mdoc: parity with the faults of the Issuer-signed JWT.
  'mdoc.other-key': mdoc(
    'issuer-signature',
    'its `IssuerAuth` is signed with a newly generated P-256 key, while its `x5chain` still carries the valid document signer certificate of `PP-A`',
  ),
  'mdoc.signature-empty': mdoc('issuer-signature', 'the signature of its `IssuerAuth` structure is a byte string of length zero, while the protected header keeps `alg` -7 (`ES256`)'),
  'mdoc.signature-nil': mdoc('format', 'the signature of its `IssuerAuth` structure is `nil` instead of a byte string, while the protected header keeps `alg` -7 (`ES256`)'),
  'mdoc.issuer-auth-mac0-public-key': mdoc(
    'issuer-signature',
    'its `IssuerAuth` is a `COSE_Mac0` structure in place of the `COSE_Sign1`: the protected header declares `alg` 5 (HMAC 256/256) and the fourth element is the HMAC over the `MAC_structure`, keyed with the DER encoding of the public key of the document signer certificate in `x5chain`',
  ),
  'mdoc.issuer-auth-no-alg': mdoc(
    'issuer-signature',
    'the protected header of its `IssuerAuth` structure is empty, so it carries no `alg`, while the signature is made with `ES256` by the document signer key over that header',
  ),
  'mdoc.issuer-auth-alg-unprotected': mdoc(
    'issuer-signature',
    'its `IssuerAuth` structure carries `alg` -7 (`ES256`) in the unprotected header only: the protected header is empty, and the signature is made with `ES256` by the document signer key over that header',
  ),
  'mdoc.es256k': mdoc(
    'issuer-signature',
    'its `IssuerAuth` is signed with `ES256K` (-47) by a key on curve secp256k1, whose document signer certificate is issued under the same anchor and carried in `x5chain`',
  ),
  'mdoc.no-x5chain': mdoc('format', 'its `IssuerAuth` structure carries no `x5chain` header'),
  'mdoc.issuer-auth-esp256': mdoc(
    null,
    'the protected header of its `IssuerAuth` structure declares `alg` -9 (`ESP256`, ECDSA on P-256 with SHA-256) instead of -7, and the signature is made over that header by the document signer key',
  ),
  // The KB-JWT: a key its header offers, a missing signature, a JWS that is not well-formed, missing claims.
  'presentation.kb-other-key-jwk': kbJwt('key-binding', kbOtherKeyText('the header parameter `jwk` with the public key of that key')),
  'presentation.kb-other-key-kid': kbJwt('key-binding', kbOtherKeyText(`the header parameter \`kid\` with ${KEY_URL}, the location of a JWK Set that would hold the public key of that key`)),
  'presentation.kb-other-key-jku': kbJwt('key-binding', kbOtherKeyText(`the header parameter \`jku\` with ${KEY_URL}`)),
  'presentation.kb-other-key-x5u': kbJwt('key-binding', kbOtherKeyText(`the header parameter \`x5u\` with ${KEY_URL}`)),
  'presentation.kb-signature-empty': kbJwt('key-binding', 'the signature of its KB-JWT is empty: the KB-JWT ends with the `.` after the payload, while its header keeps `alg` `ES256`'),
  'presentation.kb-signature-padded': kbJwt('key-binding', 'the signature segment of its KB-JWT is the valid signature in base64url with the padding characters `==` appended'),
  'presentation.kb-two-segments': kbJwt('key-binding', 'its KB-JWT consists of two segments only, the header and the payload, without the second `.` and without a signature'),
  'presentation.kb-four-segments': kbJwt('key-binding', 'its KB-JWT consists of four segments: the valid header, payload and signature, followed by `.` and a fourth segment `AAAA`'),
  'presentation.kb-alg-missing': kbJwt('key-binding', 'the header of its KB-JWT has no `alg` member, while the KB-JWT is signed with `ES256` by the key in the `cnf` claim over that header'),
  'presentation.kb-iat-missing': kbJwt('kb-freshness', 'its KB-JWT has no `iat` claim'),
  'presentation.kb-sd-hash-missing': kbJwt('key-binding', 'its KB-JWT has no `sd_hash` claim'),
  'presentation.kb-sd-hash-sha384': kbJwt(
    'key-binding',
    'the `sd_hash` claim of its KB-JWT is the SHA-384 digest of the presented SD-JWT, while the `_sd_alg` claim of the credential is `sha-256`',
  ),
  // The DeviceSignature of an mdoc.
  'presentation.device-signature-empty': deviceAuth('key-binding', 'the signature of its `DeviceSignature` is a byte string of length zero, while the protected header keeps `alg` -7 (`ES256`)'),
  'presentation.device-signature-nil': deviceAuth('key-binding', 'the signature of its `DeviceSignature` is `nil` instead of a byte string, while the protected header keeps `alg` -7 (`ES256`)'),
  'presentation.device-signature-esp256': {
    point: 'presentation',
    format: 'mso_mdoc',
    target: null,
    text: 'the protected header of its `DeviceSignature` declares `alg` -9 (`ESP256`, ECDSA on P-256 with SHA-256) instead of -7, and the signature is made over that header by the device key',
  },
  // The Status List Token: its signer certificate, its signing key, its signature and its JSON or CBOR members.
  'status-list.signer-certificate-bitflip': statusList('status-list-trust', SHARED_TEXT.statusCertificateBitflip),
  'status-list.signer-lookalike-ca': statusList('status-list-trust', SHARED_TEXT.statusLookalike),
  'status-list.anchor-in-chain': statusList(null, 'its `x5c` header carries, after the signer certificate, the certificate of the trust anchor that issued it'),
  'status-list.other-key': statusList('status-list-signature', 'it is signed with a newly generated P-256 key, while its `x5c` header still carries the valid certificate chain of its signer'),
  'status-list.other-key-jwk': statusList(
    'status-list-signature',
    'it is signed with a newly generated P-256 key, whose public key its header offers in the header parameter `jwk`, while its `x5c` header still carries the valid certificate chain of its signer',
  ),
  'status-list.other-key-jku': statusList(
    'status-list-signature',
    `it is signed with a newly generated P-256 key, for which its header offers the header parameter \`jku\` with ${KEY_URL}, while its \`x5c\` header still carries the valid certificate chain of its signer`,
  ),
  'status-list.signature-empty': statusList('status-list-signature', 'its signature is empty: the JWT ends with the `.` after the payload, while its header keeps `alg` `ES256` and `x5c`'),
  'status-list.duplicate-alg': statusList('status-list-format', 'its header carries the member `alg` twice: first `ES256`, with which it is signed, and last `none`'),
  'status-list.duplicate-sub': statusList(
    'status-list-format',
    "its payload carries the member `sub` twice: first the credential's status `uri` and last the URI of a different status list, and it is signed over that payload",
  ),
  'status-list-cwt.signer-certificate-bitflip': statusListCwt('status-list-trust', SHARED_TEXT.statusCertificateBitflip),
  'status-list-cwt.signer-lookalike-ca': statusListCwt('status-list-trust', SHARED_TEXT.statusLookalike),
  'status-list-cwt.anchor-in-chain': statusListCwt(null, 'its `x5chain` header carries, after the signer certificate, the certificate of the trust anchor that issued it'),
  'status-list-cwt.other-key': statusListCwt('status-list-signature', 'it is signed with a newly generated P-256 key, while its `x5chain` header still carries the valid certificate chain of its signer'),
  'status-list-cwt.signature-empty': statusListCwt('status-list-signature', 'its signature is a byte string of length zero, while its protected header keeps `alg` -7 (`ES256`)'),
  'status-list-cwt.signature-nil': statusListCwt('status-list-format', 'its signature is `nil` instead of a byte string, while its protected header keeps `alg` -7 (`ES256`)'),
  'status-list-cwt.duplicate-label': statusListCwt(
    'status-list-format',
    'its protected header carries the label `alg` (1) twice, both times with the value -7 (`ES256`), and the signature is made over those bytes',
  ),
  // Attribute variants of the PID (RP_WS_DM_IdentifyingData, RP_WS_DM_CredentialMetadata): the PID is issued with other
  // attributes, valid in every other respect, and presented for the query that requests them. The presentation
  // variants change what the Conformance Wallet discloses. Target `claims`: the disclosed claims do not satisfy the
  // query, or a PID attribute has a data type the PID rulebook does not give it.
  ...DATA_MODEL_FAULTS,
  // Time values inside, just outside and without the declared clock tolerance (catalogue section 8.7).
  ...TIME_FAULTS,
  // Revocation and trust (catalogue section 8.8).
  ...REVOCATION_TRUST_FAULTS,
  // Follow-up of the coverage audit: certificate paths with an intermediate CA and look-alike list signers (section 8.11).
  ...FOLLOW_UP_FAULTS,
  // What the Relying Party receives beyond the credential (catalogue section 8.9).
  ...RECEIVED_FAULTS,
  // The requests the Relying Party sends, transaction data and the optional PID attributes (catalogue section 8.10).
  ...REQUEST_SIDE_FAULTS,
  // vp_token (UC_Presentation): the presentations are valid, the `vp_token` that carries them is not.
  'vp-token.entry-missing': vpToken('vp-token', 'its `vp_token` has no entry for the credential query `pid`'),
  'vp-token.unknown-id': vpToken(
    'vp-token',
    'its `vp_token` additionally holds an entry with the key `x`, which is the `id` of no credential query of the request, with a valid presentation of the same PID that discloses every attribute of the PID',
  ),
  'vp-token.two-presentations': vpToken(
    'vp-token',
    'the entry of its `vp_token` for the credential query `pid`, which does not set `multiple`, holds two valid presentations of the PID',
  ),
  'vp-token.combined-device-response': {
    point: 'vp-token',
    format: 'mso_mdoc',
    target: 'vp-token',
    text: 'the entries of its `vp_token` for both credential queries hold one and the same DeviceResponse, which carries the documents of both credentials, each with a valid device signature',
  },
} as const satisfies Record<string, FaultInfo>;

export type FaultId = keyof typeof FAULTS;

export const FAULT_IDS = Object.keys(FAULTS) as FaultId[];

export function faultInfo(id: FaultId): FaultInfo {
  const info = FAULTS[id] as FaultInfo | undefined;
  if (!info) throw new Error(`unknown fault ${id}`);
  return info;
}
