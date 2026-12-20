// PP_WS_SM_TokenBinding: DPoP-bound access tokens (issuer catalogue section 5.1.3). The DPoP faults are applied at the
// credential endpoint, the resource the access token is for; the nonce fault at the token endpoint.
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, relevancy, SESSION_FAULTS } from '@eudi-pcaf/core';
import { iss, issuance, preconditions, rej, technologyOf } from '../../wording';
import { conf, FORMAT, faultStep, GRANT, INTEGRITY, ISOLATED, integrityFaults, MAIN, profileOf, recorded, rejInvalidDpopProof, rejUnauthenticated, TIMED_BY_IAT, UNSECURED_CODE, ufPreconditions } from '../session';

const RFC = '[RFC 9449]';

/**
 * Why `_002_UF` to `_004_UF` expect a rejection without naming its error code, and what that leaves open (issuer
 * catalogue decision 1; the catalogue rows say `REJ`).
 */
const UNCODED =
  'The expected result names no error code (issuer catalogue decision 1): the code the Provider answers with is recorded. A Provider may answer every DPoP failure with one code (for example `invalid_token`); the response then does not tell which check refused the request. What shows it is the stimulus: the request differs from the valid one of the positive control in this one property only.';

const tokenBinding001 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_001',
    variants: [format, grant],
    objective: 'Verify that the token endpoint of the PID Provider issues a DPoP-bound access token (`token_type` `DPoP`), bound to the key of the DPoP proof of the token request.',
    references: ['[HAIP] section 4', `${RFC} section 5`, `${RFC} section 6`],
    profile: profileOf(format, grant),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [
      {
        text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation, with a DPoP proof at the token endpoint.',
        run: issuance(format, grant, { stopAfterToken: true }),
        expect: conf(
          ['token-dpop-bound'],
          'The token response carries `token_type` `DPoP`. Where the access token is a JWT, its `cnf.jkt` is the JWK SHA-256 thumbprint of the DPoP key of `CW-1`.',
        ),
      },
    ],
    comments: ['The binding itself is shown by `PP_WS_SM_TokenBinding_002_UF` and `_003_UF`: a Bearer presentation and a proof of another key are rejected.'],
  });

const tokenBinding002 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_002_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects its DPoP-bound access token presented as a Bearer token, or without a DPoP proof.',
    references: [`${RFC} section 7.1`],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [faultStep(format, grant, 'dpop.bearer', rej()), faultStep(format, grant, 'dpop.missing', rej())],
    comments: [UNCODED],
  });

const tokenBinding003 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_003_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects a DPoP proof signed with a key other than the one the access token is bound to.',
    references: [`${RFC} section 4.3`],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [faultStep(format, grant, 'dpop.other-key', rej())],
    comments: [UNCODED],
  });

const tokenBinding004 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_004_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects a DPoP proof with a wrong `htm` or `htu`, a missing or wrong `ath`, or a stale `iat`.',
    references: [`${RFC} section 4.2`, `${RFC} section 4.3`],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: (['dpop.htm-wrong', 'dpop.htu-wrong', 'dpop.ath-missing', 'dpop.ath-wrong', 'dpop.iat-stale'] as const).map((fault) => faultStep(format, grant, fault, rej())),
    comments: [UNCODED],
  });

const tokenBinding005 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_005_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Record whether the PID Provider rejects a replayed DPoP proof (same `jti`).',
    references: [`${RFC} section 11.1`, `${RFC} section 8`],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      { text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation.', run: issuance(format, grant), expect: iss(format) },
      {
        text: '`CW-1` sends a second credential request with the access token of step 1, a fresh `c_nonce` and key proof, and a fresh DPoP proof (a new `jti`): the request of step 3 without the replay.',
        run: { kind: 'token-reuse', artifact: 'access-token', ofStep: 1 },
        expect: {
          codes: ['INFO'],
          text: 'Whether the Provider issues a second credential for the access token is recorded; HTTP 5xx fails. Where it does not, step 3 is NOT APPLICABLE.',
        },
      },
      {
        text: '`CW-1` sends a third credential request with the access token of step 1, a fresh `c_nonce` and key proof, and the DPoP proof of the credential request of step 1 unchanged.',
        run: { kind: 'token-reuse', artifact: 'dpop-proof', ofStep: 1, controlStep: 2 },
        expect: {
          codes: ['INFO'],
          text: 'Whether the Provider rejects the request (HTTP 4xx with an error object, the code recorded) or issues a credential for the replayed proof is recorded; HTTP 5xx fails. RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give.',
        },
      },
    ],
    comments: [
      'Informational since the coverage audit of 2026-12-17 (issuer catalogue section 8.4), by the rule of section 8.3: RFC 9449 section 11.1 has a MUST only for a limited acceptance window of a DPoP proof; of the `jti` it says "servers can store the jti value" (section 4.2: "The jti can be used by the server for replay detection"), and notes that the single-use check "may not always be feasible". Rejecting the replay is the hardened behaviour; the OIDF suite reports an accepted replay as a WARNING.',
      'Step 3 is sent within `T_proof` of step 1, so only the reuse of the proof distinguishes it from step 2.',
      'Step 2 is the control that isolates step 3: the same request with a fresh DPoP proof. A Provider that serves one credential request per access token refuses both, and its rejection of step 3 would say nothing about the replay; step 3 is then NOT APPLICABLE and nothing is recorded for it. No specification requires a second credential for the same configuration and access token, so step 2 is recorded, not judged.',
      'A Provider that uses a DPoP server nonce (ICS-13.dpop_nonce) may refuse the proof of step 1 for its nonce: `use_dpop_nonce` (RFC 9449 section 8: a proof whose `nonce` is not one recently supplied MUST be rejected). The Conformance Wallet sends the replayed proof once and does not answer `use_dpop_nonce` with a retry, which would be the same proof again. The report then says that the nonce, not the `jti`, refused the replay.',
    ],
  });

const tokenBinding006 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_006_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that a PID Provider that requires a DPoP server nonce rejects a proof without it with `use_dpop_nonce` and a new `DPoP-Nonce`, and that the retry with the nonce succeeds.',
    references: [`${RFC} section 8`, `${RFC} section 9`],
    profile: profileOf(format, grant, 'P-DPN'),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions('The Provider declares that it uses a DPoP server nonce (ICS-13.dpop_nonce Yes).'),
    steps: [
      faultStep(format, grant, 'dpop.nonce-omitted', rej('use_dpop_nonce')),
      {
        text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation: it answers `use_dpop_nonce` with one retry carrying the `DPoP-Nonce`.',
        run: issuance(format, grant),
        expect: iss(format),
      },
    ],
    comments: ['NOT APPLICABLE when the Provider declares no DPoP server nonce (ICS-13.dpop_nonce No): `P-DPN` also stands for the nonce endpoint.'],
  });

const tokenBinding007 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_007_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects an expired access token.',
    references: ['[RFC 6750] section 3.1'],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [faultStep(format, grant, 'access-token.expired', rej('invalid_token'))],
    comments: [
      'The step waits out the access token lifetime: `expires_in`, plus the `T_skew` the Provider declares (ICS-14, at most 5 minutes), plus one minute. The catalogue\'s "plus one hour" (section 3.5) moves time values the suite writes; a lifetime the Provider enforces can only be waited for, and one minute past the declared tolerance is past any tolerance the Provider declares. A run executes the step only when `ISSUER_MAX_WAIT_SECONDS` (default 600) allows the wait; otherwise the result is INCONCLUSIVE.',
    ],
  });

// Catalogue section 8.6 (tokens, DPoP and grants after the coverage audit): the access token itself, the DPoP proof
// itself, and the DPoP proof at the token and pushed authorization request endpoints.

/** RFC 9449 section 4.3, as the test cases of the DPoP proof cite it. */
const CHECKS = `${RFC} section 4.3`;
const RESOURCE = `${RFC} section 7.1`;

const tokenBinding008 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_008_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the PID Provider rejects a credential request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, the access token of the session of another Wallet Unit, or its access token in the query of the request URL.',
    references: ['[RFC 6750] sections 2.3, 3 and 3.1', '[OpenID4VCI] section 8.3.1.1', RESOURCE, '[FAPI 2.0 Security Profile] section 5.3.4', '[HAIP] section 4'],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions('Wallet Unit `CW-2` of `WP-A` (section 3.4).'),
    steps: [
      faultStep(format, grant, 'access-token.missing', rejUnauthenticated()),
      faultStep(format, grant, 'access-token.random', rej()),
      faultStep(format, grant, 'access-token.tampered', rej()),
      {
        text: '`CW-2` runs `SCN-I` for `SUBJ-1` without mutation up to the token response and sends no credential request (another session; its access token, not yet presented anywhere, is used in step 5).',
        run: { ...issuance(format, grant, { stopAfterToken: true }), walletUnit: 'CW-2' },
        expect: conf(['token-dpop-bound'], 'The token response carries `token_type` `DPoP`. Where the access token is a JWT, its `cnf.jkt` is the JWK SHA-256 thumbprint of the DPoP key of `CW-2`.'),
      },
      faultStep(format, grant, 'access-token.foreign', rej()),
      faultStep(format, grant, 'access-token.in-query', rejUnauthenticated()),
    ],
    comments: [
      'OpenID4VCI 1.0 section 8.3.1.1: "If the Credential Request does not contain an Access Token that enables issuance of a requested Credential, the Credential Endpoint returns an authorization error response such as defined in Section 3 of [RFC6750]." In steps 1 to 3 the DPoP proof is the valid one for the value the request presents (its `ath` is the hash of that value), so the access token is the only property that differs from the positive control.',
      'Steps 2, 3 and 5 name no error code (issuer catalogue decision 1): RFC 6750 section 3 has the `error` attribute as a SHOULD, and RFC 9449 section 7.1 likewise ("An error parameter ... SHOULD be included to indicate the reason why the request was declined, if the request included an access token but failed authentication"); `invalid_token` is the code RFC 6750 section 3.1 defines for these requests, and the code the Provider answers with is recorded.',
      'Step 5 is the counterpart of `PP_WS_SM_TokenBinding_003_UF`: there the DPoP key is another one, here the access token is: a token taken from another Wallet Unit, presented with a DPoP proof of the key of `CW-1`. RFC 9449 section 7.1 has the resource server "check that the public key of the DPoP proof matches the public key to which the access token is bound per Section 6". `CW-2` sends no credential request in step 4, so its access token is unused when step 5 presents it: a Provider that serves one credential request per access token has no second reason to refuse it.',
      'Step 6 (issuer catalogue section 8.8): HAIP 1.0 section 4 has the Credential Issuer "comply with the provisions of [FAPI2_Security_Profile] that are applicable", and FAPI 2.0 Security Profile section 5.3.4 says that resource servers "shall not accept access tokens in the query parameters stated in Section 2.3 of OAuth 2.0 Bearer Token Usage [RFC6750]". The access token is the valid one of the session, unused, and the DPoP proof is the valid one for it (`htu` is the URL without its query, RFC 9449 section 4.2), so a Provider that reads `access_token` from the query has everything it needs to issue; where it sits is the only property that differs. As in step 1, the request carries no `Authorization` header, so an HTTP 4xx without an error object passes. A token in a URL ends up in logs and in the `Referer` header (RFC 6750 section 5.3).',
    ],
  });

const tokenBinding009 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_009_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the PID Provider rejects at the credential endpoint a DPoP proof whose signature does not verify, one with `alg` `none` or a MAC algorithm, one with another `typ`, one whose `jwk` header carries a private key, and one without `jwk`.',
    references: [`${RFC} section 4.2`, CHECKS, RESOURCE, '[RFC 8725] section 2.1'],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: (['dpop.signature-bitflip', 'dpop.alg-none', 'dpop.hs256', 'dpop.typ-jwt', 'dpop.jwk-private', 'dpop.jwk-missing'] as const).map((fault) => faultStep(format, grant, fault, rej())),
    comments: [
      'RFC 9449 section 4.3: "To validate a DPoP proof, the receiving server MUST ensure" that the `typ` header "has the value dpop+jwt" (item 4), that `alg` "indicates a registered asymmetric digital signature algorithm", "is not none" (item 5), that "the JWT signature verifies with the public key contained in the jwk JOSE Header Parameter" (item 6) and that the `jwk` header "does not contain a private key" (item 7); section 7.1: "The resource server MUST NOT grant access to the resource unless all checks are successful."',
      'In every step the proof carries the `htm`, `htu`, `ath`, `iat` and `jti` of the valid request, and where it is signed, the DPoP key the access token is bound to signs it; in the step with the private key the `jwk` thumbprint is still that of the bound key. `PP_WS_SM_TokenBinding_003_UF` and `_004_UF` change the key and the claims of a validly signed proof.',
      UNCODED,
    ],
  });

const tokenBinding010 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_010_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects at the credential endpoint a DPoP proof whose `iat` lies in the future, and one without `iat` or without `jti`.',
    references: [`${RFC} section 4.2`, CHECKS, RESOURCE, `${RFC} section 11.1`],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: (['dpop.iat-future', 'dpop.iat-missing', 'dpop.jti-missing'] as const).map((fault) => faultStep(format, grant, fault, rej())),
    comments: [
      'RFC 9449 section 4.3, item 3: "All required claims per Section 4.2 are contained in the JWT" (`jti`, `htm`, `htu` and `iat` are REQUIRED there); item 11: the creation time "is within an acceptable window"; section 11.1: "servers MUST only accept DPoP proofs for a limited time after their creation". The stale `iat` is `PP_WS_SM_TokenBinding_004_UF`; the future one lies one hour beyond the declared `T_skew` (issuer catalogue section 3.5).',
      'A Provider that takes the creation time from a server nonce (RFC 9449 section 8) still needs `iat`: it is a required claim of section 4.2.',
      UNCODED,
    ],
  });

const tokenBinding011 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_011_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the token endpoint of the PID Provider issues no access token for a token request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.',
    references: ['[HAIP] section 4', '[FAPI 2.0 Security Profile] section 5.3.2.1', `${RFC} section 5`, CHECKS, `${RFC} section 11.1`],
    profile: profileOf(format, grant),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      faultStep(format, grant, 'dpop.token-missing', rej(), { stopAfterToken: true }),
      faultStep(format, grant, 'dpop.token-htm-wrong', rej('invalid_dpop_proof'), { stopAfterToken: true }),
      faultStep(format, grant, 'dpop.token-htu-wrong', rej('invalid_dpop_proof'), { stopAfterToken: true }),
      { text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation.', run: issuance(format, grant), expect: iss(format) },
      {
        ...faultStep(
          format,
          grant,
          'dpop.token-jti-replayed',
          recorded('RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give (issuer catalogue section 8.4).'),
          { stopAfterToken: true },
        ),
        text: `\`CW-1\` starts \`SCN-I\` for \`SUBJ-1\` with a new offer as in the positive control \`${MAIN}\`, except that ${SESSION_FAULTS['dpop.token-jti-replayed'].text.replace('the earlier step', 'step 4')} (fault \`dpop.token-jti-replayed\`); it sends no credential request.`,
      },
    ],
    comments: [
      'Step 1: HAIP 1.0 section 4 has the Authorization Server comply with the FAPI 2.0 Security Profile, whose section 5.3.2.1 says it "shall only issue sender-constrained access tokens", with DPoP as the method HAIP requires; RFC 9449 section 5: "the client MUST provide a valid DPoP proof JWT in a DPoP header when making an access token request to the authorization server\'s token endpoint". A token request without a proof therefore gets no access token. The expected result names no error code: no specification names one for an absent proof.',
      'Steps 2 and 3 expect `invalid_dpop_proof`: RFC 9449 section 5, "If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749] with `invalid_dpop_proof` as the value of the error parameter." At a resource (`PP_WS_SM_TokenBinding_002_UF` to `_004_UF`) section 7.1 has the error parameter as a SHOULD, so those test cases name no code.',
      'No access token and no bound key exist at the token endpoint, so `ath` and the key mismatch of the credential endpoint do not apply here. In the authorization code flow the key of the token request must be that of the pushed authorization request: `PP_WS_SM_TokenBinding_012_UF`.',
      'Step 5 sends a new offer\'s token request with the DPoP proof of the token request of step 4, within `T_proof` of it. The proof names the DPoP key of step 4, so a token issued for it is bound to that key; the step ends after the token response. It is NOT APPLICABLE where step 4 obtained no access token.',
    ],
  });

const tokenBinding012 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_012_UF',
    variants: [format, 'AC'],
    control: MAIN,
    objective:
      'Verify that the PID Provider checks the DPoP proof of a pushed authorization request: a proof whose `htm` or `htu` is not that of the request is rejected, and a token request signed with another DPoP key than the pushed authorization request gets no access token.',
    references: [`${RFC} section 10.1`, CHECKS, '[RFC 9126] section 2.1'],
    profile: profileOf(format, 'AC'),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions('The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).'),
    steps: [
      faultStep(format, 'AC', 'dpop.par-htm-wrong', rej(), { stopAfterToken: true }),
      faultStep(format, 'AC', 'dpop.par-htu-wrong', rej(), { stopAfterToken: true }),
      faultStep(format, 'AC', 'dpop.token-other-key', rej(), { stopAfterToken: true }),
    ],
    comments: [
      'RFC 9449 section 10.1: when a pushed authorization request carries a `DPoP` header, "the authorization server MUST check the provided DPoP proof JWT as defined in Section 4.3. It MUST further behave as if the contained public key\'s thumbprint was provided using `dpop_jkt`", that is, it binds the authorization code to that key and must "reject the subsequent token request unless a DPoP proof for the same key is provided". The Conformance Wallet sends a DPoP proof with every pushed authorization request, as the positive control shows.',
      'Steps 1 and 2 are judged at the pushed authorization request: a Provider that accepts it and refuses only the token request has not checked the proof where RFC 9449 has it checked. Step 3 is judged at the token request and must leave no access token. A pushed authorization request without a `DPoP` header is not a fault (the header is optional there) and is not sent.',
      'The expected results name no error code (issuer catalogue decision 1): RFC 9449 names none for the pushed authorization request, nor for the token request with another key.',
    ],
  });

// Issuer catalogue section 8.8 (the open items of the coverage audit): the DPoP proof itself at the token endpoint and
// at the pushed authorization request endpoint, and `dpop_jkt` beside a DPoP proof.

const tokenBinding014 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_014_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the token endpoint of the PID Provider issues no access token for a token request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.',
    references: [`${RFC} section 4.2`, CHECKS, `${RFC} section 5`, `${RFC} section 11.1`, '[RFC 6749] section 5.2', '[RFC 8725] section 2.1', '[HAIP] section 4'],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: integrityFaults('token').map((fault) => faultStep(format, grant, fault, rejInvalidDpopProof(fault), { stopAfterToken: true })),
    comments: [
      `${INTEGRITY} Section 5: "the client MUST provide a valid DPoP proof JWT in a DPoP header when making an access token request to the authorization server's token endpoint", and "If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749] with \`invalid_dpop_proof\` as the value of the error parameter", which is the code the steps expect, as steps 2 and 3 of \`PP_WS_SM_TokenBinding_011_UF\` do.`,
      UNSECURED_CODE,
      ISOLATED,
      TIMED_BY_IAT,
      '`PP_WS_SM_TokenBinding_011_UF` sends the token request without a proof and with a wrong `htm` or `htu`; `PP_WS_SM_TokenBinding_009_UF` and `_010_UF` send the faults of this test case to the credential endpoint. A Provider whose Authorization Server validates proofs with other code than its Credential Issuer shows it here. Each step uses a new offer and ends after the token response.',
    ],
  });

const tokenBinding015 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_015_UF',
    variants: [format, 'AC'],
    control: MAIN,
    objective:
      'Verify that the PID Provider rejects a pushed authorization request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`; and one whose `dpop_jkt` parameter names another key than its DPoP proof.',
    references: [`${RFC} section 10.1`, `${RFC} section 10`, `${RFC} section 4.2`, CHECKS, '[RFC 9126] section 2.1', '[RFC 8725] section 2.1'],
    profile: profileOf(format, 'AC'),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions('The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).'),
    steps: [
      ...integrityFaults('par').map((fault) => faultStep(format, 'AC', fault, rej(), { stopAfterToken: true })),
      {
        text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation in the authorization code flow, up to the token response; its pushed authorization request carries, besides its DPoP proof, the parameter `dpop_jkt` with the JWK SHA-256 Thumbprint of the key of that proof.',
        run: issuance(format, 'AC', { stopAfterToken: true, dpopJkt: true }),
        expect: conf(['token-dpop-bound'], 'The Provider accepts the pushed authorization request and issues an access token: the token response carries `token_type` `DPoP`. Where the access token is a JWT, its `cnf.jkt` is the JWK SHA-256 thumbprint of the DPoP key of `CW-1`.'),
      },
      faultStep(format, 'AC', 'dpop.par-jkt-mismatch', rej(), { stopAfterToken: true }),
    ],
    comments: [
      `RFC 9449 section 10.1: when a pushed authorization request carries a \`DPoP\` header, "the authorization server MUST check the provided DPoP proof JWT as defined in Section 4.3." ${INTEGRITY}`,
      'The steps are judged at the pushed authorization request: a Provider that accepts it and refuses only the token request has not checked the proof where RFC 9449 has it checked. The expected results name no error code (issuer catalogue decision 1): RFC 9449 names none for the pushed authorization request.',
      ISOLATED,
      TIMED_BY_IAT,
      'The last two steps: RFC 9449 section 10.1, "Both mechanisms MUST be supported by an authorization server that supports PAR and DPoP. If both mechanisms are used at the same time, the authorization server MUST reject the request if the JWK Thumbprint in `dpop_jkt` does not match the public key in the DPoP header." The step before the last is the positive control of the last one in the same flow: both mechanisms at once, naming the same key, which the Provider must accept; a Provider that refuses any request with `dpop_jkt` fails there and does not pass the last step unseen. In the last step the DPoP proof is valid and `dpop_jkt` is the thumbprint of a newly generated key.',
      '`PP_WS_SM_TokenBinding_012_UF` sends a wrong `htm` and `htu` to the pushed authorization request endpoint and a token request with another key. `dpop_jkt` without a DPoP proof at the pushed authorization request is not sent: the Conformance Wallet always sends the proof (issuer catalogue section 8.8).',
    ],
  });

// Issuer catalogue section 8.7: the token response as an output.
const tokenBinding013 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_SM_TokenBinding_013',
    variants: [format, grant],
    objective:
      'Verify that the token response of the PID Provider is as RFC 6749 defines it and not cacheable: `application/json` with `Cache-Control: no-store`, `access_token` and `token_type`, an `expires_in` that is a positive number where present, and tokens long enough to hold 128 bits of entropy.',
    references: ['[RFC 6749] section 5.1', '[RFC 6749] section 10.10', '[FAPI 2.0 Security Profile] section 5.4.1', '[HAIP] section 4'],
    profile: profileOf(format, grant),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [
      {
        text: `\`CW-1\` runs \`SCN-I\` for \`SUBJ-1\` without mutation in the ${grant === 'AC' ? 'authorization code flow with PAR and PKCE' : 'pre-authorized code flow'}, up to the token response.`,
        run: issuance(format, grant, { stopAfterToken: true }),
        expect: conf(
          ['token-response'],
          `The token response is HTTP 200 with the media type \`application/json\` and \`Cache-Control: no-store\`. Its body carries \`access_token\` and \`token_type\` as strings; \`expires_in\`, where present, is a positive integer as a JSON number, and \`refresh_token\`, where present, a string. The access token${grant === 'AC' ? ', the authorization code' : ''} and a refresh token have at least 20 characters. An absent \`expires_in\` and an absent \`Pragma: no-cache\` are recorded.`,
        ),
      },
    ],
    comments: [
      'RFC 6749 section 5.1: "The authorization server MUST include the HTTP "Cache-Control" response header field [RFC2616] with a value of "no-store" in any response containing tokens, credentials, or other sensitive information"; the parameters "are included in the entity-body of the HTTP response using the "application/json" media type", `access_token` and `token_type` are REQUIRED, `expires_in` is RECOMMENDED, and "numerical values are included as JSON numbers".',
      'The same sentence of section 5.1 asks for "the "Pragma" response header field [RFC2616] with a value of "no-cache"". RFC 9111 section 5.4 deprecates `Pragma`, and the OAuth 2.1 draft no longer asks for it; the suite records its absence and does not fail it (issuer catalogue section 8.2).',
      'FAPI 2.0 Security Profile section 5.4.1, which HAIP 1.0 section 4 applies: "Credentials not intended for handling by end-users (e.g., access tokens, refresh tokens, authorization codes, etc.) shall be created with at least 128 bits of entropy" (RFC 6749 section 10.10: the probability of guessing them "MUST be less than or equal to 2^(-128)"). Entropy cannot be measured on one value; a value of fewer than 20 of the 95 characters RFC 6749 Appendix A allows cannot hold 128 bits, and that is what fails. The length of a pre-authorized code is recorded: no specification names an entropy for it.',
      '`token_type` `DPoP` and the binding of the token are `PP_WS_SM_TokenBinding_001`; the lifetime `expires_in` states is enforced in `PP_WS_SM_TokenBinding_007_UF`.',
      'In the authorization code flow the adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03); the token request then carries the authorization code, whose length is checked too.',
    ],
  });

export const definitions = [
  ...[tokenBinding001, tokenBinding002, tokenBinding003, tokenBinding004, tokenBinding005, tokenBinding006, tokenBinding007, tokenBinding008, tokenBinding009, tokenBinding010, tokenBinding011].map((d) => d(FORMAT, GRANT)),
  tokenBinding012(FORMAT),
  tokenBinding013(FORMAT, 'PA'),
  tokenBinding013(FORMAT, 'AC'),
  tokenBinding014(FORMAT, GRANT),
  tokenBinding015(FORMAT),
];
