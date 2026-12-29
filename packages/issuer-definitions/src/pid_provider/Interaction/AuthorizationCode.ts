// PP_WS_IA_AuthorizationCode: the authorization code flow with PAR and PKCE (issuer catalogue section 5.1.2). One
// definition per format variant; the grant is `AC` by definition. The faults are those of the points `authorization`
// and `token-request` (`GRANT_FAULTS`); reusing a `request_uri` or a code is a `token-reuse` step.
import { defineIssuerTestCase, type FormatVariant, GRANT_FAULTS, type GrantFaultId, type IssuerExpectation, relevancy } from '@eudi-pcaf/core';
import { FORMAT_NAMES, iss, issuance, pidProfile, preconditions, rej, technologyOf } from '../../wording';

const CONTROL = 'PP_WS_IA_MainInteraction_001';
const OFFER = (format: FormatVariant) =>
  `The adapter creates a credential offer for \`SUBJ-1\` and the PID configuration in ${FORMAT_NAMES[format]} format, authorization code grant with \`issuer_state\`.`;
const faultStep = (format: FormatVariant, fault: GrantFaultId, code?: string) => ({
  text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` as in \`${CONTROL}\`, except that ${GRANT_FAULTS[fault].text} (fault \`${fault}\`).`,
  run: issuance(format, 'AC', { faults: [fault] }),
  expect: rej(code),
});
const validStep = (format: FormatVariant) => ({
  text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` without mutation: PAR with PKCE \`S256\`, the authorization request through the adapter, token request with \`code_verifier\`, nonce and credential request.`,
  run: issuance(format, 'AC'),
  expect: iss(format),
});
const base = (format: FormatVariant) => ({
  variants: [format, 'AC' as const],
  profile: pidProfile(format, 'AC'),
  technology: technologyOf(format),
  preconditions: [...preconditions.base, 'The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).', preconditions.control(CONTROL)],
  control: CONTROL,
});

/** `CONF` on the authorization response (RFC 6749 section 4.1.2, RFC 9207). */
const conf = (text: string, checks: string[]): IssuerExpectation => ({ codes: ['CONF'], text, checks });

const authorizationCode001 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_001_UF',
    ...base(format),
    objective: 'Verify that the PID Provider rejects an authorization request that was not pushed with PAR.',
    references: ['[HAIP] sections 4 and 4.3', '[RFC 9126] section 5'],
    relevancy: relevancy.specificRequired,
    steps: [faultStep(format, 'authorization.no-par')],
    comments: [
      'The authorization endpoint rejects with a redirect carrying `error`, or, since no pushed request names the client, with an error page (HTTP 4xx, RFC 6749 section 4.1.2.1); either passes, an authorization code or a token does not. OIDF `fapi2-…-ensure-unsigned-authorization-request-without-using-par-fails`.',
    ],
  });

const authorizationCode002 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_002_UF',
    ...base(format),
    objective:
      'Verify that the PID Provider rejects a pushed authorization request without PKCE, one with the PKCE method `plain`, and one with a `code_challenge` and no `code_challenge_method`, for which the method defaults to `plain`.',
    references: ['[HAIP] section 4', '[FAPI 2.0 Security Profile] section 5.3.2.2', '[RFC 7636] section 4.3'],
    relevancy: relevancy.specificRequired,
    steps: [faultStep(format, 'authorization.pkce-missing'), faultStep(format, 'authorization.pkce-plain'), faultStep(format, 'authorization.pkce-method-missing')],
    comments: [
      'OIDF `fapi2-…-par-ensure-pkce-required` and `fapi2-…-par-plain-pkce-rejected`. Each step uses a new offer.',
      'Step 3 (issuer catalogue section 8.6): RFC 7636 section 4.3 says of `code_challenge_method` that it \'defaults to "plain" if not present in the request\', so a request without it asks for `plain`. HAIP 1.0 section 4 requires "PKCE [RFC7636] with S256 as the code challenge method", and the FAPI 2.0 Security Profile, section 5.3.2.2, that the authorization server "shall require PKCE" with "S256 as the code challenge method". The request is that of step 2 without the method: its `code_challenge` is the `code_verifier` itself, so a Provider that takes the absent method as `plain` finds the verifier of the token request right and issues an access token, which fails the step. (With the S256 challenge such a Provider would refuse the token request for the verifier, and the step would pass without showing anything.) The fault is judged at the pushed authorization request, the authorization request or the token request, and the step must leave no access token.',
    ],
  });

const authorizationCode003 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_003_UF',
    ...base(format),
    objective: 'Verify that the PID Provider rejects a token request whose `code_verifier` is wrong or missing with `invalid_grant`.',
    references: ['[RFC 7636] section 4.6'],
    relevancy: relevancy.genericRequired,
    steps: [faultStep(format, 'token-request.code-verifier-wrong', 'invalid_grant'), faultStep(format, 'token-request.code-verifier-missing', 'invalid_grant')],
    comments: ['OIDF `fapi2-…-incorrect-pkce-code-verifier-rejected` and `fapi2-…-ensure-pkce-code-verifier-required`. Each step uses a new offer.'],
  });

const authorizationCode004 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_004_UF',
    ...base(format),
    objective: 'Verify that the PID Provider accepts a PAR `request_uri` only once and only before it expires.',
    references: ['[RFC 9126] sections 4 and 7.3'],
    relevancy: relevancy.genericRequired,
    steps: [
      validStep(format),
      {
        text: '`CW-1` sends the authorization request of step 1 again, with the same `client_id` and `request_uri`, through the adapter.',
        run: { kind: 'token-reuse', artifact: 'par-request-uri', ofStep: 1 },
        expect: rej(),
      },
      faultStep(format, 'authorization.request-uri-expired'),
    ],
    comments: [
      'One-time use is a SHOULD in RFC 9126 section 7.3 (OIDF `fapi2-…-par-attempt-reuse-request_uri` reports success as a WARNING); the catalogue requires the rejection.',
      'Step 3 waits the `expires_in` of the PAR response, plus the `T_skew` the Provider declares (ICS-14, at most 5 minutes), plus one minute (issuer catalogue sections 3.5 and 8.6; OIDF `fapi2-…-par-attempt-to-use-expired-request_uri`); RFC 9126 section 4: "An expired `request_uri` MUST be rejected as invalid." It runs only when the run allows that wait (`--max-wait`), and then last; otherwise it is NOT APPLICABLE in the run and the verdict is that of steps 1 and 2. Against EUDIPLO (`expires_in` 60, `T_skew` 5 s) it waits 125 seconds; until the coverage audit of 2026-12-17 it waited one hour beyond `expires_in`, which no reference run allowed.',
    ],
  });

const authorizationCode005 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_005_UF',
    ...base(format),
    preconditions: [...base(format).preconditions.slice(0, -1), 'Wallet Unit `CW-2` of `WP-A` (section 3.4).', preconditions.control(CONTROL)],
    objective:
      'Verify that the PID Provider redeems an authorization code only once, only for the client it was issued to, and only with the `redirect_uri` of its authorization request; each other redemption is rejected with `invalid_grant`.',
    references: ['[RFC 6749] sections 4.1.3, 5.2 and 10.5'],
    relevancy: relevancy.genericRequired,
    steps: [
      validStep(format),
      {
        text: '`CW-1` sends the token request of step 1 again: the same `code`, `code_verifier` and `redirect_uri`, with a fresh WIA PoP and DPoP proof.',
        run: { kind: 'token-reuse', artifact: 'authorization-code', ofStep: 1 },
        expect: rej('invalid_grant'),
      },
      {
        text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` without mutation up to the authorization response, and sends no token request.`,
        run: issuance(format, 'AC', { stopAfterAuthorization: true }),
        expect: conf('The Provider redirects to the `redirect_uri` of `CW-1` with an authorization code.', ['authorization-response-code']),
      },
      {
        text: '`CW-2` sends a token request with the `code`, `code_verifier` and `redirect_uri` of step 3, authenticated with its own WIA, PoP, DPoP proof and `client_id`.',
        run: { kind: 'token-reuse', artifact: 'authorization-code', ofStep: 3, walletUnit: 'CW-2' },
        expect: rej('invalid_grant'),
      },
      faultStep(format, 'token-request.redirect-uri-other', 'invalid_grant'),
    ],
    comments: [
      'OIDF `fapi2-…-attempt-reuse-authorization-code-after-one-second` and `fapi2-…-ensure-authorization-code-is-bound-to-client` (partial: the OIDF plan does not test the `redirect_uri` binding). Revoking the tokens of step 1 after the reuse is not required here.',
      'Steps 2 and 4 send valid messages; only the code was redeemed before (step 2) or issued to another client (step 4). The reference validator fails `authorization-code` and `code-binding` on them.',
    ],
  });

const authorizationCode006 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_006_UF',
    ...base(format),
    objective:
      'Verify that the PID Provider rejects an authorization request for an unknown `credential_configuration_id` in `authorization_details`, and ignores an unknown `scope` value next to a valid request.',
    references: ['[OpenID4VCI] sections 5.1.1 and 5.1.2'],
    relevancy: relevancy.genericRequired,
    steps: [
      faultStep(format, 'authorization.authorization-details-unknown'),
      {
        text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` as in \`${CONTROL}\`, except that ${GRANT_FAULTS['authorization.scope-unknown'].text} (mutation \`authorization.scope-unknown\`).`,
        run: issuance(format, 'AC', { faults: ['authorization.scope-unknown'] }),
        expect: { ...iss(format), text: 'The unknown `scope` value is ignored (OpenID4VCI 1.0 section 5.1.2: "Credential Issuers MUST ignore unknown scope values in a request"): the PID is issued as requested by the rest of the request.' },
      },
    ],
    comments: [
      'The rejection of step 1 may come at PAR, at the authorization endpoint or at the token endpoint; the step passes when the request at which the flow ends is rejected and no credential is issued. Each step uses a new offer.',
      'Step 2 does not expect a rejection: OpenID4VCI 1.0 section 5.1.2 requires a Credential Issuer to ignore unknown scope values, so the request is valid apart from a value the Provider must disregard (decision in the catalogue section 5.1.2, spec review 2026-11-20).',
    ],
  });

const authorizationCode007 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_007',
    ...base(format),
    objective: 'Verify that the PID Provider returns the `state` of the authorization request unaltered, and its issuer identifier as `iss`, in the authorization response, and that the redirect carries no token.',
    references: ['[RFC 6749] section 4.1.2', '[RFC 9207] section 2', '[HAIP] section 4', '[FAPI 2.0 Security Profile] section 5.3.2.2'],
    relevancy: relevancy.genericRequired,
    steps: [
      {
        text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` without mutation up to the authorization response, and captures it.`,
        run: issuance(format, 'AC', { stopAfterAuthorization: true }),
        expect: conf(
          'The redirect to the `redirect_uri` of `CW-1` carries `state` equal to the `state` of the pushed authorization request, and `iss` equal to the `issuer` of the Authorization Server metadata. Neither its query nor its fragment carries `access_token`, `refresh_token`, `id_token` or `token`.',
          ['authorization-response-state', 'authorization-response-iss', 'authorization-response-no-token'],
        ),
      },
    ],
    comments: [
      'OIDF `fapi2-…-happy-flow`. A positive check: it is gated on the positive control like the `_UF` test cases of the area, since it needs the same working flow.',
      '`authorization-response-no-token` (issuer catalogue section 8.7): the Conformance Wallet asks with `response_type` `code`, to which RFC 6749 section 4.1.2 answers with `code` and `state`; the FAPI 2.0 Security Profile section 5.3.2.2, which HAIP 1.0 section 4 applies, says the Authorization Server "shall require the value of `response_type` described in [RFC6749] to be `code`". A token in the redirect would be issued without the token request, its client authentication and its DPoP proof, and would appear in the URL.',
    ],
  });

// Catalogue section 8.6 (tokens, DPoP and grants after the coverage audit).

const authorizationCode008 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_008_UF',
    ...base(format),
    objective: 'Verify that the PID Provider rejects a token request with an authorization code it never issued, and one with an authorization code whose lifetime has passed, with `invalid_grant`.',
    references: ['[RFC 6749] sections 4.1.2, 4.1.3 and 5.2', '[HAIP] section 4', '[FAPI 2.0 Security Profile] section 5.3.2.1'],
    relevancy: relevancy.genericRequired,
    steps: [faultStep(format, 'token-request.authorization-code-unknown', 'invalid_grant'), faultStep(format, 'token-request.authorization-code-expired', 'invalid_grant')],
    comments: [
      'RFC 6749 section 4.1.3: the authorization server MUST "verify that the authorization code is valid"; section 4.1.2: "The authorization code MUST expire shortly after it is issued"; section 5.2 defines `invalid_grant` for an authorization grant that "is invalid, expired, revoked". In step 1 the client authentication, the `code_verifier` and the `redirect_uri` are those of the valid flow, so the code is the only property that differs. Each step uses a new offer.',
      'Step 2 waits the lifetime of the authorization code, plus the `T_skew` the Provider declares (ICS-14, at most 5 minutes), plus one minute, counted from the authorization response. The lifetime is the one the Provider declares (ICS-03.authorization_code_lifetime); without a declaration it is 60 seconds, the most the FAPI 2.0 Security Profile, section 5.3.2.1, allows ("shall issue authorization codes with a maximum lifetime of 60 seconds"), which HAIP 1.0 section 4 has the Authorization Server comply with. It runs only when the run allows the wait (`--max-wait`), and then last; otherwise it is NOT APPLICABLE in the run. OIDF `fapi2-…-ensure-token-endpoint-fails-with-expired-auth-code`.',
    ],
  });

const authorizationCode009 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_009_UF',
    ...base(format),
    preconditions: [...base(format).preconditions.slice(0, -1), 'Wallet Unit `CW-2` of `WP-A` (section 3.4).', preconditions.control(CONTROL)],
    objective:
      'Verify that the PID Provider issues no authorization code for an authorization request with a `request_uri` no pushed authorization request returned, for one that names another client than the one that pushed the request, and for one without `client_id`.',
    references: ['[RFC 9126] sections 2.2 and 4', '[RFC 6749] sections 4.1.1 and 4.1.2.1'],
    relevancy: relevancy.genericRequired,
    steps: [faultStep(format, 'authorization.request-uri-forged'), faultStep(format, 'authorization.client-id-other'), faultStep(format, 'authorization.client-id-missing')],
    comments: [
      'RFC 9126 section 2.2: "The `request_uri` value MUST be bound to the client that posted the authorization request"; section 4: "The authorization server MUST validate authorization requests arising from a pushed request as it would any other authorization request." RFC 6749 section 4.1.1 has `client_id` REQUIRED in an authorization request. In every step the pushed authorization request before it is the valid one of the positive control.',
      'The authorization endpoint rejects with a redirect carrying `error`, or, where it cannot name the client or its `redirect_uri`, with an error page (HTTP 4xx; RFC 6749 section 4.1.2.1: "the authorization server SHOULD inform the resource owner of the error and MUST NOT automatically redirect the user-agent to the invalid redirection URI"); either passes. A Provider that issues a code and refuses its redemption at the token endpoint also passes; an access token does not. Each step uses a new offer.',
      '`PP_WS_IA_AuthorizationCode_004_UF` covers a `request_uri` used twice and one used after `expires_in`; `PP_WS_IA_AuthorizationCode_005_UF` the authorization code redeemed by another client. OIDF `fapi2-…-par-attempt-to-use-request_uri-for-different-client`.',
    ],
  });

const authorizationCode010 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_010',
    ...base(format),
    objective: 'Verify that the PID Provider issues the PID for an authorization request that names it by the `scope` value of its credential configuration alone, without `authorization_details`.',
    references: ['[OpenID4VCI] sections 5.1.2 and 12.2.4', '[HAIP] sections 4.1 and 4.3'],
    relevancy: relevancy.specificRequired,
    steps: [
      {
        text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` as in \`${CONTROL}\`, except that its pushed authorization request carries the \`scope\` value the Credential Issuer metadata gives for the configuration, and no \`authorization_details\`; the credential request names the configuration by its \`credential_configuration_id\`.`,
        run: issuance(format, 'AC', { authorizationBy: 'scope' }),
        expect: iss(format),
      },
    ],
    comments: [
      'HAIP 1.0 section 4.3 has a wallet "use the scope parameter to communicate Credential Type(s) to be issued", and section 4.1 has the Credential Issuer metadata "include a scope for every Credential Configuration it supports" (`PP_WS_MS_Metadata_014`); OpenID4VCI 1.0 section 5.1.2: "Credential Issuers MUST interpret each scope value as a request to access the Credential Endpoint ... for the issuance of a Credential type identified by that scope value". The positive control and the other test cases request by `scope` too, unless the Provider declares ICS-03.scope No or the metadata gives no `scope`: they then request by `authorization_details`, and this test case does not. `PP_WS_MS_CredentialEndpoint_002` requests by `authorization_details` in every case.',
      'NOT APPLICABLE where the metadata gives the configuration no `scope` (then `PP_WS_MS_Metadata_014` fails), and where the Provider declares that it does not authorize a request by `scope` alone (ICS-03.scope No).',
      'A positive check, gated on the positive control like `PP_WS_IA_AuthorizationCode_007`, since it needs the same working flow.',
    ],
  });

// Catalogue section 8.8 (the open items of the coverage audit): the response to a pushed authorization request as an
// output, and the `response_type` of the pushed request.

const authorizationCode011 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_011',
    ...base(format),
    objective:
      'Verify that the PID Provider answers a pushed authorization request as RFC 9126 defines it: HTTP 201 with the media type `application/json`, a `request_uri`, and an `expires_in` that is a positive integer.',
    references: ['[RFC 9126] section 2.2', '[HAIP] section 4'],
    relevancy: relevancy.genericRequired,
    steps: [
      {
        text: `${OFFER(format)} \`CW-1\` runs \`SCN-I\` without mutation up to the authorization response, and captures the response to its pushed authorization request.`,
        run: issuance(format, 'AC', { stopAfterAuthorization: true }),
        expect: conf(
          'The response to the pushed authorization request is HTTP 201 with the media type `application/json`. Its body is a JSON object with `request_uri`, a non-empty string, and `expires_in`, a positive integer as a JSON number. Its `Cache-Control` header and the length of the `request_uri` are recorded.',
          ['par-response'],
        ),
      },
    ],
    comments: [
      'RFC 9126 section 2.2: "If the verification is successful, the server MUST generate a request URI and provide it in the response with a 201 HTTP status code. The following parameters are included as top-level members in the message body of the HTTP response using the application/json media type"; `expires_in` is "A JSON number that represents the lifetime of the request URI in seconds as a positive integer". The section lists `request_uri` and `expires_in` without marking either optional, so an absent `expires_in` fails (issuer catalogue section 8.8).',
      'The Conformance Wallet itself goes on with a `request_uri` from HTTP 200 as well, so a Provider that answers 200 fails here and nowhere else. `expires_in` is enforced in `PP_WS_IA_AuthorizationCode_004_UF`.',
      'Recorded, not judged: `Cache-Control` (the example of RFC 9126 section 2.2 shows `no-cache, no-store`; no sentence requires it), and the length of the `request_uri`, whose format "is at the discretion of the authorization server".',
      'A positive check, gated on the positive control like `PP_WS_IA_AuthorizationCode_007`, since it needs the same working flow. OIDF `fapi2-…-happy-flow` (the PAR response checks).',
    ],
  });

const authorizationCode012 = (format: FormatVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_AuthorizationCode_012_UF',
    ...base(format),
    objective: 'Verify that the PID Provider issues no token for a pushed authorization request that asks for another `response_type` than `code`.',
    references: ['[FAPI 2.0 Security Profile] section 5.3.2.2', '[HAIP] section 4', '[RFC 6749] sections 3.1.1 and 4.1.2.1'],
    relevancy: relevancy.specificRequired,
    steps: [faultStep(format, 'authorization.response-type-token')],
    comments: [
      'HAIP 1.0 section 4 has the Authorization Server "comply with the provisions of [FAPI2_Security_Profile] that are applicable"; FAPI 2.0 Security Profile section 5.3.2.2: for flows that use the authorization endpoint, authorization servers "shall require the value of `response_type` described in [RFC6749] to be `code`". `token` asks for the implicit grant (RFC 6749 section 4.2), which returns an access token in the redirect, without the token request, its client authentication and its DPoP proof.',
      'Every other parameter of the pushed request is that of the positive control. The rejection may come at the pushed authorization request (RFC 9126 section 2.1 has the request validated when it is pushed; `unsupported_response_type` or `invalid_request`), or at the authorization endpoint with a redirect carrying `error` or an error page; a Provider that ignores the parameter and issues an authorization code that leads to an access token fails, and so does one that redirects with a token. The expected result names no error code (issuer catalogue decision 1).',
      '`PP_WS_IA_AuthorizationCode_007` checks that the redirect of a valid flow carries no token.',
    ],
  });

export const definitions = (['SD'] as const).flatMap((format) => [
  authorizationCode001(format),
  authorizationCode002(format),
  authorizationCode003(format),
  authorizationCode004(format),
  authorizationCode005(format),
  authorizationCode006(format),
  authorizationCode007(format),
  authorizationCode008(format),
  authorizationCode009(format),
  authorizationCode010(format),
  authorizationCode011(format),
  authorizationCode012(format),
]);
