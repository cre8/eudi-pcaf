# AP_WS_SH_Encoding_006_UF

## Objective

- `SD+PA+Q`: Verify that the error responses of the QEAA Provider are as the specifications define them, at the token endpoint and at the credential endpoint, and record whether they show internal detail.
- `SD+PA+PB`: Verify that the error responses of the PuB-EAA Provider are as the specifications define them, at the token endpoint and at the credential endpoint, and record whether they show internal detail.
- `SD+PA+E`: Verify that the error responses of the non-qualified EAA Provider are as the specifications define them, at the token endpoint and at the credential endpoint, and record whether they show internal detail.

## References

- [RFC 6749] section 5.2
- [RFC 9449] sections 5 and 7.1
- [RFC 9110] section 15.5.2
- [RFC 6750] section 3
- [OpenID4VCI] sections 8.3.1.1 and 8.3.1.2
- [OWASP API Security Top 10] API8:2023
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htm` claim of the DPoP proof of its token request is `GET` (fault `dpop.token-htm-wrong`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request carries no `Authorization` header, and so no access token; its DPoP proof is the valid one for the access token of the session (fault `access-token.missing`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the body of its credential request is its JSON truncated after half of its characters (fault `encoding.truncated-json`).

## Expected results

1. The answer to the token request is an error response of RFC 6749 section 5.2: HTTP 400 (or 401), the media type `application/json`, and a JSON object with `error`, an error code; `error_description` and `error_uri`, where present, stay within the characters the section allows; an HTTP 401 carries a `WWW-Authenticate` challenge. Internal detail in the body is recorded.
2. Where the answer to the credential request is HTTP 401, it carries a `WWW-Authenticate` header with at least one challenge. Whether a challenge names the scheme `DPoP`, and another status than 401, are recorded, as is internal detail in the body.
3. The answer to the credential request is a Credential Error Response of OpenID4VCI 1.0 section 8.3.1.2: a JSON object with `error`, an error code; `error_description`, where present, stays within the characters the section allows. Another status than 400, another media type than `application/json` and internal detail in the body are recorded.

## Comments

Each step sends the request of a `_UF` test case of the suite (`AP_WS_SM_TokenBinding_011_UF`, `AP_WS_SM_TokenBinding_008_UF`, `AP_WS_SH_Encoding_001_UF`) and judges the form of the answer, not the rejection: where the Provider does not answer the faulty request with HTTP 4xx, the step is INCONCLUSIVE and the `_UF` test case shows the failure. HTTP 5xx fails.

Step 1: RFC 9449 section 5, "If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749]". RFC 6749 section 5.2: "The authorization server responds with an HTTP 400 (Bad Request) status code (unless specified otherwise)", the parameters "are included in the entity-body of the HTTP response using the "application/json" media type", `error` is REQUIRED, and "Values for the `error_description` parameter MUST NOT include characters outside the set %x20-21 / %x23-5B / %x5D-7E".

Step 2: RFC 9110 section 15.5.2, "The server generating a 401 response MUST send a WWW-Authenticate header field containing at least one challenge applicable to the target resource". OpenID4VCI 1.0 section 8.3.1.1 has the Credential Endpoint return "an authorization error response such as defined in Section 3 of [RFC6750]", and RFC 9449 section 7.1 says the server "can respond with a challenge" of the scheme `DPoP`: neither makes the status 401 or the scheme a requirement, so both are recorded.

Step 3: OpenID4VCI 1.0 section 8.3.1.2, "For errors related to the Credential Request's payload ... the specific error codes from this section MUST be used", carried in `error` (REQUIRED) of the JSON-encoded response body, with an `error_description` whose values "MUST NOT include characters outside the set %x20-21 / %x23-5B / %x5D-7E". The section has its MUST for "the HTTP status code 400 (Bad Request)" and the content type `application/json` in the sentence about "a Credential that is not supported by the Credential Endpoint", so for a malformed request another status and another media type are recorded. An `error` that is the HTTP reason phrase of a framework's own error body is no error code (issuer catalogue section 8.4).

Internal detail (a stack trace, a path of a source file, an SQL statement, a `stack` member) is recorded and never fails: no specification the suite cites forbids it. OWASP API Security Top 10 2023, API8, names error messages with stack traces as a misconfiguration. Whether an `error` value is one a specification registers is not judged (issuer catalogue decision 1): the code is in the report.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
