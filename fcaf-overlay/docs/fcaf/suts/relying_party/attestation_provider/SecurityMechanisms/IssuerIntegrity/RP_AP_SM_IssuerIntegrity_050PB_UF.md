# RP_AP_SM_IssuerIntegrity_050PB_UF

## Objective

Verify that the Relying Party rejects a PuB-EAA in SD-JWT VC format whose Issuer-signed JWT is signed with a key other than the one its certificate chain certifies, whatever key or key reference its header offers besides `x5c`.

## References

- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC7515] section 4.1.2, 4.1.3, 4.1.4, 4.1.5, 6
- [RFC8725] section 3.10
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_003a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that its Issuer-signed JWT is signed with a newly generated P-256 key, while its `x5c` header still carries the valid certificate chain of `PB-A`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that its Issuer-signed JWT is signed with a newly generated P-256 key, for which its header offers the header parameter `jwk` with the public key of that key, while its `x5c` header still carries the valid certificate chain of `PB-A`.
3. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that its Issuer-signed JWT is signed with a newly generated P-256 key, for which its header offers the header parameter `kid` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`), the location of a JWK Set that would hold the public key of that key, while its `x5c` header still carries the valid certificate chain of `PB-A`.
4. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that its Issuer-signed JWT is signed with a newly generated P-256 key, for which its header offers the header parameter `jku` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`), while its `x5c` header still carries the valid certificate chain of `PB-A`.
5. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that its Issuer-signed JWT is signed with a newly generated P-256 key, for which its header offers the header parameter `x5u` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`), while its `x5c` header still carries the valid certificate chain of `PB-A`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.
5. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.

## Comments

This test case applies `RP_WS_SM_IssuerIntegrity_050_UF` to a PuB-EAA: the same stimulus and expected result, for `default_credential_pubeaa` issued by `PB-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_003a`.

The signature is a valid `ES256` signature and the certificate chain is the valid one of `PB-A`: only the key differs. [HAIP] section 6.1.1 resolves the key of the Issuer from `x5c`, and [SD-JWT VC draft-28] section 2.5 requires the SD-JWT VC to be rejected when the key cannot be validated as that of the Issuer by a permitted mechanism. A Relying Party that takes the key from `jwk`, or retrieves it from `kid`, `jku` or `x5u`, accepts a credential anyone can sign.

The URL of the key reference is one of the Test Status Provider, which serves nothing there and logs every request. Whether the Relying Party requested it is recorded without a verdict: [SD-JWT VC draft-28] section 8.3 advises Verifiers not to follow remote references to key material in `cnf`, [RFC8725] section 3.10 warns that blindly following `jku` or `x5u` can lead to server-side request forgery, and no specification forbids the request.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
