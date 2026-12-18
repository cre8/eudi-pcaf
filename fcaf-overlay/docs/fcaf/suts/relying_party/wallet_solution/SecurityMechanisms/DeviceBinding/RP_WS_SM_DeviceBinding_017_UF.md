# RP_WS_SM_DeviceBinding_017_UF

## Objective

Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is signed with a key that its own header offers or points to, instead of the key the credential is bound to.

## References

- [RFC9901] section 4.3.2, 7.3
- [SD-JWT VC draft-28] section 2.4
- [RFC7515] section 4.1.2, 4.1.3, 4.1.4, 4.1.5
- [RFC8725] section 3.10
- [CIR 2024/2982 amended] Article 5(3), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT is signed with a newly generated P-256 key instead of the key in the `cnf` claim of the credential, and its header offers the header parameter `jwk` with the public key of that key.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT is signed with a newly generated P-256 key instead of the key in the `cnf` claim of the credential, and its header offers the header parameter `kid` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`), the location of a JWK Set that would hold the public key of that key.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT is signed with a newly generated P-256 key instead of the key in the `cnf` claim of the credential, and its header offers the header parameter `jku` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`).
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT is signed with a newly generated P-256 key instead of the key in the `cnf` claim of the credential, and its header offers the header parameter `x5u` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.

## Comments

[RFC9901] section 4.3.2: "the Verifier MUST ensure that the key with which it validates the signature on the Key Binding JWT is the key specified in the SD-JWT as the Holder's public key"; [SD-JWT VC draft-28] section 2.4: "To verify the KB-JWT, the `cnf` claim of the SD-JWT MUST be used." The signature is a valid `ES256` signature, so a Relying Party that takes the key from the header of the KB-JWT accepts a presentation anyone can make of a credential they do not hold. `DeviceBinding_002_UF` presents the same signature without an offer in the header.

The URL of the key reference is one of the Test Status Provider, which serves nothing there and logs every request. Whether the Relying Party requested it is recorded without a verdict: [SD-JWT VC draft-28] section 8.3 advises Verifiers not to follow remote references to key material in `cnf`, [RFC8725] section 3.10 warns that blindly following `jku` or `x5u` can lead to server-side request forgery, and no specification forbids the request.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
