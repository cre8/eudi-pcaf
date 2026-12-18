# RP_WS_SM_DeviceBinding_018_UF

## Objective

Record whether the Relying Party accepts a credential in SD-JWT VC format whose `cnf` claim carries, besides the key, a remote reference to key material, and whether it follows that reference.

## References

- [SD-JWT VC draft-28] section 8.3
- [RFC7517] section 4.6
- [RFC7800] section 3.2, 3.5
- [ETSI TS 119 472-1] clause 5.5 EAA-5.5-02, EAA-5.5-03
- [CIR 2024/2979 amended] Article 8, Annex II clause 5.5 EAA-5.5-02, EAA-5.5-03
- [CIR 2024/2982 amended] Article 5(3), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `jwk` member of its `cnf` claim additionally carries the member `x5u` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`).
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `cnf` claim carries, besides the `jwk` member, the members `jku` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`) and `kid` with the JWK SHA-256 thumbprint of the key.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails. Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.

## Comments

Informational (catalogue section 8.6): the KB-JWT is valid and signed with the key in `cnf.jwk`. [SD-JWT VC draft-28] section 8.3 advises Verifiers "not to follow or resolve remote references for key material in the `cnf` claim" and says that only confirmation methods without remote retrieval "should be supported", in lower case; it requires neither a rejection nor an acceptance of a `cnf` that carries such a reference besides the key. The FCAF test case `WS_RP_SM_PrivacyMechanisms_002` checks the same recommendation for a Wallet Unit.

The URL of the key reference is one of the Test Status Provider, which serves nothing there and logs every request. Whether the Relying Party requested it is recorded without a verdict: [SD-JWT VC draft-28] section 8.3 advises Verifiers not to follow remote references to key material in `cnf`, [RFC8725] section 3.10 warns that blindly following `jku` or `x5u` can lead to server-side request forgery, and no specification forbids the request.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
