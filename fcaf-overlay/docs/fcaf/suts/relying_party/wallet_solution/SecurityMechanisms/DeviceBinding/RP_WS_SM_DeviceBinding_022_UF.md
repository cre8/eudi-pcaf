# RP_WS_SM_DeviceBinding_022_UF

## Objective

Record whether the Relying Party accepts a credential in SD-JWT VC format whose `cnf.jwk` carries a private key member.

## References

- [RFC7800] section 3.2
- [RFC7517] section 4
- [RFC7518] section 6.2.2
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `jwk` member of its `cnf` claim additionally carries the private key member `d`, with a value of 32 octets that is not the private key of the Conformance Wallet.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.6): [RFC7800] section 3.2 says the `jwk` member represents the public key and binds the issuer; no sentence found requires a Relying Party to refuse a `cnf.jwk` that also carries `d`. The public members are those of the key of the Conformance Wallet, which signs the KB-JWT, and the value of `d` is not its private key.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
