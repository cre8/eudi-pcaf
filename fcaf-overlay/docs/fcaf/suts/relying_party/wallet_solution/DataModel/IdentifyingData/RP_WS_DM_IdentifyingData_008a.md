# RP_WS_DM_IdentifyingData_008a

## Objective

Verify that the Relying Party accepts a PID in SD-JWT VC format that has no selectively disclosable claim.

## References

- [SD-JWT VC draft-28] section 2.2, 2.2.2.5
- [RFC9901] section 4.1, 7.1
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that none of its claims is selectively disclosable: the Issuer-signed JWT carries every attribute as a plain claim and no `_sd` claim, and the SD-JWT has no disclosure.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of the presented variant. Whether it also passes along the attributes that `default_query_pid` does not request is not judged: no claim of this credential can be withheld.

## Comments

[SD-JWT VC draft-28] section 2.2.2.5: "An SD-JWT VC can have no selectively disclosable claims. In that case, the SD-JWT VC MUST NOT contain the `_sd` claim in the JWT body." The presented SD-JWT is the Issuer-signed JWT, a `~` and the KB-JWT.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
