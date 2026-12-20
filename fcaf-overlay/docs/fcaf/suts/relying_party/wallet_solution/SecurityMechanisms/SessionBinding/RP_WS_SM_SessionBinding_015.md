# RP_WS_SM_SessionBinding_015

## Objective

Verify that the Relying Party accepts a presentation in SD-JWT VC format whose KB-JWT issuance time lies in the future by less than the declared clock tolerance.

## References

- [RFC9901] section 7.3
- [OpenID4VP] section 14.1.2
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party applies a clock tolerance greater than zero.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `iat` claim of its KB-JWT is set to the current time plus half of `T_skew`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

The time value lies half of the declared `T_skew` inside the clock tolerance, so neither the difference of the two clocks nor the seconds until the Relying Party evaluates the artifact move it outside. No specification requires a tolerance ([RFC7519] section 4.1.4: "Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew"); the Relying Party declares the one it applies (ICS RP.P.4, RP.P.5), and this test case holds it to that declaration.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
