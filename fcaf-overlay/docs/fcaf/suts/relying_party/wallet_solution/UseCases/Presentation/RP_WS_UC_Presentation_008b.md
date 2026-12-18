# RP_WS_UC_Presentation_008b

## Objective

Verify that the Relying Party accepts a presentation in mdoc format that leaves out the credential query of an optional credential set.

## References

- [OpenID4VP] section 6.2, 6.4.2
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests non-qualified EAAs.
- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Perform a presentation for `default_query_pid_or_eaa` in which the Conformance Wallet presents `default_credential_pid` in mdoc format, without `default_credential_pubeaa` of the optional credential set, for its credential query, in a valid Authorization Response.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the credential query `pid` of `default_query_pid_or_eaa`, with the values of `default_credential_pid`.

## Comments

`default_query_pid_or_eaa` has a required credential set with the options `pid` and `eaa`, and an optional credential set with the option `pubeaa`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
