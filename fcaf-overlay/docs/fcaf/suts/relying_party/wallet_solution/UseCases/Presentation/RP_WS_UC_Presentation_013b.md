# RP_WS_UC_Presentation_013b

## Objective

Record how the Relying Party handles a presentation in mdoc format that carries the credentials of both options of a required credential set, of which one option satisfies the set.

## References

- [OpenID4VP] section 6.2, 6.4.2, 8.1, 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests non-qualified EAAs.
- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_UC_Presentation_006b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid_or_eaa` in which the Conformance Wallet presents `default_credential_pid` and `default_credential_eaa` in mdoc format, each for its credential query, in a valid Authorization Response.

## Expected results

1. Whether the Relying Party rejects the presentation, or accepts it and releases the attributes of one or of both credentials, is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.9): [OpenID4VP] section 6.4.2 has the wallet return "a set of Credentials that match to one of the `options`", and forbids only credentials that match no credential query and entries for unanswered optional queries (section 8.1). Both credentials are valid and each matches its credential query; no clause says what a Verifier does with the second one.

`default_query_pid_or_eaa` has a required credential set with the options `pid` and `eaa`, and an optional credential set with the option `pubeaa`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
