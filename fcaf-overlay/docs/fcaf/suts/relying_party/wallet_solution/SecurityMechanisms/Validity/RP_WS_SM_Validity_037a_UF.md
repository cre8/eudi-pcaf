# RP_WS_SM_Validity_037a_UF

## Objective

Record how the Relying Party handles a PID in SD-JWT VC format whose administrative expiry date is not a date.

## References

- [PID rulebook]
- [ARF] section 5
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_SM_Validity_036a` passed in the same environment.
4. The Relying Party is configured to request, with `default_query_pid` in SD-JWT VC format, also the administrative expiry date of the PID, `date_of_expiry`.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it also carries the claim `date_of_expiry` with the value `2031-02-30`, which has the form of a full-date and names a day that does not exist.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it also carries the claim `date_of_expiry` with the integer `20310831` instead of the string `2031-08-31`.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.3 and 8.7): the PID Rulebook defines `date_of_expiry` as a full-date and binds the PID Provider; no specification requires a Relying Party to validate the data type or the value of an attribute. The policy of ICS RP.P.12 (`RP_WS_SM_Validity_020a`) is about a date that has passed, and these values name no date that could have passed. A Relying Party that compares the value with the current date as text, or converts it leniently (a parser that reads the thirtieth of February as the second of March), treats the PID as unexpired; the report shows which.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
