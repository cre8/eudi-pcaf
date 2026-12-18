# RP_WS_SM_Validity_037b_UF

## Objective

Record how the Relying Party handles a PID in mdoc format whose administrative expiry date is not a date.

## References

- [PID rulebook]
- [ARF] section 5
- [ISO/IEC 18013-5] section 9.1.2.4, 9.3.1 (not verified)
- [OpenID4VP] section 8.6
- [HAIP] section 5.3.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_SM_Validity_036b` passed in the same environment.
4. The Relying Party is configured to request, with `default_query_pid` in mdoc format, also the administrative expiry date of the PID, `expiry_date`.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its element `expiry_date` is the `full-date` (tag 1004) `2031-02-30`, a day that does not exist, instead of `2031-08-31`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its element `expiry_date` is the text string `2031-08-31` without tag 1004: a tstr and not a `full-date`.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.3 and 8.7): the PID Rulebook defines `expiry_date` as a full-date and binds the PID Provider; no specification requires a Relying Party to validate the data type or the value of an attribute. The policy of ICS RP.P.12 (`RP_WS_SM_Validity_020b`) is about a date that has passed, and these values name no date that could have passed. A Relying Party that compares the value with the current date as text, or converts it leniently (a parser that reads the thirtieth of February as the second of March), treats the PID as unexpired; the report shows which.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
