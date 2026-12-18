# RP_WS_DM_IdentifyingData_018a

## Objective

Verify that the Relying Party releases the optional attributes of a PID in SD-JWT VC format with their values and data types.

## References

- [PID rulebook]
- [ARF] Annex 2, ARB_06
- [SD-JWT VC draft-28] section 2.2
- [RFC2397]
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests the optional attributes of the PID rulebook and no other: `address`, `personal_administrative_number`, `picture`, `birth_family_name`, `birth_given_name`, `sex`, `email`, `phone_number`, `date_of_expiry`, `date_of_issuance`, `document_number`, `issuing_authority`, `issuing_country`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and the member `18` of `age_equal_or_over`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it also carries the optional attributes of the PID rulebook: `address` (with `formatted`, `street_address`, `house_number`, `locality`, `region`, `postal_code` and `country`), `personal_administrative_number`, `picture`, `birth_family_name`, `birth_given_name`, `sex`, `email`, `phone_number`, `date_of_expiry`, `date_of_issuance`, `document_number`, `issuing_authority`, `issuing_country`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and `age_equal_or_over` (with `18`).

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of the presented variant. Each value equals the issued one exactly: `sex`, `age_in_years` and `age_birth_year` as numbers, the member `18` of `age_equal_or_over` as the boolean `true`, the dates as `YYYY-MM-DD` text, `picture` as its data URL character for character, and `address` as an object with its seven members.

## Comments

`default_credential_pid` carries none of these attributes, and `RP_WS_DM_IdentifyingData_001a` presents the mandatory ones. The values are those of one person: the resident address in Köln, the name at birth, the sex code 2, the document number and the administrative number of the test subject.

`sex` is an integer and `picture` a data URL ([RFC2397]); a Relying Party that reads every attribute as text, or that shortens a long value, releases another value than the issued one.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
