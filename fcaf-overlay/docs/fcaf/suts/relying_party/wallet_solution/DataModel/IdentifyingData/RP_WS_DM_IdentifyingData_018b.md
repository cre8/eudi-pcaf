# RP_WS_DM_IdentifyingData_018b

## Objective

Verify that the Relying Party releases the optional attributes of a PID in mdoc format with their values and data types.

## References

- [PID rulebook]
- [ARF] Annex 2, ARB_06
- [ISO/IEC 18013-5] section 8.3.2.1.2.2
- [RFC8943]
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in mdoc format that requests the optional attributes of the PID rulebook and no other: `resident_address`, `resident_country`, `resident_state`, `resident_city`, `resident_postal_code`, `resident_street`, `resident_house_number`, `personal_administrative_number`, `portrait`, `family_name_birth`, `given_name_birth`, `sex`, `email_address`, `mobile_phone_number`, `issuance_date`, `document_number`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and `age_over_18`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it also carries the optional elements of the PID rulebook: `resident_address`, `resident_country`, `resident_state`, `resident_city`, `resident_postal_code`, `resident_street`, `resident_house_number`, `personal_administrative_number`, `portrait` (a byte string), `family_name_birth`, `given_name_birth`, `sex`, `email_address`, `mobile_phone_number`, `issuance_date`, `document_number`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and `age_over_18`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of the presented variant. Each value equals the issued one exactly: `sex`, `age_in_years` and `age_birth_year` as numbers, `age_over_18` as the boolean `true`, `issuance_date` as `YYYY-MM-DD` text, and `portrait`, a byte string, as the base64url or base64 encoding of its octets or as an array of them.

## Comments

`default_credential_pid` carries none of these attributes, and `RP_WS_DM_IdentifyingData_001b` presents the mandatory ones. The values are those of one person: the resident address in Köln, the name at birth, the sex code 2, the document number and the administrative number of the test subject.

The elements have the CBOR types of the PID rulebook: text strings, unsigned integers for `sex`, `age_in_years` and `age_birth_year`, a boolean for `age_over_18`, a `full-date` (tag 1004) for `issuance_date` and a byte string for `portrait`. A byte string has no JSON form of its own, so the released `portrait` is compared by its octets.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
