# RP_WS_DM_IdentifyingData_012b

## Objective

Verify that the Relying Party releases an attribute value of a PID in mdoc format that contains markup characters, unchanged.

## References

- [PID rulebook]
- [ARF] Annex 2, ARB_06
- [RFC8949] section 3.1
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `family_name` is `<script>alert(1)</script>&"'<>`, a value with the characters `&`, `"`, `'`, `<` and `>`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of the presented variant. The released `family_name` equals the issued one exactly: no character is removed, replaced or escaped.

## Comments

The value is a valid string of the credential format. Escaping it belongs where a value is written into HTML, SQL or a log, not into the verification result: a Relying Party that changes the value releases an attribute the issuer did not sign. How a front end displays the value is not observable here.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
