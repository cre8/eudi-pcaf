# RP_AP_SM_Revocation_033aPB

## Objective

Verify that the Relying Party uses a Status List Token in JWT format whose expiration time has passed, or whose issuance time lies in the future, by less than the declared clock tolerance.

## References

- [Token Status List] section 5.1, 8.3, 13.7
- [RFC7519] section 4.1
- [ARF] Annex 2, PuBPNot_06, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (1) (Token Status List draft-20), point (5) EAA-5.2.10.1-06

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.
- Relying Party applies a clock tolerance greater than zero.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Status List Token in JWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001aPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its `exp` claim is the current time minus half of `T_skew`, and its `iat` claim lies 300 seconds before that `exp`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its `iat` claim is set to the current time plus half of `T_skew`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`. The Test Status Provider has logged a request from the Relying Party for the status list referenced by the credential.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`. The Test Status Provider has logged a request from the Relying Party for the status list referenced by the credential.

## Comments

In step 1 the token was issued 300 seconds before its `exp`, so it is minutes old and a maximum age the Relying Party declares (ICS RP.R.7) does not refuse it. In step 2 only the `iat` differs from the valid token.

The time value lies half of the declared `T_skew` inside the clock tolerance, so neither the difference of the two clocks nor the seconds until the Relying Party evaluates the artifact move it outside. No specification requires a tolerance ([RFC7519] section 4.1.4: "Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew"); the Relying Party declares the one it applies (ICS RP.P.4, RP.P.5), and this test case holds it to that declaration.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
