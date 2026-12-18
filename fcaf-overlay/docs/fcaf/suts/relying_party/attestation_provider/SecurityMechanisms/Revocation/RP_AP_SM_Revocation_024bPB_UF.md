# RP_AP_SM_Revocation_024bPB_UF

## Objective

Record whether the Relying Party uses a Status List Token in CWT format whose `x5chain` header also carries the certificate of the trust anchor.

## References

- [Token Status List] section 5.2, 8.3
- [RFC8392] section 7.2
- [HAIP] section 6.1
- [ARF] Annex 2, PuBPNot_06, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001bPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its `x5chain` header carries, after the signer certificate, the certificate of the trust anchor that issued it.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.6): [HAIP] section 6.1 says "The X.509 certificate of the trust anchor MUST NOT be included in the `x5c` JOSE header of the Status List Token", which binds the party that builds the token, and has no rule for the `x5chain` of a token in CWT format. No sentence found requires the Relying Party to refuse such a token; its chain still ends in the anchor the Relying Party trusts for the status lists of the issuer. `RP_AP_SM_Revocation_012bPB_UF` covers a chain that ends in a root the Relying Party does not trust.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
