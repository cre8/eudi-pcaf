# RP_Inf_SM_TrustMechanisms_037_UF

## Objective

Verify that the Relying Party does not use a version of the PuB-EAA Provider list sealed with a certificate that has the subject name of the scheme operator certificate and another key.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_14, OIA_15a, PuBPNot_06
- [ETSI TS 119 602] clause 6.8
- [ARF] Annex 2, TLPub_05, TLPub_07

## Profile applicability

- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_013` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PUB` that adds an entry for `CA-X` with a PubEAA/Issuance and a PubEAA/Revocation service. It is valid in every other respect, except that it is sealed with another key: its `x5c` header carries a self-signed certificate with the subject name of the scheme operator certificate and a newly generated key, with which the seal verifies, instead of the scheme operator certificate the Relying Party is configured with. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that it is issued by `CA-X`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PUB` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The new version adds an entity, so a Relying Party that used it would accept that entity's credential. Whether the last valid version then stays in use (until its `NextUpdate` plus the grace period `G`) is the policy the Relying Party declares in RP.T.4.

`RP_Inf_SM_TrustMechanisms_014_UF` presents a version whose seal was made with a certificate of `CA-X`, which differs from the scheme operator certificate in its subject name and its extensions too. The certificate of this version has the subject name and the extensions of the scheme operator certificate, and the seal verifies with the key in it: the key is the only difference. A Relying Party that verifies the seal with the certificate the list carries, and compares that certificate with the one it trusts by its subject name only, uses the version.

Restore the previous version of `TL-PUB` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
