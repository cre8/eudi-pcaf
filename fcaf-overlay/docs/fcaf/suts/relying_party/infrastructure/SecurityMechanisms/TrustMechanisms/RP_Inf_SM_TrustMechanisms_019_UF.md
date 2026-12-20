# RP_Inf_SM_TrustMechanisms_019_UF

## Objective

Verify that the Relying Party does not use a version of the Trusted List of QTSPs that the certificate of its pointer did not sign as a whole: one without a signature, with a changed signature value, changed after signing, or with a signature that covers only a part of it; and that it then acts as it declares (RP.T.4).

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.7, Annex B

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_008` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that it carries no `ds:Signature` element. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
3. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that one bit of the `ds:SignatureValue` of its XAdES signature is flipped. Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
5. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that the change of this version was made after it was signed: the XAdES signature is the one of the same version without that change, so the `ds:DigestValue` of its reference to the list does not match the content. Wait until the Relying Party has retrieved it, at most `T_refresh`.
6. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
7. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that the reference of its XAdES signature to the list names the `SchemeInformation` element, which carries an `Id` attribute for that purpose, instead of the `TrustServiceStatusList` element that envelops the signature, so the signature verifies and covers no trust service provider of the list. Wait until the Relying Party has retrieved it, at most `T_refresh`.
8. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
9. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents `default_credential_qeaa` in a valid Authorization Response.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
6. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
7. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
8. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
9. As the Relying Party declares in RP.T.4: `Keep` accepts the presentation and releases exactly the requested attributes (the last valid version of `TL-QEAA` stays in use); `Discard` rejects it (no usable `TL-QEAA`).

## Comments

In the fourth version the signature is cryptographically valid and made by the certificate of the pointer: it covers the scheme information and not the list of trust service providers. [ETSI TS 119 612] Annex B.1 requires the signature to contain a reference to the `TrustServiceStatusList` element that envelops it, which "ensure[s] that the enveloping TrustServiceStatusList element is actually digitally signed"; a Relying Party that checks only that the signature verifies uses a list whose providers nobody signed.

The last step is `POLICY` (RP.T.4, catalogue section 8.3): the specifications require the seal or signature of a list to be verified before the list is used, and none requires a Relying Party to keep the last valid version, so discarding the list (fail-closed) conforms too.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
