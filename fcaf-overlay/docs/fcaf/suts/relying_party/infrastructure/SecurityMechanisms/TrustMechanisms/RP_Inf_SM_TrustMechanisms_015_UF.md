# RP_Inf_SM_TrustMechanisms_015_UF

## Objective

Verify that the Relying Party does not use a version of the PID Provider list that carries no signature of its scheme operator: an unsecured JWS, an HMAC keyed with the public key of the scheme operator in place of the signature, the bare JSON document, or a list changed after sealing; and that it then acts as it declares (RP.T.4).

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_15a, OIA_15b
- [ETSI TS 119 602] clause 6.8

## Profile applicability

None

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_001` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that it is an unsecured JWS: the header of its seal declares `alg` `none`, and its signature is empty. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.
3. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that the header of its seal declares `alg` `HS256`, and its signature is an HMAC with SHA-256 keyed with the PEM-encoded public key of the scheme operator certificate. Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.
5. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that the Test Trust Infrastructure serves the bare LoTE JSON document (`application/json`) instead of the JAdES seal that carries it. Wait until the Relying Party has retrieved it, at most `T_refresh`.
6. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.
7. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that the change of this version was made after it was sealed: the JAdES seal is the one of the same version without that change, so its signature does not cover the content. Wait until the Relying Party has retrieved it, at most `T_refresh`.
8. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.
9. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in a valid Authorization Response.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
6. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
7. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
8. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
9. As the Relying Party declares in RP.T.4: `Keep` accepts the presentation and releases exactly the requested attributes (the last valid version of `TL-PID` stays in use); `Discard` rejects it (no usable `TL-PID`).

## Comments

The new version adds an entity, so a Relying Party that used it would accept that entity's credential. Whether the last valid version then stays in use (until its `NextUpdate` plus the grace period `G`) is the policy the Relying Party declares in RP.T.4.

`RP_Inf_SM_TrustMechanisms_002_UF` and `_003_UF` present a seal with a flipped bit and the seal of another key. A Relying Party that verifies whatever signature a list carries, and accepts a list that carries none, passes those two and fails this test case.

The last step is `POLICY` (RP.T.4, catalogue section 8.3): the specifications require the seal or signature of a list to be verified before the list is used, and none requires a Relying Party to keep the last valid version, so discarding the list (fail-closed) conforms too.

Restore the previous version of `TL-PID` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
