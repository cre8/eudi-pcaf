# PP_WS_IA_AuthorizationCode_010

## Objective

Verify that the PID Provider issues the PID for an authorization request that names it by the `scope` value of its credential configuration alone, without `authorization_details`.

## References

- [OpenID4VCI] sections 5.1.2 and 12.2.4
- [HAIP] sections 4.1 and 4.3
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under `PP-T` on `TL-PID`, its status list signer under the revocation anchor of `PP-T`, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).
6. The positive control `PP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `PP_WS_IA_MainInteraction_001`, except that its pushed authorization request carries the `scope` value the Credential Issuer metadata gives for the configuration, and no `authorization_details`; the credential request names the configuration by its `credential_configuration_id`.

## Expected results

1. The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PP-T` on `TL-PID`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.

## Comments

HAIP 1.0 section 4.3 has a wallet "use the scope parameter to communicate Credential Type(s) to be issued", and section 4.1 has the Credential Issuer metadata "include a scope for every Credential Configuration it supports" (`PP_WS_MS_Metadata_014`); OpenID4VCI 1.0 section 5.1.2: "Credential Issuers MUST interpret each scope value as a request to access the Credential Endpoint ... for the issuance of a Credential type identified by that scope value". The positive control and the other test cases request by `scope` too, unless the Provider declares ICS-03.scope No or the metadata gives no `scope`: they then request by `authorization_details`, and this test case does not. `PP_WS_MS_CredentialEndpoint_002` requests by `authorization_details` in every case.

NOT APPLICABLE where the metadata gives the configuration no `scope` (then `PP_WS_MS_Metadata_014` fails), and where the Provider declares that it does not authorize a request by `scope` alone (ICS-03.scope No).

A positive check, gated on the positive control like `PP_WS_IA_AuthorizationCode_007`, since it needs the same working flow.

Variant `SD+AC` (`P-PID`, `P-SD`, `P-AC`) (issuer catalogue section 2.3); it applies when the Provider's ICS puts it in these profiles.
