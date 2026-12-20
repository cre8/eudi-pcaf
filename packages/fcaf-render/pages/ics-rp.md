# Relying Party Implementation Conformance Statement (ICS)

This is the Implementation Conformance Statement (ICS) form for Relying Party implementations under test. It follows the same approach as the [Wallet ICS](ics.md): before testing starts, the implementer completes the `Options` column, and test selection compares the `Profile applicability` conditions of each test case with the declared answers.

Items with the ID `N/A` are surrogate ICS items that select test cases through the Technology section.

## Generic

| ID | ICS item | Options | EUDI specifics |
| --- | --- | --- | --- |
| RP.G.1 | Relying Party requests credentials in IETF SD-JWT VC format. | Yes/No | At least one of RP.G.1 and RP.G.2 is Yes; [HAIP] section 5. |
| RP.G.2 | Relying Party requests credentials in ISO/IEC 18013-5 mdoc format. | Yes/No | At least one of RP.G.1 and RP.G.2 is Yes; [HAIP] section 5. |
| RP.G.3 | Relying Party requests QEAAs. | Yes/No | |
| RP.G.4 | Relying Party requests PuB-EAAs. | Yes/No | |
| RP.G.5 | Relying Party requests non-qualified EAAs. | Yes/No | |
| RP.G.6 | Verification result channel. | API / webhook / user interface | API or webhook for automated execution; see the Verification result section of the defaults. |

## Presentation

| ID | ICS item | Options | EUDI specifics |
| --- | --- | --- | --- |
| RP.P.1 | Relying Party supports presentations via redirects. | Yes/No | [ARF] Annex 2, OIA_03b and OIA_03c. |
| RP.P.2 | Relying Party supports presentations via the W3C Digital Credentials API. | Yes/No | [ARF] Annex 2, OIA_08 and OIA_08a. |
| RP.P.3 | Relying Party uses `trusted_authorities` in DCQL queries. | Yes/No | [OpenID4VP] section 6.1.1. |
| RP.P.4 | Clock tolerance `T_skew`. | Seconds | At most 300. |
| RP.P.5 | Relying Party applies a clock tolerance greater than zero. | Yes/No | The leeway [RFC7519] section 4.1.4 and 4.1.5 permit for the time claims of a JWT: an SD-JWT VC, a KB-JWT and a Status List Token in JWT format. RP.P.21 declares whether it also applies to other time values. Whether it applies to the validity period of a certificate is not declared. |
| RP.P.6 | Freshness window `T_kb` for key binding JWTs and device authentication. | Seconds | At most 300. |
| RP.P.7 | Transaction lifetime `T_tx`. | Duration | After `T_tx` the Relying Party rejects an Authorization Response for the transaction; [OpenID4VP] section 14.1. |
| RP.P.8 | Relying Party sets `request_uri_method` to `post`. | Yes/No | [OpenID4VP] section 5.10. |
| RP.P.9 | Relying Party redeems the response code of a presentation via redirects at its own front end. | Yes/No | [OpenID4VP] section 13.3; [HAIP] section 5.1. No for a Relying Party that is a back end only and leaves the comparison of the response code to the relying service. |
| RP.P.10 | Relying Party binds the credentials of a combined presentation by comparing their identifying attributes (attribute-based binding). | Yes/No | [ARF] section 6.6.3.10. |
| RP.P.11 | Maximum size of an Authorization Response the Relying Party accepts. | Bytes | A larger response is rejected without being processed. |
| RP.P.12 | Policy for a PID whose administrative expiry date has passed while its technical validity has not. | Reject / Accept | PID Rulebook, `expiry_date` (`date_of_expiry` in SD-JWT VC format). |
| RP.P.13 | Relying Party rejects a credential in SD-JWT VC format whose signing certificate does not name its `iss`: a `uniformResourceIdentifier` SAN equal to `iss`, or, when the certificate has no URI SAN, a `dNSName` SAN equal to the host of `iss`, in ASCII and lower case and with the port only when it is not the default port of the scheme, as a URL parser gives it. A credential without `iss` is not checked. | Yes/No | [SD-JWT VC draft-28] section 2.5: the Issuer is the subject of the end-entity certificate in `x5c`, an `iss` claim "is not authenticated by this mechanism", and "a recipient MAY reject an SD-JWT VC whose iss value is not bound to the end-entity certificate according to its policy". It names a Subject Alternative Name as one binding and does not prescribe how `iss` is compared with it; the comparison of this item is the test suite's. Decides the `POLICY` of `RP_WS_SM_IssuerIntegrity_038_UF` to `_040_UF`. |
| RP.P.14 | Relying Party rejects a credential in mdoc format whose IssuerAuth declares `ES384` (-35) over a P-256 document signer key. | Yes/No | [RFC9053] section 2.1 only suggests the pairing of ES256, ES384 and ES512 with a curve, and [RFC9864] section 2.1 calls these identifiers polymorphic. Decides the `POLICY` of `RP_WS_SM_IssuerIntegrity_041_UF`. |
| RP.P.15 | Relying Party accepts credentials whose digests are computed with SHA-384 or SHA-512. | Yes/No | SD-JWT VC `_sd_alg` `sha-384` and `sha-512`, with the `sd_hash` of the KB-JWT computed with the same algorithm ([RFC9901] section 4.1.1, 4.3.1); MSO `digestAlgorithm` `SHA-384` and `SHA-512`. [HAIP] section 8 requires SHA-256 and lets an ecosystem mandate further hash algorithms. |
| RP.P.16 | Relying Party accepts credentials in ISO/IEC 18013-5 mdoc format signed with the COSE algorithm -9 (`ESP256`). | Yes/No | IssuerAuth and device signature. [HAIP] section 7 requires ECDSA with P-256 and SHA-256 as COSE algorithm -7 or -9, "as applicable"; [RFC9864] section 2.1 defines -9. |
| RP.P.17 | Relying Party sets `multiple` to `true` in a credential query of a DCQL query. | Yes/No | [OpenID4VP] section 6.1, 8.1: the entry of the `vp_token` for such a credential query may hold several presentations. Selects `RP_WS_UC_Presentation_014` and `RP_WS_MS_CredentialFormats_007`, which need a variant of `default_query_pid` with `multiple` `true`. |
| RP.P.18 | Relying Party uses `claim_sets` in the credential queries of a DCQL query. | Yes/No | [OpenID4VP] section 6.4.1: the wallet returns the claims of one option. Selects `RP_WS_DM_CredentialMetadata_005` and `_006` and `RP_WS_MS_CredentialFormats_006`, which need a variant of `default_query_pid` with `claim_sets`. |
| RP.P.19 | Relying Party sends `transaction_data` of a type that returns its hashes in the KB-JWT of an SD-JWT VC. | Yes/No | [OpenID4VP] section 5.1, 8.4 and Appendix B.3.3.1 (`transaction_data_hashes`, `transaction_data_hashes_alg`). Selects `RP_WS_MS_ProtocolMessages_008` and `RP_WS_SM_SessionBinding_020` to `_022`, which need a variant of `default_query_pid` in SD-JWT VC format whose request also carries transaction data of a type the Relying Party supports, naming the credential query `pid`. No: the Relying Party sends no `transaction_data`, or its type returns the transaction data in another way. |
| RP.P.20 | Relying Party encrypts the request object for a wallet that posts an encryption key to `request_uri`. | Yes/No | [OpenID4VP] section 5.10: a wallet that wants the request object encrypted passes public keys in the `jwks` of its `wallet_metadata`; encrypting is optional for the Relying Party (section 5.10.1). Requires RP.P.8 Yes. Selects `RP_WS_IA_ProtocolFlow_021`. |
| RP.P.21 | Relying Party applies its clock tolerance also to time values that are not claims of a JWT. | Yes/No | The `validityInfo` of an MSO, and the expiration time of a Status List Token in CWT format and of an identifier list. [ISO/IEC 18013-5] and [Token Status List] name no tolerance for them, so a Relying Party that compares them with the current time as they are answers No. Requires RP.P.5 Yes. Selects `RP_WS_SM_Validity_028` and `_030`, `RP_PP_SM_Revocation_033b` and `_041`, and their `RP_AP` variants. |
| RP.P.22 | Relying Party uses `null` in a claims path of a DCQL query. | Yes/No | [OpenID4VP] section 7.1.1: a `null` selects every element of an array. Which claims paths a Relying Party sends is its choice, so one that cannot be configured with such a path answers No. Selects `RP_WS_DM_IdentifyingData_015a` and `_017a_UF`, which need a variant of `default_query_pid` in SD-JWT VC format with the claims path `["nationalities", null]`. |
| N/A | Presentation via redirects with response mode `direct_post.jwt`. | Yes/No | [HAIP] section 5.1. |
| N/A | Presentation via the W3C Digital Credentials API with response mode `dc_api.jwt`. | Yes/No | [HAIP] section 5.2. |
| N/A | Presentation of a credential in IETF SD-JWT VC format. | Yes/No | Follows RP.G.1. |
| N/A | Presentation of a credential in ISO/IEC 18013-5 mdoc format. | Yes/No | Follows RP.G.2. |

## Revocation

| ID | ICS item | Options | EUDI specifics |
| --- | --- | --- | --- |
| RP.R.1 | Relying Party checks the revocation status of PIDs. | Yes/No | Recommended by [ARF] Annex 2, VCR_13; a Relying Party that answers No documents its risk analysis. A Relying Party that checks the revocation status of mdocs supports both status lists and identifier lists ([ARF] Annex 2, VCR_12). |
| RP.R.2 | Policy for a QEAA, PuB-EAA or non-qualified EAA without reliable revocation status. | Reject / Accept and flag as status unknown | [ARF] Annex 2, VCR_14. A PID without reliable revocation status is always rejected. |
| RP.R.3 | Meaning assigned to application-specific status values. | Values and meaning, or None | [Token Status List] section 7.1. |
| RP.R.4 | Maximum decompressed size of a status list. | Bytes | |
| RP.R.5 | Relying Party caches Status List Tokens. | Yes/No | [ARF] Annex 2, VCR_15; [Token Status List] section 13.7. A cached token is used until its `ttl` or `exp` has passed. |
| RP.R.6 | Timeout for retrieving a status list or an identifier list. | Duration | After the timeout the Relying Party has no reliable revocation status ([ARF] Annex 2, VCR_14). |
| RP.R.7 | Maximum age of a Status List Token by its `iat`. | Duration, or None | [Token Status List] section 8.3. An older token gives no reliable revocation status. |
| RP.R.8 | Relying Party refuses a Status List Token whose `iat` lies in the future by more than `T_skew`. | Yes/No | [Token Status List] section 8.3. |
| RP.R.9 | Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs. | Yes/No | [ARF] Annex 2, VCR_13. Applies to the categories the Relying Party requests (RP.G.3 to RP.G.5); selects the `RP_AP` test cases. |
| N/A | Status List Token in JWT format. | Yes/No | Follows RP.G.1 and RP.R.1 or RP.R.9. |
| N/A | Status List Token in CWT format. | Yes/No | Follows RP.G.2 and RP.R.1 or RP.R.9. |
| N/A | Identifier list in CWT format. | Yes/No | Follows RP.G.2 and RP.R.1 or RP.R.9. |

## Trust infrastructure

| ID | ICS item | Options | EUDI specifics |
| --- | --- | --- | --- |
| RP.T.1 | Trust list refresh interval `T_refresh`. | Duration | [ARF] Annex 2, OIA_15a. |
| RP.T.2 | Grace period `G` after the `NextUpdate` of a trust list. | Duration | During `G` the Relying Party keeps using the list and signals that it is stale; afterwards it rejects presentations that depend on it. |
| RP.T.3 | Relying Party keeps using a trust list for a grace period greater than zero after its `NextUpdate`. | Yes/No | Yes when RP.T.2 is longer than zero. |
| RP.T.4 | After retrieving a version of a trust list that it must not use (its seal or signature does not verify), or when a new version cannot be retrieved or read, the Relying Party keeps using the last valid version (Keep), or uses none until a valid version arrives (Discard). | Keep / Discard | No specification prescribes either: ETSI TS 119 602 and the ARF require the seal to be verified before a list is used, not a last-known-good list. Decides the `POLICY` of `RP_Inf_SM_TrustMechanisms_002_UF`, `_003_UF`, `_014_UF`, `_015_UF`, `_019_UF`, `_024_UF`, `_029_UF` and `_030_UF`. |
