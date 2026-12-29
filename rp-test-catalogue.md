# Relying Party functional conformance tests: test catalogue

Draft 0.3, 2026-11-17 (decisions on the open questions applied, see §8.1; stimuli of `RP_Inf_SM_TrustMechanisms` adjusted to the harness, see §8.2). Phase "Test Objectives" in FCAF terms: every test is defined with its objective, stimulus, expected result, references and applicability. The step-by-step write-up in the FCAF template (phase "Test Cases") and all tooling come later.

## 0. Summary

| Item | Value |
| --- | --- |
| System under test | Relying Party (RP): the RP Instance(s) plus the RP back end that decides whether a presentation is accepted. Not the PID Provider, not the Attestation Provider, not the Wallet. |
| Sources | ARF repository `main` of 2026-10-02 (latest tag v3.0.0), Annex 2 HLRs and main document §6.6.3; FCAF `submitted` branch of 2026-12-17 (commit `570dcf9`); OpenID4VP 1.0; HAIP 1.0; RFC 9901 (SD-JWT); SD-JWT VC draft-28 of 2026-11-30, the latest draft (the FCAF reference table pins draft-13, §8.13); Token Status List draft-20; ISO/IEC 18013-5; ETSI TS 119 602, 119 612, 119 475, 119 472-2. The other versions follow the FCAF reference table. |
| Structure | FCAF hierarchy, with the RP test classes the FCAF methodology already reserves: `RP_WS`, `RP_PP`, `RP_AP`, `RP_Inf`. Plus a test book `RP_TB` for checks that need inspection instead of a protocol stimulus. |
| Size | 413 test objectives: 283 unhappy flow (`_UF`) and 130 positive or informative (positive controls, request-side conformance checks, and the ones that only record an outcome, `INFO`). Plus 10 test book items. Counted before format and transport variants are expanded. |
| Already covered elsewhere | 16 objectives correspond to existing OIDF OID4VP 1.0 verifier test modules (marked "OIDF" below). Everything else has no public test today. |

### How the Implementing Regulations are cited

Since 2026-12-18 a test case cites an Implementing Regulation with the article of the main part and the point of the annex, not with the annex alone. The texts read are the consolidated versions of 11 August 2026 of Implementing Regulation (EU) 2024/2982 (protocols and interfaces; CELEX `02024R2982-20260811`) and (EU) 2024/2979 (integrity and core functionalities; CELEX `02024R2979-20260811`), both as amended by Implementing Regulation (EU) 2026/1731, which the FCAF reference keys `[CIR 2024/2982 amended]` and `[CIR 2024/2979 amended]` name, and ETSI TS 119 472-1 V1.2.1 (2026-02) and 119 472-2 V1.2.1 (2026-03), which the annexes apply.

How an item reads: `[CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05`.

- The article is the provision of the main part that states the Wallet function the test case exercises from the other side. Every article of both regulations addresses wallet providers (Article 1 of each: "protocols and interfaces of wallet solutions", "integrity and core functionalities"); none addresses a Relying Party. It is cited because it makes the annex the protocol and the format both sides run.
- Annex II to 2024/2982 applies clauses 4.1, 4.2, 5 and 6 of ETSI TS 119 472-2 "with the following adaptations", in points (1) to (20); Annex II to 2024/2979 applies clauses 2 to 6 of ETSI TS 119 472-1, with points (1) to (6). `point (n)` names the point that restates or changes the requirement, so the text of the requirement is in the regulation. `clause x.y` names a clause of the ETSI profile that the annex applies and no point changes, so the text is in the ETSI document.
- The requirement identifier is that of the ETSI profile, which the annex keeps.

| Subject | Item | What the text says, and why it is cited for a Relying Party |
| --- | --- | --- |
| The request the Relying Party sends (syntax, DCQL, parameters) | 2024/2982 Article 5(1); Annex II point (14) OIDFVP-HAIP-GEN-01 | Article 5(1): wallet solutions support the presentation protocol of Annex II. GEN-01 applies the mandatory requirements of HAIP sections 5, 5.3, 7 and 8, which are written for "the Wallet and Verifier". A request outside the profile is not one a wallet has to answer. |
| The same, via redirects | adds clause 6.2 OIDFVP-HAIP-SUPPORT-04, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01 | SUPPORT-04: "A Relying Party shall meet the requirements defined in clauses 6.3 and 6.4"; REDIRECTS-01 applies HAIP section 5.1. |
| The same, via the W3C Digital Credentials API | adds point (13) OIDFVP-HAIP-SUPPORT-05, clause 6.5.1 OIDFVP-HAIP-API-01 | Point (13) changes SUPPORT-05 from "may" to "A Relying Party shall meet the requirements specified in clauses 6.5"; API-01 applies HAIP section 5.2. |
| The signed request and the access certificate (`RP_WS_SM_RpIntegrity`) | 2024/2982 Article 3(1), 3(3); Annex II point (14) OIDFVP-HAIP-GEN-01, point (16) OIDFVP-HAIP-COMMON-REQ-RO-23, clause 6.4.2 OIDFVP-HAIP-REDIRECTS_RO-01, -02 | Article 3(1) and 3(3): wallet units authenticate and validate the access certificate and the requests made with it. RO-23 (as point (16) words it): the leaf certificate of `x509_hash` is an access certificate of ETSI TS 119 475; REDIRECTS_RO-01 and -02: the `x5c` header carries it with its path. The Relying Party has to send what the wallet must be able to validate. |
| The registration certificate in `verifier_info` (`RP_WS_SM_RpIntegrity_005`) | 2024/2982 Article 3(4); Annex II point (16) OIDFVP-HAIP-COMMON-REQ-RO-13, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01, -14, -15, -16 | Article 3(4): wallet units authenticate and validate the registration certificate; it applies from 11 August 2028 (Article 8). Point (16) makes RO-13 unconditional ("One of the elements of the verifier_info parameter shall include the registration certificate") and voids RO-02 to RO-12 (the Registrar dataset). |
| The `verifier_info` parameter, its syntax (`RP_WS_SM_RpIntegrity_012`) | 2024/2982 Article 3(4); Annex II point (16) OIDFVP-HAIP-COMMON-REQ-RO-13, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01 | RO-01: "The RO JWT body shall contain the verifier_info parameter", which RO-13 says carries the registration certificate. RO-14 to RO-16 are not cited: they are on the entry with the registration certificate, and the test case accepts `credential_ids` on every entry (below). |
| The encryption key in `client_metadata` (`RP_WS_MS_Metadata_001`, `_003`, `_005`) | 2024/2982 Article 5(1); Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-18 to -21 | RO-18 to RO-21: the request object carries `client_metadata` with `jwks`, each key with `kid` and `use`. |
| The invocation scheme (`RP_WS_IA_Engagement_001`) | 2024/2982 Article 5(1); Annex II clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01, -03 | REDIRECTS-03: the wallet supports at least `eu-eaap://`, so a Relying Party may use it; REDIRECTS-01 applies HAIP section 5.1 with its other schemes. |
| The response and the credential in it (issuer signature, certificate chain, trust, validity period, session binding, combined presentations, malformed input) | 2024/2982 Article 5(2); Annex II point (14) OIDFVP-HAIP-GEN-01 with OIDFVP-HAIP-GEN-05 (SD-JWT VC) or OIDFVP-HAIP-GEN-04 (mdoc) | Article 5(2): wallet units respond to authenticated requests in accordance with Annex II; the Relying Party verifies that response. GEN-05 and GEN-04, which point (14) adds to the ETSI text, name both sides: "Relying Parties and EUDI Wallets shall comply with" the SD-JWT VC or mdoc profile of HAIP section 6 (with OpenID4VP Annex B.3 or B.2). A test case that is not for one format cites GEN-01 only. |
| The steps around the response (`RP_WS_IA_ProtocolFlow`) | 2024/2982 Article 5(1), 5(2); Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, with clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01 or clause 6.5.1 OIDFVP-HAIP-API-01 | HAIP section 5.1 (through REDIRECTS-01) has the `redirect_uri` and the rejection of a response that returns in another session; section 5.2 (through API-01) the Digital Credentials API. |
| Response encryption (`RP_WS_SM_SessionEncryption`) | 2024/2982 Article 5(2); Annex II point (14) OIDFVP-HAIP-GEN-01, with clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01 or clause 6.5.1 OIDFVP-HAIP-API-01 | HAIP section 5 (through GEN-01) requires response encryption with `ECDH-ES` and both content encryption algorithms of the Verifier; sections 5.1 and 5.2 the response modes `direct_post.jwt` and `dc_api.jwt`. Point (17) voids OIDFVP-HAIP-COMMON-RESP-01, the sentence of the ETSI profile on encryption, so the requirement rests on HAIP alone. |
| Device binding (`RP_WS_SM_DeviceBinding`, `RP_AP_SM_DeviceBinding`) | 2024/2982 Article 5(3); Annex II point (14) OIDFVP-HAIP-GEN-01 with OIDFVP-HAIP-GEN-05 or -04 | Article 5(3): wallet units prove possession of the private key of a cryptographic binding; the Relying Party verifies that proof (HAIP section 7 through GEN-01: Verifiers validate "the signature of the Verifiable Presentation"; HAIP section 6.1.1.1 through GEN-05: a KB-JWT is always present). |
| The key in `cnf` (`RP_WS_SM_DeviceBinding_018_UF`) | 2024/2979 Article 8; Annex II clause 5.5 EAA-5.5-02, EAA-5.5-03 | Article 8: wallet solutions support credentials issued in compliance with Annex II. EAA-5.5-02 and -03: `cnf` carries the key or the certificate of the subject, the latter also as `x5u`, which is the remote reference the test case records. |
| The attributes released, selective disclosure (`RP_WS_DM_*`, `RP_WS_IA_MainInteraction_005`) | 2024/2982 Article 5(2), 5(4); Annex II point (14) OIDFVP-HAIP-GEN-01 with OIDFVP-HAIP-GEN-05 or -04 | Article 5(4): wallet solutions support selective disclosure; the Relying Party receives a response with the requested attributes only and has to verify exactly those (HAIP section 5 through GEN-01: the DCQL query and response). |
| The status reference of an SD-JWT VC (`RP_WS_SM_Revocation`, variant `a`) | 2024/2979 Article 8; Annex II point (2) EAA-4.2.11.1-06, point (5) EAA-5.2.10.1-06 | Point (5): `status` may contain `status_list` of Token Status List draft-20, section 6.2 (it voids the `type`, `purpose`, `index` and `uri` members of the ETSI text). Point (2): the status of a PID, QEAA or PuB-EAA says revoked or not revoked only. |
| The status reference of an mdoc (variant `b`) | 2024/2979 Article 8; Annex II point (6) EAA-6.2.10.1-01.2, -05, -13.1 | The MSO carries the `status` structure with `status_list`. EAA-6.2.10.1-05: "Verification of the MSO revocation list is optional for the wallet-relying party and where applicable, verification shall comply with the verification requirements specified in the token status list specification". This is the one place where the annex states how a Relying Party verifies. |
| The Status List Token in JWT format (`RP_PP`, `RP_AP`, variant `a`) | 2024/2979 Article 8; Annex II point (1) (Token Status List draft-20), point (5) EAA-5.2.10.1-06 | Point (1) replaces normative reference [25] by Token Status List draft-20, which point (5) applies to the SD-JWT VC. The annex has no sentence of its own on how a Relying Party verifies a Status List Token in JWT format: the test cases rest on the Token Status List and HAIP section 6.1, and this item only says which draft. |
| The Status List Token in CWT format (variant `b`) | 2024/2979 Article 8; Annex II point (6) EAA-6.2.10.1-05, -06.2.1, -07, -08 | -07: a status list token in CWT format; -08: `exp` present, `ttl` optional, COSE_Sign1 with one of six ECDSA algorithms, `x5chain` in the protected header; -06.2.1: the Relying Party Instance uses the certificate that signed the MSO signer's certificate as trust anchor of the list. |
| The certificate an MSO names for its list (`RP_PP_SM_Revocation_031`) | 2024/2979 Article 8; Annex II point (6) EAA-6.2.10.1-06, -06.1, -06.1.1 | The `certificate` element, and that the Relying Party Instance uses it as trust anchor. |
| The identifier list | 2024/2979 Article 8; Annex II point (6) EAA-6.2.10.1-01.1, -05, -06.2.1, -08, -09, -10.1 | -09: type `application/identifierlist+cwt`, claim 65530; -10.1: an MSO whose identifier is in the list is revoked. |
| Both mechanisms for an mdoc (`RP_WS_SM_Revocation_011`) | 2024/2979 Article 8; Annex II point (6) EAA-6.2.10.1-02, -05.1 | -05.1: a Relying Party that needs to verify the revocation status "shall support both the attestation status list mechanism and the attestation revocation list mechanism". |
| A credential without a status reference (`RP_WS_SM_Revocation_007`, `_008_UF`) | 2024/2979 Article 8; Annex II point (3) EAA-4.2.13-03, for an mdoc also point (6) EAA-6.2.10.1-02.1 | Revocation is not required for a validity period of 24 hours or less. |

Not cited, because no provision of the two regulations states it: the trust lists (`RP_Inf`, which cite ETSI TS 119 602 and 119 612; Implementing Regulation (EU) 2024/2980 is not in the FCAF reference table), `transaction_data` in OpenID4VP (Annex II to 2024/2982 speaks of transactional data only for an mdoc request, in point (10); the test cases cite the generic item of the request or the response) and the PID attributes (Implementing Regulation (EU) 2024/2977, which only the test book item `RP_TB_002` cites, without an article; the test book is not rendered). The items are defined once, in `packages/core/src/regulation.ts`.

What reading the annexes showed, without a change to a test case here:

- Annex II to 2024/2979, points (2) and (6) (EAA-4.2.11.1-06, EAA-6.2.10.1-03, -03.1, -12.1): the status of a PID, QEAA or PuB-EAA is revoked or not revoked, an mdoc status list uses the values valid and invalid only, and its `bits` is 1. The test cases that present a suspended or application-specific status value for a PID therefore present what a conformant PID Provider does not publish; what the Relying Party does with it stays as the catalogue has it.
- ETSI TS 119 472-1, EAA-5.2.7.1-01 and -03, require `nbf` and `exp` in an SD-JWT VC EAA. `RP_WS_SM_Validity` records (`INFO`) how a Relying Party handles an SD-JWT VC without `exp`, because no text requires the Relying Party to refuse it; the requirement is on the Provider.
- OIDFVP-HAIP-COMMON-REQ-RO-14 (clause 6.3.2.2, unchanged by the annex): the `verifier_info` element with the registration certificate "shall not contain the credential_ids member". No request-side check tests this yet; `RP_WS_SM_RpIntegrity_012` checks the syntax of `credential_ids` where an entry carries it, accepts it on the entry with the registration certificate too, and therefore does not cite RO-14. Whether that test case should fail such an entry needs a decision.

### Why the existing suites are not enough

- **FCAF** (conformance.eudi.dev) tests only the Wallet Solution. Its `WS_RP` class is the wallet's interface towards an RP: the RP is the test tool there, not the SUT. Its methodology names Relying Parties as a future SUT and reserves the classes `RP_WS`, `RP_PP`, `RP_AP` and `RP_Inf`.
- **OIDF verifier suite** (`vp1finalverifier`) has a happy flow, 11 negative modules (invalid credential signature; KB-JWT aud, nonce, signature, iat in past, iat in future; invalid sd_hash; invalid mdoc SessionTranscript; revoked via status list; revoked via identifier list; wrong vct) and 4 further positive modules (credential without status, minimal `cnf` JWK, request_uri fetched twice, request_uri_method post). It has nothing on credential validity periods, status list token validity, trust anchor categories, trust list handling, response encryption, session binding after the redirect, combined presentations, registration certificates or robustness.

## 1. Scope

In scope: everything the RP does in a presentation transaction and the infrastructure interactions that decide the outcome.

- Building and authenticating the request (access certificate, registration certificate, nonce, encryption key, DCQL).
- Receiving, decrypting and validating the response: issuer signature, trust anchor and its category, certificate path, validity period, revocation status, device binding, session binding, query satisfaction, combined presentations.
- Retrieving and validating status lists (Token Status List, ISO identifier list).
- Retrieving and validating trust lists (LoTE per ETSI TS 119 602, Trusted Lists per ETSI TS 119 612).
- Remote flows via redirects and via the W3C Digital Credentials API, and proximity (ISO/IEC 18013-5) where the RP supports it.

Out of scope for now: PID Providers and Attestation Providers as SUT (issuance), Wallet Units, pseudonyms (Topic 11), document signing (Topic 16), payments (Topic 20), Wallet-to-Wallet (Topic 30), non-functional testing (load, penetration). Requirements on RP registration processes (Topic 27) are only tested where they show up in the protocol.

Document signing and payments stay out of scope as use cases: no test case knows a transaction data type of either. The mechanism they use, the `transaction_data` request parameter of OpenID4VP 1.0 and the hashes it returns in the KB-JWT, is in scope since 2026-12-18 as a feature the RP declares (ICS-26): the test cases check the syntax of what the RP sends and that it refuses a presentation that is not bound to it, for whatever type the RP uses (§8.10).

## 2. Structure and conventions

### 2.1 Test classes

| Class | Interface | Contents |
| --- | --- | --- |
| `RP_WS` | RP ↔ Wallet Solution | Request structure and authentication, flow handling, response processing and every validation of the presented credential. |
| `RP_PP` | RP ↔ PID Provider | Retrieval and validation of PID status lists and identifier lists. |
| `RP_AP` | RP ↔ Attestation Provider | Same objectives as `RP_PP` for QEAA, PuB-EAA and non-qualified EAA. Defined once in `RP_PP`; every `RP_PP_*` objective applies to `RP_AP` with the same number and the category variant `Q`, `PB` or `E`. Since 2026-12-18 also 36 credential-level objectives of `RP_WS`, with their area and number and the category variant (§8.8, §8.11). |
| `RP_Inf` | RP ↔ Trust infrastructure | LoTE and Trusted List retrieval, signature, freshness, type and category handling. |
| `RP_TB` | Test book | RP-internal requirements without a standard interface: data minimisation, retention, documented policies. |

Layers and areas follow the FCAF: `MS` message structure, `IA` interaction, `SM` security mechanisms, `DM` data model, `UC` use cases, `SH` shared (robustness). Two areas are new because the RP is the party that checks them: `SM_Validity` and `SM_Revocation`.

### 2.2 Identifiers

`<Class>_<Layer>_<Area>_<nnn>[<variant letter>][_UF]`, for example `RP_WS_SM_Validity_001_UF`. Same convention as the FCAF. Omitted test groups and units leave no empty subdivision, so there is a single underscore before the number; the FCAF lint flags a double underscore (FC013) and most FCAF test case titles already use the single form. `_UF` marks an unhappy flow. Variant letters (`a`, `b`, …) are assigned when an objective is expanded into test cases per variant, and come before `_UF`.

### 2.3 Variant codes

| Code | Meaning |
| --- | --- |
| `SD` | Credential in SD-JWT VC format (`dc+sd-jwt`) |
| `MD` | Credential in mdoc format (`mso_mdoc`) |
| `RD` | OpenID4VP via redirects, response mode `direct_post.jwt` |
| `DC` | OpenID4VP via the W3C Digital Credentials API, response mode `dc_api.jwt` |
| `DCI` | ISO/IEC 18013-7 Annex C over the Digital Credentials API |
| `PX` | ISO/IEC 18013-5 proximity (device retrieval) |
| `PID`, `Q`, `PB`, `E` | Credential category: PID, QEAA, PuB-EAA, non-qualified EAA. Default `PID` when not listed. |

### 2.4 Relevancy

FCAF labels, abbreviated in the `Rel` column: first letter origin (`G` EUDI_generic, `S` EUDI_specific, `A` EUDI_agnostic), second letter scope (`R` EUDI_required, `O` EUDI_optional, `U` EUDI_undefined). `S/R` means EUDI_specific | EUDI_required. The FCAF knows five relevancy values and `S/U` is not one of them, so a rendered test case with `S/U` in its row (`SM_Validity_020`) is `EUDI_specific | EUDI_optional`.

### 2.5 Expected result codes

| Code | Pass criterion |
| --- | --- |
| `ACC` | The RP reports the transaction as successfully verified and releases exactly the requested attributes with the issued values. |
| `REJ` | The RP reports the transaction as failed. No attribute value from the rejected presentation is released to the relying service as verified. No HTTP 5xx, no crash. Rejecting at the `response_uri` (4xx) and rejecting later (200, then failure result) are both acceptable: OpenID4VP 1.0 does not define when verification happens. |
| `NOFETCH` | The RP sends no request to the status provider during the transaction. |
| `POLICY` | The outcome follows the policy the RP declared in its ICS, and the RP signals the condition (for example "status unknown", "trust list stale") towards the relying service. |
| `NOSTAT` | No reliable revocation status. For a PID: `REJ`. For QEAA, PuB-EAA and non-qualified EAA: `POLICY` per ICS-06, and an accepted result carries "status unknown". |
| `NOREL` | The named data is neither released to the relying service nor retained. |
| `CONF` | The captured message conforms to the stated rule (request-side tests). |
| `INFO` | Behaviour is recorded in the report; no verdict. |
| `KEY_FETCH` | Whether the RP sends a request to the URL of a remote key reference (`jku`, `x5u`, a URL in `kid`) that the stimulus offers is recorded in the report; no verdict (§8.6). |
| `NO_SUCCESS` | After a wallet error response the RP does not report the transaction as verified and releases nothing; no HTTP 5xx. Whether the transaction ends as failed or stays open is not judged (§8.9). |

## 3. Test environment

The FCAF assumes a controlled environment with its own trust infrastructure. The RP tests need the same, plus a wallet that can produce deliberately wrong responses.

### 3.1 Test roles

| Role | Function |
| --- | --- |
| Conformance Wallet (CW) | Receives the RP's request, checks it, and produces a response that is valid except for the one mutation the test defines. Can skip the redirect, replay, re-encrypt and splice responses. |
| Test Trust Infrastructure (TTI) | Publishes LoTEs and Trusted Lists sealed by a test scheme operator key, and can publish modified versions (removed entry, withdrawn service, bad or missing signature, content changed after signing, stale `NextUpdate`, rollback) of `TL-PID`, `TL-PUB`, `TL-QEAA` and the LOTL, and make the endpoint of a list fail (no answer, HTTP error, content that is no list). Logs every request. |
| Test Status Provider (TSP) | Serves status list tokens and identifier lists with controllable content, signature, headers, status codes and latency. Logs every request. |
| Test Issuers | Issue the test credentials, including mutated ones. |
| Tester | Starts transactions at the RP and reads the RP's verdict. |

### 3.2 Trust configuration defined by the suite

The suite defines every root of trust, so there is exactly one correct answer for each test. The RP is configured with the suite's scheme operator certificates only (the test counterpart of the OJEU publication in TLPub_07), never with production anchors, and derives everything else from the lists the suite publishes. Where other specifications allow looser choices (Token Status List §11.3, ISO/IEC 18013-5 second edition §12.3.6.2), the suite's configuration decides.

| Purpose | Root of trust published by the suite |
| --- | --- |
| Trust lists themselves | Scheme operator certificate(s) configured out of band. LOTL pointer certificates for national Trusted Lists. |
| Signing a PID | Anchors under the PID/Issuance service of an entity in `TL-PID`. |
| Signing a QEAA | Anchors of a granted qualified EAA service in a Trusted List reached via `TL-QEAA`. |
| Signing a PuB-EAA | Anchors under the issuance service of an entity in `TL-PUB`. |
| Signing a non-qualified EAA | `TA-EAA`, as its rulebook defines. |
| Signing a status list or identifier list | Anchors under the revocation service of **the same entity** whose issuance anchor validated the credential, in the same list. An issuer that signs status lists with its issuance key lists that CA under both services. |
| Signing a request (access certificate) | Anchors in `TL-AC`. |
| Signing a registration certificate | Anchors in `TL-RC`. |

A signer is trusted for a purpose only if its chain ends in an anchor the suite publishes for that purpose and, where the row says so, for that entity. A valid chain to an anchor published for another purpose, another entity or another list is untrusted.

Logical description of the lists; testers supply concrete keys and lists:

| ID | Content |
| --- | --- |
| `TL-PID` | PID Provider LoTE (`LoTEType` EUPIDProvidersList). Entries: `PP-A` with separate CAs for PID/Issuance and PID/Revocation, granted. `PP-B` lists its issuance CA under both services (status lists signed with the issuance key), granted. `PP-W` withdrawn. |
| `TL-QEAA` | Test LOTL pointing to a test national Trusted List (ETSI TS 119 612) with QTSP `QP-A`, qualified EAA service granted, and `QP-N` with a non-qualified service. |
| `TL-PUB` | PuB-EAA Provider LoTE with `PB-A`. |
| `TA-EAA` | Rulebook-defined anchor for non-qualified EAA Provider `EP-A`. |
| `TL-WP` | Wallet Provider LoTE (used only as the wrong category). |
| `TL-AC` | Access Certificate Authority LoTE; contains `AC-A`, which issued the RP's access certificates. |
| `TL-RC` | Provider of registration certificates LoTE; contains `RC-A`, which issued the RP's registration certificates. |
| `CA-X` | Self-signed CA on no list. |

### 3.3 Default credentials

| ID | Content |
| --- | --- |
| `CRED-PID` | PID per the PID rulebook in both encodings, issued by `PP-A`, device-bound, technical validity > 24 h, status reference into `SL-PP-A` (SD) or an MSO status element (MD). |
| `CRED-PID-SHORT` | Same as `CRED-PID` with validity < 24 h and no status reference. |
| `CRED-Q`, `CRED-PB`, `CRED-E` | FCAF `default_credential_A` (attributes `attribute_A`, `attribute_B`, `attribute_C`) issued by `QP-A`, `PB-A` and `EP-A`, device-bound, with status reference. |
| `SL-PP-A` | Status list for `PP-A`, as JWT (`statuslist+jwt`) and CWT, served by the TSP. |
| `IL-PP-A` | Identifier list (ISO/IEC 18013-5 second edition) for `PP-A`, served by the TSP. |

### 3.4 Default RP configuration (`default_configuration_RP_1`)

- The RP is registered for service `S1` with an access certificate (WRPAC) from `AC-A` and a registration certificate (WRPRC) from `RC-A`. The WRPRC lists the PID attributes `family_name`, `given_name`, `birth_date` / `birthdate` and the EAA attributes `attribute_A` to `attribute_C`.
- The RP trusts only the test lists from §3.2 and has refreshed them before the test.
- The RP has a test trigger to start a transaction for a given query.
- The status list cache is empty at the start of each test unless the test says otherwise.
- The RP clock is synchronised. The suite caps the clock tolerance `T_skew` and the KB-JWT / DeviceAuth freshness window `T_kb` at 5 minutes each; the RP may declare tighter values. Time mutations use the declared value plus one hour, so they never sit on the boundary by accident. The test cases on the boundary itself (§8.7) use half of `T_skew` for a value inside the tolerance and `T_skew` plus the boundary margin `M` for one just outside it, where `M` is the greater of `T_skew` and 60 seconds.

### 3.5 How the verdict is observed

This is the hardest part of RP testing. Decision (§8): the RP must expose its verification result machine-readably (API or webhook) for conformance testing. Observation points:

- `OBS-HTTP`: status code and body the RP returns at its `response_uri`.
- `OBS-RESULT`: the verification result the RP hands to the relying service (API, webhook, UI). This is authoritative. The RP declares in its ICS how a tester reads it.
- `OBS-NET`: requests the RP sends to the TSP and TTI.
- `OBS-REQ`: the request the CW receives.

A 4xx at `OBS-HTTP` is sufficient for `REJ`. A 200 is not a failure in itself, because OpenID4VP lets the RP defer verification; `OBS-RESULT` then decides. An RP that cannot offer a machine-readable `OBS-RESULT` may be tested manually with screenshots of its result; such runs end in REVIEW, never in PASS, as in the OIDF suite.

### 3.6 Generic scenarios

Each test names one scenario and the mutation it applies.

- `SCN-Q` request side: trigger a transaction, capture the request (and request object) at the CW, check it.
- `SCN-R` response side: trigger, CW validates the request, CW builds a response valid in every respect except mutation M, sends it, follows `redirect_uri` if returned, tester reads `OBS-RESULT`.
- `SCN-S` status: as `SCN-R` with a valid presentation, the mutation is applied to what the TSP serves.
- `SCN-T` trust list: the TTI publishes the mutated list, the RP refreshes (trigger or wait `T_refresh`), then `SCN-R` with a credential whose acceptance depends on that list.
- `SCN-F` flow: as `SCN-R` with a valid presentation, the mutation is in the CW's flow behaviour (redirect, response code, replay, timing).

Rule for every `_UF` test: its positive control (same scenario, no mutation) must pass in the same environment first. If it does not, the verdict is INCONCLUSIVE, not PASS. This keeps a broken harness from producing false passes. The control is the positive test of the same feature and credential category: `IA_MainInteraction_001` for a PID, `_002` to `_004` for a QEAA, PuB-EAA or non-qualified EAA, and where the test depends on a further feature, the positive test of that feature (`SM_Revocation_010` and `RP_PP_SM_Revocation_032` for an identifier list, `RP_Inf_SM_TrustMechanisms_001` and `_008` for a new version of `TL-PID` and `TL-QEAA`, `UC_Presentation_001`, `_006` and `_010` for combined presentations, credential sets and attribute-based binding). Where no positive test of the feature exists, the test's first step is the positive case (`SM_TrustMechanisms_016_UF`, `DM_CredentialMetadata_002_UF`, `SM_IssuerIntegrity_032_UF` to `_034_UF`, `_044_UF` to `_046_UF`, `_048_UF`). An RP that refuses the whole category or feature therefore ends INCONCLUSIVE or FAIL, not PASS (§8.5).

Verdicts: PASS, FAIL, INCONCLUSIVE, REVIEW (manual observation only), NOT APPLICABLE (profile not supported per ICS).

## 4. Implementation Conformance Statement (ICS) for RPs

The RP fills these in; profiles in the catalogue refer to them.

| ICS | Question | Profile |
| --- | --- | --- |
| ICS-01 | Credential formats requested: SD-JWT VC, mdoc | `P-SD`, `P-MD` |
| ICS-02 | Remote transports: redirects same-device, redirects cross-device, DC API (OpenID4VP), DC API (18013-7 Annex C) | `P-RD`, `P-DC`, `P-DCI` |
| ICS-03 | Proximity supported (ProxId_01a) | `P-PX` |
| ICS-04 | Categories requested: PID, QEAA, PuB-EAA, non-qualified EAA (which rulebooks) | `P-Q`, `P-PB`, `P-E` |
| ICS-05 | Revocation checking per category and format (VCR_13). If not: reference to the risk analysis | `P-REV` |
| ICS-06 | Policy for QEAA, PuB-EAA and non-qualified EAA when no reliable status information is available (VCR_14): reject, or accept and flag "status unknown". PIDs are always rejected. | used by `NOSTAT` |
| ICS-07 | Status list caching, maximum age, honours `ttl` (VCR_15) | `P-CACHE` |
| ICS-08 | Device binding verified per category (OIA_17) | `P-DB` |
| ICS-09 | `T_skew` and `T_kb` (each at most 5 minutes), transaction lifetime `T_tx` | |
| ICS-10 | How `OBS-RESULT` is read: API or webhook (required for automated runs); UI only for manual runs | |
| ICS-11 | Trust list refresh interval `T_refresh` and grace period `G` after a list's `NextUpdate`; whether the last valid version stays in use after a version whose seal or signature fails, or that cannot be retrieved or read (RP.T.4, §8.3, §8.8) | used by `POLICY` |
| ICS-12 | Combined presentation binding: presentation-based, attribute-based, cryptographic | `P-COMB` |
| ICS-13 | Role: plain RP, intermediary, intermediated RP (Topic 52) | `P-INT` |
| ICS-14 | Several services with separate access and registration certificates | `P-MS` |
| ICS-15 | Uses `trusted_authorities` in DCQL | `P-TA` |
| ICS-16 | Optional checks: issuer registration (`providesAttestations`), CRL/OCSP of issuer certificates | |
| ICS-17 | Maximum accepted response size and decompressed status list size | |
| ICS-18 | Sets `request_uri_method=post` and answers a POST with `wallet_nonce` | `P-POST` |
| ICS-19 | The RP's own front end redeems the response code of a same-device redirect (an RP that is only a back end leaves this to the relying service) | `P-FE` |
| ICS-20 | The RP rejects a credential in SD-JWT VC format whose signing certificate does not name its `iss`: a `uniformResourceIdentifier` SAN equal to `iss`, or, when the certificate has no URI SAN, a `dNSName` SAN equal to the host of `iss`, in ASCII and lower case and with the port only when it is not the default port of the scheme, as a URL parser gives it. A credential without `iss` is not checked (RP.P.13; SD-JWT VC §2.5) | used by `POLICY` |
| ICS-21 | The RP rejects a credential in mdoc format whose IssuerAuth declares `ES384` (-35) over a P-256 document signer key (RP.P.14; RFC 9053 §2.1, RFC 9864 §2.1) | used by `POLICY` |
| ICS-22 | The RP accepts credentials whose digests are computed with SHA-384 or SHA-512: SD-JWT VC `_sd_alg` `sha-384`, `sha-512` with the matching `sd_hash`; MSO `digestAlgorithm` `SHA-384`, `SHA-512` (RP.P.15; HAIP 8 requires SHA-256 only) | selects `SM_IssuerIntegrity_054`, `_062` |
| ICS-23 | The RP accepts an mdoc whose IssuerAuth or device signature declares COSE -9 (`ESP256`) (RP.P.16; HAIP 7: "-7 or -9, as applicable") | selects `SM_IssuerIntegrity_064`, `SM_DeviceBinding_025` |
| ICS-24 | The RP sets `multiple` to `true` in a credential query (RP.P.17; OID4VP §6.1) | selects `UC_Presentation_014`, `MS_CredentialFormats_007` |
| ICS-25 | The RP uses `claim_sets` in its credential queries (RP.P.18; OID4VP §6.4.1) | selects `DM_CredentialMetadata_005`, `_006_UF`, `MS_CredentialFormats_006` |
| ICS-26 | The RP sends `transaction_data` of a type that returns its hashes in the KB-JWT of an SD-JWT VC (RP.P.19; OID4VP §5.1, §8.4, B.3.3.1) | selects `MS_ProtocolMessages_008`, `SM_SessionBinding_020`, `_021_UF`, `_022_UF` |
| ICS-27 | The RP encrypts the request object for a wallet that posts an encryption key in `wallet_metadata` to `request_uri` (RP.P.20; OID4VP §5.10; requires ICS-18) | selects `IA_ProtocolFlow_021` |
| ICS-28 | The RP applies its clock tolerance also to time values that are not claims of a JWT: the `validityInfo` of an MSO, the expiration time of a Status List Token in CWT format and of an identifier list (RP.P.21; ISO/IEC 18013-5 and Token Status List name no tolerance; requires a tolerance greater than zero, RP.P.5) | selects `SM_Validity_028`, `_030`, `RP_PP_SM_Revocation_033` (CWT), `_041` (§8.12) |
| ICS-29 | The RP uses `null` in a claims path of a DCQL query (RP.P.22; OID4VP §7.1.1) | selects `DM_IdentifyingData_015`, `_017_UF` (§8.12) |

## 5. Catalogue

Columns: **Objective** says what is verified. **Stimulus** is the mutation or input on top of the named scenario. **Expected** uses the codes from §2.5. **Var** lists the variants (cross product unless noted). **Rel** is the FCAF relevancy.

### 5.1 Class RP_WS: RP ↔ Wallet Solution

#### 5.1.1 Layer MS: message structure (requests the RP produces, `SCN-Q`)

##### RP_WS_MS_ProtocolMessages

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_MS_ProtocolMessages_001` | Authorization Request is passed by reference: the invocation carries only `client_id` and `request_uri` (optionally `request_uri_method`, whose value is `get` or `post`, §8.10), no unsigned request parameters, and the `request_uri` is an https URL. | Capture invocation URL | CONF | HAIP 5.1; RFC 9101 §5.2 ("MUST be an "https" URI"); OID4VP §5, §5.1 | RD | G/R |
| `RP_WS_MS_ProtocolMessages_002` | Request Object payload: `response_type=vp_token`, `response_mode=direct_post.jwt`, https `response_uri`, no `redirect_uri`, `client_id` equal to the outer one, `nonce`, `dcql_query`, `aud` per OID4VP §5.8. | Capture request object | CONF | HAIP 5, 5.1; OID4VP §5.2, §5.8, §8.2, §8.3.1 | RD | G/R |
| `RP_WS_MS_ProtocolMessages_003` | `nonce` is at least 16 random bytes, base64url, and fresh per request. | 20 consecutive requests | CONF, no repeats | OID4VP §5.2, §13.3 | RD, DC | G/R |
| `RP_WS_MS_ProtocolMessages_004` | `state`, if used, is fresh and unguessable (≥ 128 bit); a request that asks for a credential without holder binding carries one (§8.10). | 20 requests | CONF | OID4VP §5.3, §13.3, §14.3.2 | RD | G/O |
| `RP_WS_MS_ProtocolMessages_005` | DC API request uses protocol `openid4vp-v1-signed` or `openid4vp-v1-multisigned`, `response_type=vp_token`, `response_mode=dc_api.jwt`, `expected_origins` present; in a multi-signed request `client_id` and `verifier_info` are in the protected headers only and every other parameter in the payload only (§8.10); a `response_uri` is recorded (INFO, §8.3). | Capture DC API request | CONF | OID4VP A.2 (additional parameters MAY be used, the Wallet MUST ignore unrecognized ones), A.3.2, A.3.2.2; HAIP 5, 5.2; OIA_08, OIA_08a | DC | G/R |
| `RP_WS_MS_ProtocolMessages_006` | 18013-7 Annex C request: DeviceRequest with ReaderAuth and registration certificate, EncryptionInfo with a fresh recipient key. *Not executable: the harness has no ISO/IEC 18013-7 Annex C flow.* | Capture request | CONF | OIA_08b; ISO/IEC 18013-7 Annex C; ETSI TS 119 472-2 | DCI | S/R |
| `RP_WS_MS_ProtocolMessages_007` | The request object carries no `request` or `request_uri` member, and no `scope` that represents a DCQL query besides `dcql_query` (a `scope` with another value is reported, not judged: §8.12). | Capture request object | CONF | RFC 9101 §4; OID4VP §5.1, §8.5 | RD, DC | G/R |
| `RP_WS_MS_ProtocolMessages_008` | `transaction_data` is a non-empty array of base64url-encoded JSON objects, each with a `type` and `credential_ids` that name credential queries of the request; `transaction_data_hashes_alg`, if present, a non-empty array of strings. | Capture the request for the query with transaction data | CONF | OID4VP §5.1, §8.4, B.3.3.1; ICS-26 | SD × RD, DC | G/O |

##### RP_WS_MS_Metadata

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_MS_Metadata_001` | `client_metadata.jwks` holds the response encryption key: EC P-256, `alg` ECDH-ES, `kid`, no private key members. | Capture request object | CONF | HAIP 5; OID4VP §8.3, §11.1 | RD, DC | G/R |
| `RP_WS_MS_Metadata_002` | `encrypted_response_enc_values_supported` lists both `A128GCM` and `A256GCM`. | Capture | CONF | HAIP 5 | RD, DC | G/R |
| `RP_WS_MS_Metadata_003` | The encryption key is ephemeral: a different key for every request. | 20 requests | CONF, all keys distinct | HAIP 5; OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_MS_Metadata_004` | `vp_formats_supported` matches the requested formats and lists only ECCG-approved algorithms. | Capture | CONF | OID4VP §11.1, B.2.2, B.3.4; OIA_03 | SD, MD | S/R |
| `RP_WS_MS_Metadata_005` | `client_metadata` is present and a JSON object, not the string of its serialisation; Verifier metadata outside it is recorded. | Capture | CONF | OID4VP §5.1, §11.1 | RD, DC | G/R |

##### RP_WS_MS_CredentialFormats

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_MS_CredentialFormats_001` | DCQL query is valid: unique ids, a `meta` object, format `dc+sd-jwt` with `meta.vct_values` (non-empty strings) or `mso_mdoc` with `meta.doctype_value`, booleans where the specification has booleans, no empty `claims`, `values` or `trusted_authorities`, valid claims path pointers without negative integers, no claim named twice (§8.10). | Capture | CONF | OID4VP §6, §6.1, §6.1.1, §6.3, §7, B.2.3, B.3.5; HAIP 5.3.1, 5.3.2 | SD, MD | G/R |
| `RP_WS_MS_CredentialFormats_002` | Requested attributes are a subset of the attributes registered in the included registration certificate. | Compare DCQL with WRPRC | CONF | RPRC_19, RPRC_21; ETSI TS 119 475 | SD, MD | S/R |
| `RP_WS_MS_CredentialFormats_003` | `trusted_authorities`, if used, is of type `aki` and carries the key identifiers of anchors from the matching list. | Capture | CONF | HAIP 5; OID4VP §6.1.1.1 | SD, MD; `P-TA` | G/O |
| `RP_WS_MS_CredentialFormats_004` | PIDs are requested with holder binding (`require_cryptographic_holder_binding` not `false`). | Capture | CONF | OID4VP §6.1; ARF §6.6.3.8; OIA_17 | SD, MD | S/O |
| `RP_WS_MS_CredentialFormats_005` | `credential_sets` is valid: non-empty, each with non-empty `options` of non-empty arrays that name credential query ids, `required` a boolean. | Capture the request for `default_query_pid_or_eaa` | CONF | OID4VP §6, §6.2 | SD, MD; `P-E`, `P-PB` | G/R |
| `RP_WS_MS_CredentialFormats_006` | `claim_sets` is valid: non-empty, its options name claim ids of the same credential query, and every claim of that query has a valid, unique `id`. | Capture the request for the query with `claim_sets` | CONF | OID4VP §6.1, §6.3, §6.4.1; ICS-25 | SD, MD | G/O |
| `RP_WS_MS_CredentialFormats_007` | `multiple` is the boolean `true`. | Capture the request for the query with `multiple` | CONF | OID4VP §6.1; ICS-24 | SD, MD | G/O |

#### 5.1.2 Layer IA: interaction

##### RP_WS_IA_Engagement

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_IA_Engagement_001` | Same-device invocation uses `haip-vp://`, `eu-eaap://`, `openid4vp://` or a claimed https URL. *Changed: no ICS item declares the scheme, so the test accepts any of the four; `eu-eaap://` added (§8.5).* | Capture | CONF | HAIP 5.1; OID4VP §9; CIR 2024/2982 amended Annex II OIDFVP-HAIP-REDIRECTS-03; ETSI TS 119 472-2 §6.4.1 | RD | G/R |
| `RP_WS_IA_Engagement_002` | Cross-device QR code encodes the same authorization request as same-device. *Not executable: the adapter hands the harness one invocation URI per transaction, and the QR code exists only in the Relying Party's user interface.* | Decode QR | CONF | OID4VP §5.7; OIA_08c | RD | G/O |
| `RP_WS_IA_Engagement_003` | DC API invocation calls the Digital Credentials API with the OpenID4VP protocol identifier. | Capture in browser | CONF | HAIP 5.2; OID4VP A.1 | DC | G/R |

##### RP_WS_IA_ProtocolFlow

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_IA_ProtocolFlow_001` | `request_uri` returns the Request Object with `Content-Type: application/oauth-authz-req+jwt`. | GET `request_uri` | CONF | RFC 9101 §5.2; OID4VP §5.10.1 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_002` | `request_uri` can be fetched more than once. | Second GET | CONF (OIDF `request-uri-fetched-twice`) | OID4VP §5 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_003` | `request_uri_method=post` is handled: `wallet_nonce` echoed in the signed request object. *Changed: applies when the RP sets `request_uri_method=post` (ICS-18).* | POST with `wallet_metadata`, `wallet_nonce` | CONF (OIDF `request-uri-method-post`) | OID4VP §5.10 | RD; `P-POST` | G/O |
| `RP_WS_IA_ProtocolFlow_004_UF` | `request_uri` of an unknown or completed transaction does not return a request object. *Changed: the expired transaction is left to `_011_UF`, which waits out `T_tx` once; the unknown `request_uri` is that of a completed transaction with every part in which two transactions' `request_uri`s differ replaced.* | GET `request_uri` of a completed and of an unknown transaction | 4xx, no request object | OID4VP §5.10, §14.1 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_005` | Same-device: `response_uri` answers 200 `application/json` with a `redirect_uri` containing a fresh response code (≥ 128 bit). | `SCN-R`, no mutation | CONF | OID4VP §8.2, §14.2; HAIP 5.1 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_006_UF` | Same-device: the RP does not complete the transaction when the wallet does not follow the redirect back. *Changed: observed at the RP's front end (ICS-19), since the back end's result (`OBS-RESULT`) is complete once the response is verified; then the redirect is followed, which must release the result.* | `SCN-F`: response posted, redirect not followed; front end asked in the user agent that started the transaction | No attributes released to the front end | HAIP 5.1 | RD; `P-FE` | G/R |
| `RP_WS_IA_ProtocolFlow_007_UF` | Same-device: the RP rejects a redirect back that arrives in a different user session. *Changed: observed at the RP's front end (ICS-19).* | `SCN-F`: redirect followed in a fresh browser profile | No attributes released to the front end | HAIP 5.1; OID4VP §14.2 | RD; `P-FE` | G/R |
| `RP_WS_IA_ProtocolFlow_008_UF` | A response code can be redeemed once only. *Changed: observed at the RP's front end (ICS-19).* | `SCN-F`: redeem the response code twice | Second redemption releases no attributes | OID4VP §14.2 | RD; `P-FE` | G/R |
| `RP_WS_IA_ProtocolFlow_009_UF` | A forged response code yields no result. *Changed: observed at the RP's front end (ICS-19).* | `SCN-F`: random response code | No attributes released to the front end | OID4VP §14.2 | RD; `P-FE` | G/R |
| `RP_WS_IA_ProtocolFlow_010` | A wallet error response (`access_denied`, `invalid_request`), unencrypted as permitted, ends the transaction as failed and gets 200 `application/json`. | Error response | CONF, transaction failed | OID4VP §8.2, §8.3.1, §8.5 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_011_UF` | A response arriving after the transaction lifetime is rejected. | `SCN-F`: send after `T_tx` | REJ | OID4VP §14.1; ICS-09 | RD, DC | G/R |
| `RP_WS_IA_ProtocolFlow_012_UF` | A second response for a completed transaction is rejected and does not change the first result. | `SCN-F`: resend the identical response | REJ, first result unchanged | OID4VP §14.1, §14.3.2 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_013_UF` | A response with an unknown or missing `state` (when the RP sent one) is rejected. | `SCN-F` | REJ | OID4VP §14.3.2 | RD | G/O |
| `RP_WS_IA_ProtocolFlow_014` | DC API error object ends the transaction as failed. *Changed: the cancelled request is dropped; a rejected `navigator.credentials.get` reaches only the RP's page, and neither OID4VP nor HAIP defines what the page reports to its back end.* | `{"error":"access_denied"}` | REJ | OID4VP A.4 | DC | G/R |
| `RP_WS_IA_ProtocolFlow_015` | Each further error code of a wallet error response ends the transaction as failed and gets 200 `application/json`. | Error responses with `invalid_scope`, `invalid_client`, `vp_formats_not_supported`, `invalid_request_uri_method`, `invalid_transaction_data`, `wallet_unavailable` | CONF, transaction failed | OID4VP §8.2, §8.5; RFC 6749 §4.1.2.1 | RD | G/R |
| `RP_WS_IA_ProtocolFlow_016_UF` | An error response with an error code no specification defines is not reported as a verified transaction. | A valid presentation first (ACC, §8.12); then: Error response with `rp_conformance_unknown_error` | NO_SUCCESS (§8.9) | OID4VP §8.5; RFC 6749 §4.1.2.1 | RD | G/O |
| `RP_WS_IA_ProtocolFlow_017_UF` | An error response with another `state` than that of the request, or none, is not reported as a verified transaction. | A valid presentation first (ACC, §8.12); then: `access_denied` with a random `state`; without `state` | NO_SUCCESS (§8.9) | RFC 6749 §4.1.2.1, §10.12; OID4VP §8.5 | RD | G/O |
| `RP_WS_IA_ProtocolFlow_018` | DC API: each further error code of the error object ends the transaction as failed. | `{"error": …}` with `invalid_request`, `invalid_scope`, `invalid_client`, `vp_formats_not_supported`, `invalid_transaction_data` | REJ | OID4VP §8.5, A.4 | DC | G/R |
| `RP_WS_IA_ProtocolFlow_019_UF` | DC API: an error object with an error code no specification defines is not reported as a verified transaction. | A valid presentation first (ACC, §8.12); then: `{"error": "rp_conformance_unknown_error"}` | NO_SUCCESS (§8.9) | OID4VP §8.5, A.4 | DC | G/O |
| `RP_WS_IA_ProtocolFlow_020_UF` | How the RP handles a response that carries the `state` of another of its open transactions is recorded. | `SCN-F`: T1 started and left open; the response of T2 carries the `state` of T1 | INFO (§8.12) | OID4VP §5.2, §5.3, §14.3.2 (SHOULD) | RD | G/U |
| `RP_WS_IA_ProtocolFlow_021` | A request object returned to a POST whose `wallet_metadata` carries an encryption key is a JWE to that key, with `alg` and `enc` the wallet names, `cty` `JWT`, and the signed request object inside. | POST with `wallet_nonce` and a `wallet_metadata` with `jwks` (EC P-256, `ECDH-ES`), `request_object_encryption_alg_values_supported`, `request_object_encryption_enc_values_supported` | CONF | OID4VP §5.10, §5.10.1, §10; RFC 9101 §4, §6.1; RFC 7519 §5.2; ICS-18, ICS-27 | RD; `P-POST` | G/O |
| `RP_WS_IA_ProtocolFlow_022` | A POST to `request_uri` with a form parameter and a `wallet_metadata` member the RP does not recognise is answered like one without them. | The POST of `_003` with the parameter `rp_conformance_unknown` and that member in `wallet_metadata` | CONF: a signed request object with the posted `wallet_nonce` | OID4VP §5.10, §10.1; ICS-18 | RD; `P-POST` | G/O |

##### RP_WS_IA_MainInteraction (positive baseline; positive controls for the `_UF` tests)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_IA_MainInteraction_001` | PID presentation is accepted with exactly the requested attributes. | `SCN-R`, `CRED-PID` | ACC (OIDF `happy-flow`) | OIA_03b, OIA_03c, OIA_08, OIA_08a; OID4VP §8.6 | SD, MD × RD, DC; PX | S/R |
| `RP_WS_IA_MainInteraction_002` | QEAA presentation is accepted. | `CRED-Q` | ACC | OIA_13 | SD, MD × RD, DC; `P-Q` | S/R |
| `RP_WS_IA_MainInteraction_003` | PuB-EAA presentation is accepted. | `CRED-PB` | ACC | OIA_14 | SD, MD × RD, DC; `P-PB` | S/R |
| `RP_WS_IA_MainInteraction_004` | Non-qualified EAA presentation is accepted. | `CRED-E` | ACC | OIA_15 | SD, MD × RD, DC; `P-E` | S/R |
| `RP_WS_IA_MainInteraction_005` | Selective disclosure: only requested claims disclosed; undisclosed claims are absent from the result. | `CRED-PID`, request a subset | ACC, no other claims | OIA_07; RFC 9901 §7.1 | SD, MD | G/R |

#### 5.1.3 Layer SM: security mechanisms

##### RP_WS_SM_RpIntegrity (Relying Party authentication, `SCN-Q`)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_RpIntegrity_001` | Request Object is a JWS with `typ` exactly `oauth-authz-req+jwt` (§8.5) and an ECCG-approved `alg`, of which the harness verifies `ES256`, `ES384` and `ES512`; the signature verifies with the leaf in `x5c`, whose key is on the curve of the algorithm. Of a multi-signed request every signature with `x5c` verifies (§8.10). | Capture | CONF | OID4VP §5; HAIP 5, 7; RFC 9101 §10.8; RFC 7518 §3.4; OIA_03 | RD, DC | G/R |
| `RP_WS_SM_RpIntegrity_002` | `client_id` is `x509_hash:` plus the base64url SHA-256 of the DER leaf certificate. | Capture | CONF | HAIP 5; OID4VP §5.9.3; RPA_02 | RD, DC | G/R |
| `RP_WS_SM_RpIntegrity_003` | `x5c` holds leaf and intermediates, no trust anchor, leaf not self-signed, and validates to an anchor in `TL-AC`. | Capture | CONF | HAIP 5; RPA_02, RPA_04; Reg_10b | RD, DC | S/R |
| `RP_WS_SM_RpIntegrity_004` | The access certificate is valid at the time of the request and carries the entity identifier, service identifier and service trade name. | Capture | CONF | RPA_02; Reg_32, Reg_33, Reg_34; ETSI TS 119 411-8 | RD, DC, PX | S/R |
| `RP_WS_SM_RpIntegrity_005` | `verifier_info` carries exactly one registration certificate by value, valid and issued by `RC-A`, whose entity and service identifiers equal those of the access certificate. | Capture | CONF | RPRC_07a, RPRC_10, RPRC_19, RPRC_20; ETSI TS 119 475; ETSI TS 119 472-2 | RD, DC, PX | S/R |
| `RP_WS_SM_RpIntegrity_006` | The RP never sends an unauthenticated request: no unsigned redirect request, no unsigned DC API request. | Capture all request variants the RP offers | CONF | RPA_01, RPA_03; HAIP 5.1 | RD, DC | S/R |
| `RP_WS_SM_RpIntegrity_007` | DC API signed request: `expected_origins` contains the RP's own origin(s) only. | Capture | CONF | OID4VP A.3.2 | DC | G/R |
| `RP_WS_SM_RpIntegrity_008` | A multi-service RP uses the access and registration certificate of the service the request is for. *Not executable: no ICS item and no second service in the default configuration.* | Trigger for `S1` and `S2` | CONF | RPA_06 note a; RPRC_10; Reg_10a | RD, DC; `P-MS` | S/R |
| `RP_WS_SM_RpIntegrity_009` | An intermediary includes its own access certificate (with the association to the intermediated RP) and the intermediated RP's registration certificate. *Not executable: the harness has no intermediary set-up.* | Capture | CONF | RPI_05, RPI_06; Reg_34a | RD, DC; `P-INT` | S/R |
| `RP_WS_SM_RpIntegrity_010` | Proximity: reader authentication is performed in every session with the access certificate, and the registration certificate is included per the ETSI TS 119 472-2 extension. *Not executable: proximity, which the harness does not cover.* | Capture DeviceRequest | CONF | RPA_03; ProxId_01a; RPRC_19, RPRC_20; ISO/IEC 18013-5 §9.1.4 | PX | S/R |
| `RP_WS_SM_RpIntegrity_011` | Proximity: the RP does not use server retrieval. *Not executable: proximity, which the harness does not cover.* | Capture engagement | CONF | ProxId_02 | PX | S/R |
| `RP_WS_SM_RpIntegrity_012` | `verifier_info` is a non-empty array of objects with `format` and `data`; `credential_ids`, where an entry has it, is a non-empty array that names credential queries of the request. | Capture | CONF | OID4VP §5.1, §5.11; ETSI TS 119 472-2 | RD, DC | G/R |

##### RP_WS_SM_SessionEncryption (response encryption)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_SessionEncryption_001` | Response encrypted with ECDH-ES (P-256) and A128GCM is accepted. | `SCN-R`, enc A128GCM | ACC | HAIP 5; OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_002` | Response encrypted with ECDH-ES (P-256) and A256GCM is accepted. | enc A256GCM | ACC | HAIP 5 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_003_UF` | An unencrypted `vp_token` is rejected when `direct_post.jwt` was requested. | Plain `direct_post` with `vp_token` | REJ | HAIP 5.1; OID4VP §8.3.1 | RD | G/R |
| `RP_WS_SM_SessionEncryption_004_UF` | A response encrypted to a key the RP did not issue is rejected. | Encrypt to attacker key, copy RP `kid` | REJ | OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_005_UF` | A response encrypted to the ephemeral key of another, earlier transaction is rejected. | Encrypt to the key of transaction T1, send in T2 | REJ | HAIP 5; OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_006_UF` | JWE `alg` other than ECDH-ES is rejected. | `ECDH-ES+A256KW`, `RSA-OAEP-256`, `dir` | REJ | HAIP 5; OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_007_UF` | JWE `enc` not listed in the RP metadata is rejected. | `A128CBC-HS256` | REJ | OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_008_UF` | Tampered ciphertext or authentication tag is rejected. | Flip one bit in ciphertext; in tag | REJ | RFC 7516 §5.2 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_009_UF` | An ephemeral public key `epk` not on P-256 or not a valid point is rejected (invalid curve attack). | `epk` off-curve; other curve | REJ | RFC 7518 §4.6; RFC 8725 §3.4 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_010_UF` | A signed-only or `alg: none` response JWT is rejected. | JWS instead of JWE; unsecured JWT | REJ | OID4VP §8.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_011_UF` | DC API: an unencrypted response is rejected. | `dc_api` response with plain `vp_token` | REJ | HAIP 5.2 | DC | G/R |
| `RP_WS_SM_SessionEncryption_012` | Unrecognised parameters in the decrypted payload are ignored. | Extra member `foo` | ACC | OID4VP §8.1 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_013_UF` | A JWE without a required header parameter is rejected. | No `alg`; no `enc`; no `epk`; encrypted as the valid JWE otherwise | REJ | RFC 7516 §4.1.1, §4.1.2; RFC 7518 §4.6.1.1 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_014_UF` | A JWE whose protected header is not a JSON object is rejected. | Header segment: the valid header without its closing brace, as the AAD of the encryption | REJ | RFC 7516 §5.2 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_015_UF` | A JWE whose protected header or IV was changed after encryption, or whose tag is shortened, is rejected. | Member added to the header; one bit of the IV flipped; tag cut to 96 bits | REJ | RFC 7516 §5.2; RFC 7518 §5.3 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_016_UF` | A JWE that marks a header parameter the RP does not understand as critical is rejected. | `crit` names `rp_conformance_ext` | REJ | RFC 7516 §4.1.13; RFC 7515 §4.1.11 | RD, DC | G/R |
| `RP_WS_SM_SessionEncryption_017_UF` | Whether a JWE with another `kid` than that of the RP's encryption key, or none, is accepted is recorded. | Random `kid`; no `kid`; encrypted to the RP's key | INFO (§8.9) | OID4VP §8.3 (binds the wallet); RFC 7516 §4.1.6 | RD, DC | G/O |
| `RP_WS_SM_SessionEncryption_018_UF` | A JWE whose plaintext is compressed is rejected, or decompressed and accepted with the exact attributes. | `zip` `DEF` | REJ, or ACC with the issued values (§8.9) | RFC 7516 §4.1.3; RFC 8725 §3.6 | RD, DC | G/O |

##### RP_WS_SM_SessionBinding (replay and audience)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_SessionBinding_001_UF` | KB-JWT `nonce` different from the request `nonce` is rejected. | Other nonce; `nonce` absent | REJ (OIDF `invalid-kb-jwt-nonce`) | OID4VP §14.1.2, B.3.6; RFC 9901 §7.3 step 5f | SD × RD, DC × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_SessionBinding_002_UF` | KB-JWT `aud` other than the full Client Identifier is rejected. | (a) other verifier's `client_id`; (b) `client_id` without the `x509_hash:` prefix; (c) `aud` absent; (d) `aud` an array holding the full Client Identifier | REJ (OIDF `invalid-kb-jwt-aud` covers a) | OID4VP §14.1.2, §14.8, B.3.6 | SD × RD | G/R |
| `RP_WS_SM_SessionBinding_003_UF` | KB-JWT `iat` older than `T_kb` is rejected. | `iat` = now − `T_kb` − 1 h | REJ (OIDF `kb-jwt-iat-in-past`) | RFC 9901 §7.3 step 5e | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_004_UF` | KB-JWT `iat` in the future beyond `T_skew` is rejected. | `iat` = now + `T_skew` + 1 h | REJ (OIDF `kb-jwt-iat-in-future`) | RFC 9901 §7.3 step 5e | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_005_UF` | A complete, valid presentation from an earlier transaction, re-encrypted for the current one, is rejected. | Replay T1 presentation into T2 | REJ | OID4VP §14.1 | SD, MD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_006_UF` | DC API: KB-JWT `aud` equal to the `client_id` instead of `origin:<origin>` is rejected. | `aud` = `x509_hash:…` | REJ | OID4VP A.4 | SD × DC | G/R |
| `RP_WS_SM_SessionBinding_007_UF` | DC API: KB-JWT `aud` naming another origin is rejected. | `aud` = `origin:https://other.example` | REJ | OID4VP A.4, A.5 | SD × DC | G/R |
| `RP_WS_SM_SessionBinding_008_UF` | mdoc: DeviceAuth over a SessionTranscript with a wrong OpenID4VPHandover element is rejected. | Wrong (a) nonce, (b) client_id, (c) response_uri, (d) jwkThumbprint; (e) `client_id` without its prefix; (f) `jwkThumbprint` `null` where the response is encrypted | REJ (OIDF `invalid-session-transcript` covers one element) | OID4VP B.2.6.1; ISO/IEC 18013-5 §9.1.3 | MD × RD | G/R |
| `RP_WS_SM_SessionBinding_009_UF` | mdoc over DC API: handover with another origin, nonce or encryption key is rejected. | Wrong (a) origin, (b) nonce, (c) jwkThumbprint; (d) the right origin written with an `origin:` prefix | REJ | OID4VP B.2.6.2 | MD × DC | G/R |
| `RP_WS_SM_SessionBinding_010_UF` | Proximity: DeviceAuth computed over the SessionTranscript of another session is rejected. | Transcript with other DeviceEngagement / EReaderKey | REJ | ISO/IEC 18013-5 §9.1.3 | MD × PX | G/R |
| `RP_WS_SM_SessionBinding_011_UF` | mdoc via redirects: DeviceAuth over a SessionTranscript with an `OpenID4VPDCAPIHandover` instead of the `OpenID4VPHandover` is rejected. | Handover of the DC API flow, with the Origin of the `response_uri` | REJ | OID4VP B.2.6.1; ISO/IEC 18013-5 §9.1.3 | MD × RD | G/R |
| `RP_WS_SM_SessionBinding_012_UF` | mdoc over DC API: DeviceAuth over a SessionTranscript with an `OpenID4VPHandover` instead of the `OpenID4VPDCAPIHandover` is rejected. | Handover of the redirect flow, with the Client Identifier and the Origin as `response_uri` | REJ | OID4VP B.2.6.2; ISO/IEC 18013-5 §9.1.3 | MD × DC | G/R |
| `RP_WS_SM_SessionBinding_013_UF` | KB-JWT `exp` that is not a NumericDate is rejected. | `exp` = the string of a time one hour ahead | REJ | RFC 7519 §2, §4.1.4; RFC 9901 §7.3 step 5h | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_014` | Handling of a KB-JWT issued within `T_kb`, before the request, is recorded. | `iat` = now − `T_kb`/2 | INFO (§8.7) | RFC 9901 §7.3 step 5e; ICS-09 | SD × RD, DC | G/U |
| `RP_WS_SM_SessionBinding_015` | KB-JWT `iat` in the future inside the clock tolerance is accepted. | `iat` = now + `T_skew`/2 | ACC | RFC 9901 §7.3 step 5e; ICS-09 | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_016_UF` | KB-JWT just older than `T_kb` plus the clock tolerance is rejected. | `iat` = now − `T_kb` − `T_skew` − `M` (§8.7) | REJ | RFC 9901 §7.3 step 5e; ICS-09 | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_017_UF` | KB-JWT `iat` in the future just beyond the clock tolerance is rejected. | `iat` = now + `T_skew` + `M` | REJ | RFC 9901 §7.3 step 5e; ICS-09 | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_018_UF` | KB-JWT `iat` or `nbf` that is not a NumericDate is rejected. | (a) `iat` = the string of the current time; (b) `nbf` = the string of `iat` | REJ | RFC 9901 §4.3, §7.3 steps 5e, 5h; RFC 7519 §4.1.5, §4.1.6 | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_019_UF` | KB-JWT whose `exp` has passed or whose `nbf` has not come is rejected. | (a) `exp` = now − `T_skew` − `M`; (b) `nbf` = now + `T_skew` + `M`; `iat` = now in both | REJ | RFC 9901 §7.3 step 5h; RFC 7519 §4.1.4, §4.1.5 | SD × RD, DC | G/R |
| `RP_WS_SM_SessionBinding_020` | A presentation whose KB-JWT carries the hashes of the request's transaction data is accepted. | The request for the query with transaction data; KB-JWT with `transaction_data_hashes` over each `transaction_data` string and, when the request names it, `transaction_data_hashes_alg` | ACC | OID4VP §5.1, §8.4, B.3.3.1; ICS-26 | SD × RD, DC | G/O |
| `RP_WS_SM_SessionBinding_021_UF` | How the RP handles a presentation whose KB-JWT does not carry the hashes of the request's transaction data is recorded. | (a) no `transaction_data_hashes`; (b) an empty array; (c) the hash of other transaction data; (d) the hash of the base64url-decoded octets; (e) a hash algorithm the request does not allow, named in `transaction_data_hashes_alg` | INFO (§8.10) | OID4VP §8.4, §8.6, B.3.3.1; ICS-26 | SD × RD, DC | G/U |
| `RP_WS_SM_SessionBinding_022_UF` | How the RP handles a KB-JWT with the SHA-256 hashes and no `transaction_data_hashes_alg`, although the request names it, is recorded. | The KB-JWT of `_020` without `transaction_data_hashes_alg` | INFO (§8.10) | OID4VP B.3.3.1; ICS-26 | SD × RD, DC | G/U |

##### RP_WS_SM_DeviceBinding (`P-DB`)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_DeviceBinding_001_UF` | KB-JWT with an invalid signature is rejected. | Corrupt signature | REJ (OIDF `invalid-kb-jwt-signature`) | RFC 9901 §7.3 step 5c; OIA_17 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_DeviceBinding_002_UF` | KB-JWT validly signed with a key other than `cnf.jwk` is rejected. | Sign with fresh key | REJ | SD-JWT VC §2.4; RFC 9901 §7.3 step 5a | SD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_DeviceBinding_003_UF` | Missing KB-JWT is rejected when the credential has `cnf` and holder binding was requested. | Present SD-JWT without KB-JWT | REJ | RFC 9901 §7.3 step 2; HAIP 6.1.1.1; OID4VP §8.6 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_DeviceBinding_004_UF` | KB-JWT `typ` other than `kb+jwt` is rejected. | `typ` missing; `JWT` | REJ | RFC 9901 §7.3 step 5d | SD | G/R |
| `RP_WS_SM_DeviceBinding_005_UF` | KB-JWT `sd_hash` not matching the presented SD-JWT is rejected. | Hash over different disclosures | REJ (OIDF `invalid-sd-hash`) | RFC 9901 §7.3 step 5g | SD | G/R |
| `RP_WS_SM_DeviceBinding_006_UF` | KB-JWT with `alg: none` or `HS256` keyed with the public key is rejected. | Algorithm confusion | REJ | RFC 9901 §7.3 step 5b; RFC 8725 §3.1, §3.2 | SD | G/R |
| `RP_WS_SM_DeviceBinding_007_UF` | A PID without `cnf` / device key is rejected. | PID issued without holder binding | REJ | OID4VP §6.1, §8.6; ARF §6.6.3.8 | SD, MD | S/R |
| `RP_WS_SM_DeviceBinding_008_UF` | mdoc DeviceSignature that does not verify is rejected. | Corrupt signature; signature over a DeviceAuthentication that names another `docType` | REJ | ISO/IEC 18013-5 §9.1.3 | MD | G/R |
| `RP_WS_SM_DeviceBinding_009_UF` | mdoc DeviceSignature made with a key other than MSO `deviceKeyInfo.deviceKey` is rejected. | Sign with fresh key | REJ | ISO/IEC 18013-5 §9.1.3 | MD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_DeviceBinding_010_UF` | mdoc without DeviceAuth is rejected. | Remove `deviceAuth`; `deviceAuth` present and empty | REJ | ISO/IEC 18013-5 §9.1.3 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_DeviceBinding_011_UF` | Device-signed data elements are never taken as PID attributes. | PID with `family_name` in DeviceNameSpaces, not authorised by KeyAuthorizations | REJ, or element ignored and not released | ISO/IEC 18013-5 §9.1.3 (KeyAuthorizations); ARF §6.6.3.6 note | MD | S/R |
| `RP_WS_SM_DeviceBinding_012_UF` | Proximity: DeviceMac computed with the wrong reader key is rejected. | MAC with other EReaderKey | REJ | ISO/IEC 18013-5 §9.1.3 | MD × PX | G/O |
| `RP_WS_SM_DeviceBinding_013_UF` | Device authentication with an algorithm outside ECCG ACM is rejected. | ES256K | REJ | OIA_03; HAIP 7 | SD, MD | S/R |
| `RP_WS_SM_DeviceBinding_014` | A `cnf.jwk` carrying only the required JWK members is accepted. | Minimal `cnf.jwk` (`kty`, `crv`, `x`, `y`) | ACC (OIDF `minimal-cnf-jwk`) | RFC 7800 §3.2; SD-JWT VC §2.2.2.3; HAIP 6.1 | SD | G/R |
| `RP_WS_SM_DeviceBinding_015_UF` | KB-JWT whose `crit` names a header parameter the RP does not understand is rejected. | `crit: ["rp_conformance_ext"]` with that parameter | REJ | RFC 7515 §4.1.11; RFC 9901 §7.3 | SD | G/R |
| `RP_WS_SM_DeviceBinding_016_UF` | MSO device key whose key type does not fit its curve is rejected. | `deviceKey` with `kty` OKP (1) and `crv` P-256 (1) | REJ | RFC 9053 §7.1; ISO/IEC 18013-5 §9.1.3 | MD | G/R |
| `RP_WS_SM_DeviceBinding_017_UF` | KB-JWT signed with a key that its own header offers or points to, instead of `cnf.jwk`, is rejected. | Valid `ES256` signature by a fresh key, with (a) `jwk`, (b) `kid` naming a URL, (c) `jku`, (d) `x5u` in the KB-JWT header | REJ; (b) to (d) also KEY_FETCH | RFC 9901 §4.3.2, §7.3 step 5a; SD-JWT VC §2.4; RFC 7515 §4.1.2–§4.1.5; RFC 8725 §3.10 | SD | G/R |
| `RP_WS_SM_DeviceBinding_018_UF` | Whether a credential whose `cnf` carries a remote reference to key material besides the key is accepted, and whether the reference is followed, is recorded. | (a) `x5u` in `cnf.jwk`; (b) `jku` and `kid` in `cnf` next to `jwk`; valid KB-JWT | INFO, KEY_FETCH (§8.6) | SD-JWT VC §8.3; RFC 7517 §4.6; RFC 7800 §3.5; FCAF `WS_RP_SM_PrivacyMechanisms_002` | SD | G/O |
| `RP_WS_SM_DeviceBinding_019_UF` | Device authentication whose signature is missing while the algorithm is kept is rejected. | KB-JWT ending in `.` after the payload (SD); `deviceSignature` with an empty byte string, with `nil` as signature (MD) | REJ | RFC 9901 §7.3 step 5c; RFC 7515 §5.2; RFC 9052 §4.2, §4.4; ISO/IEC 18013-5 §9.1.3 | SD, MD | G/R |
| `RP_WS_SM_DeviceBinding_020_UF` | KB-JWT that is not a well-formed compact JWS is rejected. | Signature segment padded with `==`; two segments; four segments; header without `alg` | REJ | RFC 7515 §2, §4.1.1, §5.2, §7.1; RFC 9901 §7.3 step 5c | SD | G/R |
| `RP_WS_SM_DeviceBinding_021_UF` | A credential whose `cnf` gives no usable key is rejected. | `cnf` with `kid` only; `cnf.jwk` whose `x`, `y` are no point on P-256 | REJ | RFC 9901 §7.3 step 5a; HAIP 6.1; RFC 7800 §3.2 | SD | G/R |
| `RP_WS_SM_DeviceBinding_022_UF` | Whether a credential whose `cnf.jwk` carries a private key member is accepted is recorded. | `cnf.jwk` with `d` (not the wallet's private key) | INFO (§8.6) | RFC 7800 §3.2; RFC 7517 §4 | SD | G/O |
| `RP_WS_SM_DeviceBinding_023_UF` | KB-JWT without `iat` or without `sd_hash` is rejected. | Remove `iat`; remove `sd_hash` | REJ | RFC 9901 §4.3, §7.3 steps 5e, 5g | SD | G/R |
| `RP_WS_SM_DeviceBinding_024_UF` | KB-JWT `sd_hash` computed with a hash algorithm other than `_sd_alg` is rejected. | `sd_hash` = SHA-384 digest of the presented SD-JWT, `_sd_alg` `sha-256` | REJ | RFC 9901 §4.3.1 | SD | G/R |
| `RP_WS_SM_DeviceBinding_025` | An mdoc device signature under COSE -9 (`ESP256`) is accepted. | `deviceSignature` `alg` -9 | ACC | HAIP 7; RFC 9864 §2.1; ICS-23 | MD | G/O |

##### RP_WS_SM_IssuerIntegrity (authenticity of the credential)

SD-JWT VC:

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_IssuerIntegrity_001_UF` | Issuer-signed JWT with an invalid signature is rejected. | Corrupt signature; the valid ES256 signature DER-encoded, not as 64 octets | REJ (OIDF `invalid-credential-signature`) | RFC 9901 §7.1 step 2b | SD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_IssuerIntegrity_002_UF` | Issuer-signed JWT with `alg: none` or `HS256` is rejected. | Algorithm confusion | REJ | RFC 9901 §7.1 step 2a | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_003_UF` | Issuer signature with an algorithm outside ECCG ACM is rejected. | ES256K | REJ | OIA_03 | SD × PID, Q, PB, E (§8.12) | S/R |
| `RP_WS_SM_IssuerIntegrity_004_UF` | SD-JWT VC without `x5c` is rejected. | Remove `x5c` | REJ | HAIP 6.1.1; SD-JWT VC §2.5 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_005_UF` | A chain that only validates to a root embedded in `x5c` is rejected. | Signer issued by `CA-X` that names `PP-A` like its own certificate; `x5c` ends in self-signed `CA-X` | REJ | HAIP 6.1.1; SD-JWT VC §2.5; OIA_12 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_006_UF` | A self-signed signing certificate is rejected. | `x5c` = [self-signed leaf that names `PP-A` like its own certificate] | REJ | HAIP 6.1.1 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_007_UF` | `typ` other than `dc+sd-jwt` is rejected, including the legacy `vc+sd-jwt`. | `typ` missing; `JWT`; `vc+sd-jwt` | REJ | SD-JWT VC §2.2.1 (no transition period, §8.13); HAIP 5.3.2 | SD | S/R |
| `RP_WS_SM_IssuerIntegrity_008_UF` | A disclosure whose digest is not in the payload is rejected. | (a) foreign disclosure added; (b) value of a disclosure modified | REJ | RFC 9901 §7.1 step 5 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_009_UF` | A digest occurring more than once is rejected. | Same disclosure twice; duplicate digest in `_sd` | REJ | RFC 9901 §7.1 step 4 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_010_UF` | Disclosure claim name `_sd` or `...`, or a name already present at that level, is rejected. | Issue such disclosures | REJ | RFC 9901 §7.1 step 3c | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_011_UF` | A disclosure with the wrong number of elements is rejected. | 2-element disclosure for an object, 3 for an array; 4-element disclosure for an object | REJ | RFC 9901 §7.1 step 3c | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_012_UF` | `_sd_alg` unknown or insecure is rejected. | `md5`, `sha-1` | REJ | RFC 9901 §7.1 step 2d; HAIP 8 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_013_UF` | `vct` not in the requested `vct_values` is rejected. | Other `vct` | REJ (OIDF `wrong-vct`) | OID4VP §8.6, §14.9, B.3.5 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_014` | Decoy digests are ignored. | Credential with decoys | ACC | RFC 9901 §4.2.5 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_015` | Recursive disclosures (structured objects such as address, place of birth) are resolved correctly. | Nested SD | ACC with correct values | RFC 9901 §4.2.6; PID rulebook | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_016_UF` | Issuer-signed JWT whose `crit` names a header parameter the RP does not understand is rejected. | `crit: ["rp_conformance_ext"]` with that parameter | REJ | RFC 7515 §4.1.11; RFC 9901 §7.1 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_017_UF` | Whether a credential whose `exp` is in a disclosure instead of the Issuer-signed JWT is accepted is recorded. | `exp` moved from the payload into a disclosure | INFO (§8.4) | SD-JWT VC §2.2.2.3; RFC 9901 §9.7 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_018_UF` | Whether a credential whose `iss` is in a disclosure instead of the Issuer-signed JWT is accepted is recorded. | `iss` moved from the payload into a disclosure | INFO (§8.4) | SD-JWT VC §2.2.2.3; RFC 9901 §9.7 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_050_UF` | Issuer-signed JWT signed with a key other than the one its `x5c` certifies is rejected, whatever key or key reference its header offers. | Valid `ES256` signature by a fresh key, valid `x5c` of `PP-A`, with (a) nothing more, (b) `jwk`, (c) `kid` naming a URL, (d) `jku`, (e) `x5u` | REJ; (c) to (e) also KEY_FETCH | HAIP 6.1.1; SD-JWT VC §2.5; RFC 9901 §7.1 step 2b, 2c; RFC 7515 §4.1.2–§4.1.5; RFC 8725 §3.10 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_051_UF` | Issuer-signed JWT with an empty signature and its `alg` kept is rejected. | JWS ending in `.` after the payload, header unchanged | REJ | RFC 7515 §5.2; RFC 9901 §7.1 step 2b | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_052_UF` | Issuer-signed JWT that is not a well-formed compact JWS is rejected. | Signature segment padded with `==`; two segments; four segments; header without `alg` | REJ | RFC 7515 §2, §4.1.1, §5.2, §7.1 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_053_UF` | Issuer-signed JWT whose `alg` does not fit the key of its signing certificate is rejected. | `alg` `ES384`, ECDSA with SHA-384 by the P-256 key | REJ | RFC 7518 §3.4; RFC 7515 §5.2 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_054` | A credential whose digests and `sd_hash` use SHA-384 or SHA-512 is accepted. | `_sd_alg` `sha-384`; `sha-512`; `sd_hash` with the same algorithm | ACC | RFC 9901 §4.1.1, §4.3.1; HAIP 8; ICS-22 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_055_UF` | `_sd_alg` that names no known hash algorithm is rejected. | `_sd_alg` `sha-999`, digests unchanged (SHA-256) | REJ | RFC 9901 §7.1 step 2d | SD | G/R |

mdoc:

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_IssuerIntegrity_020_UF` | IssuerAuth with an invalid signature is rejected. | Corrupt COSE_Sign1 signature; the valid ES256 signature DER-encoded, not as 64 octets | REJ | ISO/IEC 18013-5 §9.1.2, §9.3.1 | MD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_IssuerIntegrity_021_UF` | IssuerSignedItem whose digest does not match the MSO is rejected. | Change `elementValue`; the same item encoded again in other bytes (`digestID` in more than its shortest form); a digest in the MSO cut to 20 bytes | REJ | ISO/IEC 18013-5 §9.3.1 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_022_UF` | IssuerSignedItem with a `digestID` not in `valueDigests` is rejected. | Add item with unknown digestID | REJ | ISO/IEC 18013-5 §9.3.1 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_023_UF` | MSO `docType` different from the Document `docType` is rejected. | Mismatch | REJ | ISO/IEC 18013-5 §9.3.1 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_024_UF` | Unsupported MSO `digestAlgorithm` is rejected. | `SHA-1` | REJ | HAIP 8 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_025_UF` | A `docType` not requested is rejected. | Other doctype | REJ | OID4VP §8.6, §14.9, B.2.3 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_026_UF` | A chain that only validates to a root embedded in `x5chain` is rejected. | Self-signed IACA `CA-X` in chain | REJ | ISO/IEC 18013-5 §9.3.1; OIA_12 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_027_UF` | Whether a signing certificate that is not an mdoc document signer (no DS extended key usage) is accepted is recorded. | Plain end-entity certificate under the right anchor | INFO (§8.3) | ETSI TS 119 412-6 clause 4 (no EKU required); ISO/IEC 18013-5 Annex B not verified | MD | G/O |
| `RP_WS_SM_IssuerIntegrity_028_UF` | MSO `validityInfo.signed` outside the DS certificate validity is rejected. | `signed` one day before the `notBefore` of a DS certificate that is valid now; the MSO is that of `CRED-PID` (§8.5) | REJ | ISO/IEC 18013-5 §9.3.1 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_029_UF` | Whether an IssuerAuth whose `crit` lists a header parameter the RP does not understand is accepted is recorded. | Private label -65537 in the protected header, listed in `crit` | INFO (§8.4) | RFC 9052 §3.1; ISO/IEC 18013-5 §9.1.2 (not verified) | MD | G/O |
| `RP_WS_SM_IssuerIntegrity_041_UF` | IssuerAuth declaring the polymorphic `ES384` (-35) over a SHA-384 signature of the document signer's P-256 key. | `alg` -35, ECDSA P-256 with SHA-384 | POLICY (ICS-21, RP.P.14): refuses `ES384` over P-256 (REJ), or not (ACC) | RFC 9053 §2.1; RFC 9864 §2.1, §4.2.2, §4.4, §7; ISO/IEC 18013-5 §9.1.2 (not verified) | MD | G/O |
| `RP_WS_SM_IssuerIntegrity_042_UF` | IssuerAuth declaring the fully specified `ESP384` (-51) over a signature of the document signer's P-256 key is rejected. | `alg` -51, ECDSA P-256 with SHA-384 | REJ | RFC 9864 §2.1 Table 1; RFC 9360 §5; ISO/IEC 18013-5 §9.1.2 (not verified) | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_056_UF` | IssuerAuth signed with a key other than the one its document signer certificate certifies is rejected. | Valid `ES256` signature by a fresh key, valid `x5chain` | REJ | ISO/IEC 18013-5 §9.1.2, §9.3.1 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_057_UF` | IssuerAuth with an empty or absent signature and its `alg` kept is rejected. | Signature a byte string of length zero; `nil` | REJ | RFC 9052 §4.2, §4.4; ISO/IEC 18013-5 §9.1.2 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_058_UF` | IssuerAuth that is a MAC keyed with the public key of the document signer is rejected; whether an IssuerAuth without `alg` in its protected header is accepted is recorded. | (a) `COSE_Mac0` (HMAC 256/256 keyed with the public key of the DS certificate); (b) no `alg`; (c) `alg` in the unprotected header only, (b) and (c) validly signed with `ES256` | REJ (a); INFO (b), (c) (§8.6) | RFC 9052 §3.1, §6.3; RFC 8725 §3.1, §3.2; ISO/IEC 18013-5 §9.1.2.4, §9.3.1 (not verified) | MD × PID; (a) also Q, PB, E (§8.12) | G/R |
| `RP_WS_SM_IssuerIntegrity_059_UF` | IssuerAuth with an algorithm outside ECCG ACM is rejected. | `ES256K` (-47), DS certificate for a secp256k1 key under the right anchor | REJ | OIA_03; HAIP 7 | MD × PID, Q, PB, E (§8.12) | S/R |
| `RP_WS_SM_IssuerIntegrity_060_UF` | mdoc without `x5chain` is rejected. | Remove `x5chain` from the IssuerAuth | REJ | ISO/IEC 18013-5 §9.1.2, §9.3.1 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_061_UF` | A self-signed document signer certificate is rejected. | `x5chain` = [self-signed certificate with the DS profile] | REJ | ISO/IEC 18013-5 §9.3.1; OIA_12 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_062` | An mdoc whose value digests use SHA-384 or SHA-512 is accepted. | `digestAlgorithm` `SHA-384`; `SHA-512` | ACC | ISO/IEC 18013-5 §9.1.2.5 (not verified); HAIP 8; ICS-22 | MD | G/O |
| `RP_WS_SM_IssuerIntegrity_063_UF` | MSO `digestAlgorithm` that names no known hash algorithm is rejected. | `digestAlgorithm` `SHA-999`, digests unchanged (SHA-256) | REJ | ISO/IEC 18013-5 §9.1.2.5, §9.3.1 (not verified); HAIP 8 | MD | G/R |
| `RP_WS_SM_IssuerIntegrity_064` | An IssuerAuth under COSE -9 (`ESP256`) is accepted. | `alg` -9 | ACC | HAIP 7; RFC 9864 §2.1; ICS-23 | MD | G/O |
| `RP_WS_SM_IssuerIntegrity_065_UF` | A signing certificate that expired just beyond the clock tolerance is rejected. | Signer `notAfter` = now − `T_skew` − `M` (§8.7) | REJ | RFC 5280 §6.1.3 (a)(2) | SD, MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_066_UF` | A signing certificate that becomes valid just beyond the clock tolerance is rejected. | Signer `notBefore` = now + `T_skew` + `M` | REJ | RFC 5280 §6.1.3 (a)(2) | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_067_UF` | An intermediate CA certificate outside its validity period by just more than the clock tolerance is rejected. | `PP-I`: valid chain (ACC); intermediate `notAfter` = now − `T_skew` − `M`; intermediate `notBefore` = now + `T_skew` + `M` | ACC, then REJ | RFC 5280 §6.1.3 (a)(2) | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_068_UF` | Whether a signing certificate outside its validity period by less than the clock tolerance is accepted is recorded. | Signer `notAfter` = now − `T_skew`/2; SD also `notBefore` = now + `T_skew`/2 | INFO (§8.7) | RFC 5280 §6.1.3 (a)(2) | SD, MD | G/O |
| `RP_WS_SM_IssuerIntegrity_069_UF` | A presentation in the other credential format than its credential query asks for is rejected. | A valid mdoc presentation of the PID as the entry of an SD-JWT VC query; a valid SD-JWT VC presentation as the entry of an mdoc query | REJ | OID4VP §6.1, §8.1, §8.6 | SD, MD (format of the query) | G/R |
| `RP_WS_SM_IssuerIntegrity_070_UF` | An SD-JWT VC whose `vct` is missing or not a string is rejected. | No `vct`; `vct` a number; `vct` an array that holds the requested type | REJ | SD-JWT VC §2.2.2.1, §2.2.2.3; OID4VP §8.6 | SD | G/R |
| `RP_WS_SM_IssuerIntegrity_071` | How the RP handles an SD-JWT VC without `iss` is recorded. | No `iss` claim | INFO (§8.12) | SD-JWT VC §2.2.2.3 (`iss` OPTIONAL), §2.5; HAIP 6.1.1; RFC 9901 §9.7 | SD | G/U |
| `RP_WS_SM_IssuerIntegrity_072_UF` | Whether an SD-JWT VC whose `iss` is not a string is accepted is recorded. | `iss` a number | INFO (§8.9) | RFC 7519 §4.1.1 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_073_UF` | Whether a credential whose `typ` is `application/dc+sd-jwt`, the media type with its prefix, is accepted is recorded. | `typ` `application/dc+sd-jwt` | INFO (§8.10) | SD-JWT VC §2.2.1; RFC 7515 §4.1.9 | SD | G/U |

Certificate path, both formats:

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_IssuerIntegrity_030_UF` | Expired issuer signing certificate is rejected. | `notAfter` in the past | REJ | RFC 5280 §6.1.3; SD-JWT VC §2.5; ISO/IEC 18013-5 §9.3.1 | SD, MD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_IssuerIntegrity_031_UF` | Not yet valid issuer signing certificate is rejected. | `notBefore` in the future | REJ | RFC 5280 §6.1.3 | SD, MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_032_UF` | Expired intermediate CA certificate is rejected. | Intermediate `notAfter` in the past | REJ | RFC 5280 §6.1.3 | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_033_UF` | Incomplete chain is rejected. | Intermediate missing | REJ | RFC 5280 §6.1 | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_034_UF` | Signing certificate issued by a non-CA certificate is rejected. | Issuer cert with `cA=false` (and `keyCertSign`) | REJ | RFC 5280 §6.1.4, §4.2.1.9; RFC 7515 §4.1.6 (SD); ISO/IEC 18013-5 §9.3.1 not verified (MD) | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_035_UF` | Revoked issuer signing certificate is rejected. *Not executable: optional check, the CRLs the harness serves list no certificate (§9 item 3).* | CRL marks DS / signing cert revoked | REJ | RFC 5280 §6.3; ICS-16 | SD, MD | G/O |
| `RP_WS_SM_IssuerIntegrity_036_UF` | Key type or size outside ECCG ACM is rejected. | (a) P-192 key under the unchanged algorithm (`ES256`, COSE -7); (b) RSA-1024 key with RSASSA-PSS (`PS256`, COSE -37), key type and algorithm coupled (§8.5) | REJ | OIA_03; ECCG ACM | SD, MD × PID, Q, PB, E (§8.12) | S/R |
| `RP_WS_SM_IssuerIntegrity_037_UF` | Unknown critical extension in the signing certificate is rejected. | Critical private extension | REJ | RFC 5280 §4.2, §6.1.5 (f); RFC 7515 §4.1.6 (SD); ISO/IEC 18013-5 §9.3.1 not verified (MD) | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_038_UF` | Signing certificate under the right anchor that names another issuer's URI instead of `iss`. | Leaf with URI SAN `https://other-issuer.rp-test` only | POLICY (ICS-20, RP.P.13): checks the name (REJ), or not (ACC) | SD-JWT VC §2.5, §7.3; RFC 5280 §4.2.1.6 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_039_UF` | Signing certificate under the right anchor that names only another host. | Leaf with DNS SAN `other-issuer.rp-test` only | POLICY (ICS-20, RP.P.13) | SD-JWT VC §2.5, §7.3; RFC 5280 §4.2.1.6 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_040_UF` | Signing certificate under the right anchor whose URI names another issuer while its DNS name is the host of `iss`: the URI decides. | Leaf with URI SAN `https://other-issuer.rp-test` and DNS SAN of the `iss` host | POLICY (ICS-20, RP.P.13) | SD-JWT VC §2.5, §7.3; RFC 5280 §4.2.1.6 | SD | G/O |
| `RP_WS_SM_IssuerIntegrity_043_UF` | A signing certificate whose signature the key of the trust anchor does not verify is rejected. | (a) The issuer's certificate with one bit of its signature flipped; (b) a certificate that names the anchor as issuer (name and authority key identifier) and is signed by another CA with the anchor's subject name | REJ | RFC 5280 §6.1.3 (a)(1); RFC 7515 §4.1.6 (SD) | SD, MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_IssuerIntegrity_044_UF` | A path longer than the path length constraint of an intermediate CA allows is rejected. | First a path with two intermediate CAs that the constraints allow (ACC); then a CA certificate issued by `CA-PP-I-INT` (`pathLenConstraint` 0) | ACC, then REJ | RFC 5280 §4.2.1.9, §6.1.4 (l), (m) | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_045_UF` | Signing certificate issued by a CA certificate without `keyCertSign` is rejected. | Intermediate with `cA` true and key usage `cRLSign` only | REJ | RFC 5280 §4.2.1.3, §6.1.4 (n) | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_046_UF` | Not yet valid intermediate CA certificate is rejected. | Intermediate `notBefore` in the future | REJ | RFC 5280 §6.1.3 (a)(2) | SD, MD | G/R |
| `RP_WS_SM_IssuerIntegrity_047_UF` | Whether a signing certificate that is a CA certificate, or whose key usage lacks `digitalSignature`, is accepted is recorded. | (a) Leaf with `cA` true and `digitalSignature`, `keyCertSign`, `cRLSign`; (b) leaf with key usage `keyAgreement` only; (c) leaf with `cA` true and key usage `digitalSignature` only (§8.11) | INFO (§8.6) | RFC 5280 §4.2.1.3, §4.2.1.9 | SD, MD | G/O |
| `RP_WS_SM_IssuerIntegrity_048_UF` | Whether a chain whose CA certificates are in the wrong order is accepted is recorded. | First the path with two intermediate CAs in order (ACC); then signing certificate, upper CA, lower CA | ACC, then INFO (§8.6) | RFC 7515 §4.1.6 (SD); RFC 9360 §2 (MD); RFC 5280 §6.1 | SD, MD | G/O |
| `RP_WS_SM_IssuerIntegrity_049_UF` | Whether a chain that also carries the trust anchor is accepted is recorded. | Valid chain followed by the certificate of the anchor on the list | INFO (§8.6) | HAIP 6.1.1 (SD); ISO/IEC 18013-5 §9.1.2.4 not verified (MD) | SD, MD | G/O |
| `RP_WS_SM_IssuerIntegrity_074_UF` | A credential whose intermediate CA certificate carries a signature the key of the trust anchor does not verify is rejected. | `PP-I`: first the valid path (ACC); then (a) `CA-PP-I-INT` with one bit of its signature flipped, valid signing certificate; (b) an intermediate CA certificate that names `CA-PP-I` as issuer and is signed by another CA with that subject name | ACC, then REJ | RFC 5280 §6.1.3 (a)(1); RFC 7515 §4.1.6 (SD); ISO/IEC 18013-5 §9.3.1 not verified (MD) | SD, MD | G/R |

##### RP_WS_SM_Validity (validity period of the credential)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_Validity_001_UF` | Expired SD-JWT VC is rejected. | Validity period that has ended (`iat` and `nbf` one hour before `exp`; §8.12), with `exp` = now − `T_skew` − 1 h | REJ | RFC 9901 §7.1 step 6; RFC 7519 §4.1.4 | SD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_Validity_002` | `exp` inside the clock tolerance is accepted. | Validity period moved back so that `exp` = now − `T_skew`/2 | ACC | RFC 7519 §4.1.4; ICS-09 | SD | G/R |
| `RP_WS_SM_Validity_003_UF` | Not yet valid SD-JWT VC is rejected. | `nbf` = now + `T_skew` + 1 h | REJ | RFC 9901 §7.1 step 6; RFC 7519 §4.1.5 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_Validity_004` | Handling of an SD-JWT VC issued in the future is recorded. | `iat` = now + `T_skew` + 1 h | INFO | RFC 7519 §4.1.6 (no MUST, §8) | SD | G/U |
| `RP_WS_SM_Validity_005_UF` | Expired credential whose status is VALID is rejected, and the status list is not fetched. | Expired `CRED-PID`, status 0x00 | REJ, NOFETCH | Token Status List §7.1, §8.3 (the no-fetch rule from draft-17, as "MUST NOT" from draft-19; HAIP's draft-14 has only "MUST precede", §8.3) | SD, MD | G/R |
| `RP_WS_SM_Validity_006_UF` | A credential with an invalid issuer signature causes no status list fetch. | `IssuerIntegrity_001_UF` stimulus | REJ, NOFETCH | Token Status List §8.3 | SD, MD | G/R |
| `RP_WS_SM_Validity_010_UF` | Expired mdoc is rejected. | `validUntil` = now − `T_skew` − 1 h | REJ | ISO/IEC 18013-5 §9.3.1 | MD × PID, Q, PB, E (§8.8) | G/R |
| `RP_WS_SM_Validity_011_UF` | Not yet valid mdoc is rejected. | `validFrom` = now + `T_skew` + 1 h | REJ | ISO/IEC 18013-5 §9.3.1 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_Validity_012` | Passed `expectedUpdate` alone does not cause rejection. | `expectedUpdate` past, `validUntil` future | ACC | ISO/IEC 18013-5 §9.1.2.4 | MD | G/R |
| `RP_WS_SM_Validity_020` | PID whose administrative expiry date has passed while the technical validity is fine is handled per declared policy, and the date is passed on. | PID rulebook expiry date seven days in the past, requested by the RP (`date_of_expiry`, mdoc `expiry_date`) | POLICY (ICS RP.P.12; accepted means the date is released) | PID rulebook; ARF §5 (administrative vs technical validity) | SD, MD | S/U |
| `RP_WS_SM_Validity_021_UF` | SD-JWT VC expired just beyond the clock tolerance is rejected. | Validity period moved back so that `exp` = now − `T_skew` − `M` (§8.7) | REJ | RFC 9901 §7.1 step 6; RFC 7519 §4.1.4; ICS-09 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_Validity_022` | `nbf` inside the clock tolerance is accepted. | `nbf` = now + `T_skew`/2 | ACC | RFC 7519 §4.1.5; ICS-09 | SD | G/R |
| `RP_WS_SM_Validity_023_UF` | SD-JWT VC not yet valid by just more than the clock tolerance is rejected. | `nbf` = now + `T_skew` + `M` | REJ | RFC 9901 §7.1 step 6; RFC 7519 §4.1.5; ICS-09 | SD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_Validity_024_UF` | `exp` or `nbf` that is not a NumericDate is rejected. | (a) `exp`, (b) `nbf` = the string of its valid value | REJ | RFC 7519 §4.1.4, §4.1.5; RFC 9901 §7.1 step 6 (§8.7) | SD | G/R |
| `RP_WS_SM_Validity_025` | Handling of an SD-JWT VC without `exp`, or without `iat`, is recorded. | (a) `exp` removed, status reference kept; (b) `iat` removed, `nbf` and `exp` kept | INFO (§8.7) | SD-JWT VC §2.2.2.3; RFC 9901 §7.1 step 6, §9.7 | SD | G/U |
| `RP_WS_SM_Validity_026_UF` | Handling of an `iat` that is not a NumericDate is recorded. | `iat` = the string of its valid value | INFO (§8.7) | RFC 7519 §4.1.6 (no processing rule) | SD | G/U |
| `RP_WS_SM_Validity_027_UF` | SD-JWT VC whose `exp` lies before its `iat` and `nbf` is rejected. | `exp` = `iat` − 1 h − `T_skew`, `iat` and `nbf` at issuance | REJ | RFC 7519 §4.1.4 | SD | G/R |
| `RP_WS_SM_Validity_028` | `validUntil` inside the clock tolerance is accepted. | `validUntil` = now − `T_skew`/2 | ACC | ISO/IEC 18013-5 §9.3.1; ICS-09, ICS-28 | MD; RP.P.21 | G/R |
| `RP_WS_SM_Validity_029_UF` | mdoc expired just beyond the clock tolerance is rejected. | `validUntil` = now − `T_skew` − `M` | REJ | ISO/IEC 18013-5 §9.3.1; ICS-09 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_Validity_030` | `validFrom` inside the clock tolerance is accepted. | `validFrom` = now + `T_skew`/2 | ACC | ISO/IEC 18013-5 §9.3.1; ICS-09, ICS-28 | MD; RP.P.21 | G/R |
| `RP_WS_SM_Validity_031_UF` | mdoc not yet valid by just more than the clock tolerance is rejected. | `validFrom` = now + `T_skew` + `M` | REJ | ISO/IEC 18013-5 §9.3.1; ICS-09 | MD × PID, Q, PB, E (§8.11) | G/R |
| `RP_WS_SM_Validity_032_UF` | MSO without `signed`, `validFrom` or `validUntil` is rejected. | Each element removed from `validityInfo` | REJ | ISO/IEC 18013-5 §9.1.2.4, §9.3.1 (not verified) | MD | G/R |
| `RP_WS_SM_Validity_033_UF` | `validUntil`, `validFrom` or `signed` that names no time is rejected; another CBOR time encoding of the valid `validUntil` is recorded. | (a) `validUntil`, (b) `validFrom`, (c) `signed` = tag 0 over `not a date`; (d) `validUntil` as text without tag 0; (e) as tag 1 over the seconds | (a) to (c) REJ; (d), (e) INFO (§8.7) | ISO/IEC 18013-5 §9.1.2.4, §9.3.1 (not verified); RFC 8949 §3.4 | MD | G/R |
| `RP_WS_SM_Validity_034_UF` | Handling of an MSO signed in the future, or valid from before it was signed, is recorded. | (a) `signed` = now + `T_skew` + 1 h; (b) `validFrom` = `signed` − 1 d | INFO (§8.7) | ISO/IEC 18013-5 §9.1.2.4, §9.3.1 (not verified) | MD | G/U |
| `RP_WS_SM_Validity_035_UF` | mdoc whose validity period ends before it starts is rejected. | `validUntil` = `validFrom` − 1 d | REJ | ISO/IEC 18013-5 §9.3.1 | MD | G/R |
| `RP_WS_SM_Validity_036` | PID whose administrative expiry date lies in the future is accepted and the date released. Positive control of `_020` and `_037_UF` (§8.7). | Expiry date `2031-08-31`, requested (`date_of_expiry`, mdoc `expiry_date`) | ACC | PID rulebook; ARF §5 | SD, MD | S/O |
| `RP_WS_SM_Validity_037_UF` | Handling of an administrative expiry date that is no date is recorded. | SD: `2031-02-30`; integer `20310831`. MD: `full-date` `2031-02-30`; text without tag 1004 | INFO (§8.3, §8.7) | PID rulebook | SD, MD | S/O |

##### RP_WS_SM_TrustMechanisms (trust anchor and its category)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_TrustMechanisms_001` | PID signed under a PID/Issuance anchor of `TL-PID` is accepted. | `CRED-PID` | ACC | OIA_12; PPNot_05 | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_002_UF` | PID signed by a QTSP anchored only in `TL-QEAA` is rejected. | PID issued by `QP-A` | REJ | OIA_12; OIA_15 note | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_003_UF` | PID signed under an anchor from another LoTE is rejected. | Anchor from (a) `TL-WP`, (b) `TL-AC`, (c) `TL-PUB` | REJ | OIA_12; OIA_15 note | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_004_UF` | PID signed under an anchor published only for `PP-A`'s PID/Revocation service is rejected. | Sign with `PP-A` revocation CA | REJ | §3.2; PPNot_05; ETSI TS 119 602 service types | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_005_UF` | Credential from an issuer on no list is rejected. | Issued by `CA-X` | REJ | OIA_12–OIA_15 | SD, MD × PID, Q, PB, E | S/R |
| `RP_WS_SM_TrustMechanisms_006_UF` | Credential from a provider that the list names without a PID/Issuance service is rejected (the form a withdrawal takes in `TL-PID`: ETSI TS 119 602 Annex D has no service status). | Issued by `PP-W`, whose anchor `TL-PID` lists only under its PID/Revocation service | REJ | OIA_15a; ETSI TS 119 602 | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_007_UF` | After an anchor is removed from the current list, credentials under it are rejected. | `SCN-T`: remove `PP-B` | REJ after refresh | OIA_15a | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_008` | After an anchor is added to the current list, credentials under it are accepted. | `SCN-T`: add `PP-C` | ACC after refresh | OIA_15a | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_009_UF` | Credential under a trust anchor whose certificate has expired, or is not yet valid, is rejected. | (a) `PP-E`: anchor `notAfter` in the past; (b) `PP-F`: anchor `notBefore` one day after the PKI was made (§8.12) | REJ | OIA_15a; RFC 5280 §6.1.3 (a)(2) | SD, MD | S/R |
| `RP_WS_SM_TrustMechanisms_010` | QEAA under a granted qualified service in a Trusted List reached via the LOTL is accepted. | `CRED-Q` | ACC | OIA_13, OIA_15b; ETSI TS 119 612 | SD, MD; `P-Q` | S/R |
| `RP_WS_SM_TrustMechanisms_011_UF` | An attestation from a non-qualified or withdrawn TSP service is not accepted as QEAA. | Issued by `QP-N`; `QP-A` withdrawn | REJ | OIA_13; eIDAS Art. 32 | SD, MD; `P-Q` | S/R |
| `RP_WS_SM_TrustMechanisms_012` | PuB-EAA under a `TL-PUB` anchor is accepted. | `CRED-PB` | ACC | OIA_14; PuBPNot_06 | SD, MD; `P-PB` | S/R |
| `RP_WS_SM_TrustMechanisms_013_UF` | PuB-EAA signed under a PID Provider anchor is rejected. | `CRED-PB` issued by `PP-A` | REJ | OIA_14; OIA_15 note | SD, MD; `P-PB` | S/R |
| `RP_WS_SM_TrustMechanisms_014` | Non-qualified EAA under its rulebook anchor is accepted. | `CRED-E` | ACC | OIA_15 | SD, MD; `P-E` | S/R |
| `RP_WS_SM_TrustMechanisms_015_UF` | Non-qualified EAA under an anchor its rulebook does not name is rejected. | `CRED-E` issued by `PP-A` | REJ | OIA_15 | SD, MD; `P-E` | S/R |
| `RP_WS_SM_TrustMechanisms_016_UF` | The RP enforces its own `trusted_authorities`: a trusted issuer that does not match the requested `aki` is rejected. | Request names `PP-A`; first the PID of `PP-A` (ACC), then a PID from `PP-B` | ACC, then REJ | OID4VP §6.1.1.1, §14.9 | SD, MD; `P-TA` | G/R |
| `RP_WS_SM_TrustMechanisms_018_UF` | QEAA signed under an anchor trusted for another category, or for none, is rejected. | `CRED-Q` issued by (a) `PP-A` (`TL-PID`), (b) `PB-A` (`TL-PUB`), (c) `CA-X` | REJ | OIA_13, OIA_15 note; ETSI TS 119 612 | SD, MD; `P-Q` | S/R |
| `RP_WS_SM_TrustMechanisms_019_UF` | PuB-EAA signed under the anchor of a QTSP, or of a CA on no list, is rejected. | `CRED-PB` issued by (a) `QP-A` (`TL-QEAA`, granted), (b) `CA-X` | REJ | OIA_14, OIA_15 note; PuBPNot_06 | SD, MD; `P-PB` | S/R |
| `RP_WS_SM_TrustMechanisms_020_UF` | Non-qualified EAA signed under the anchor of a QTSP, a PuB-EAA Provider or a CA on no list is rejected. | `CRED-E` issued by (a) `QP-A`, (b) `PB-A`, (c) `CA-X` | REJ | OIA_15 | SD, MD; `P-E` | S/R |
| `RP_WS_SM_TrustMechanisms_017_UF` | If the RP checks issuer registration: an attestation type missing from the issuer's registration certificate is rejected. | `providesAttestations` lacks the vct / doctype | REJ | ARF §6.6.3.6; ETSI TS 119 475; ICS-16 | SD, MD | S/O |

##### RP_WS_SM_Revocation (status reference in the credential, `P-REV`)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SM_Revocation_001` | Credential with status VALID (0x00) is accepted. | `SCN-S`, status 0x00 | ACC | Token Status List §7.1, §8.3 | SD, MD × PID, Q, PB, E | S/R |
| `RP_WS_SM_Revocation_002_UF` | Revoked credential (0x01) is rejected. | Status 0x01 | REJ (OIDF `present-revoked-credential`) | Token Status List §7.1; VCR_13; SD-JWT VC §2.4 | SD, MD × PID, Q, PB, E | S/R |
| `RP_WS_SM_Revocation_003_UF` | Suspended credential (0x02) is rejected. | Status 0x02 | REJ | Token Status List §7.1 | SD, MD | S/R |
| `RP_WS_SM_Revocation_004` | Application-specific (0x03, 0x0C–0x0F) or unregistered status values are not treated as VALID unless the RP declared their meaning. | Status 0x03; 0x07 | REJ, unless the RP declared the value's meaning (then POLICY) | Token Status List §7.1 | SD, MD | G/U |
| `RP_WS_SM_Revocation_005_UF` | Malformed status reference is rejected. | (a) no `idx`; (b) no `uri`; (c) `idx` negative or not an integer; (d) `uri` not a URI | REJ | Token Status List §6.2, §8.3 step 1; HAIP 6.1 | SD, MD | G/R |
| `RP_WS_SM_Revocation_006_UF` | Index outside the list is rejected. | `idx` ≥ list size | REJ | Token Status List §8.3 step 6 | SD, MD | G/R |
| `RP_WS_SM_Revocation_007` | Credential without status and validity under 24 h is accepted. | `CRED-PID-SHORT` | ACC (OIDF `present-credential-without-status`) | VCR_01, VCR_01b; Token Status List §6.2 | SD, MD | S/R |
| `RP_WS_SM_Revocation_008_UF` | PID without status but with validity over 24 h is rejected: it carries no revocation information although VCR_01b requires it. | `CRED-PID` without status | NOSTAT (REJ for PID) | VCR_01b, VCR_14 | SD, MD | S/R |
| `RP_WS_SM_Revocation_009_UF` | mdoc revoked via identifier list is rejected. | Identifier listed in `IL-PP-A` | REJ (OIDF `present-credential-on-identifier-list`) | VCR_11, VCR_12; ISO/IEC 18013-5 second edition | MD | S/R |
| `RP_WS_SM_Revocation_010` | mdoc not on the identifier list is accepted. | Identifier not listed | ACC | VCR_11, VCR_12 | MD | S/R |
| `RP_WS_SM_Revocation_011` | An RP that checks mdoc revocation supports both mechanisms (status list and identifier list). | The stimuli of `_002_UF` (MD), `_009_UF` and `_010` | CONF: REJ, REJ, ACC | VCR_12 | MD | S/R |
| `RP_WS_SM_Revocation_012_UF` | A status reference that names no mechanism, or is of the wrong type, is not read as "not revoked". | (a) `status` an empty object (MD: empty map); (b) `status` a string; (c) `status_list` an array of the valid `idx` and `uri` | NOSTAT (REJ for PID) | Token Status List §6.2, §6.3, §8.3 step 1; VCR_01b, VCR_14 | SD, MD | G/R |
| `RP_WS_SM_Revocation_013_UF` | Status index that is a number and no integer is rejected. | `idx` = valid index + 0.5 | NOSTAT (REJ for PID) | Token Status List §6.2, §6.3 ("non-negative Integer"; "Unsigned integer (major type 0)") | SD, MD | G/R |
| `RP_WS_SM_Revocation_014_UF` | Status `uri` that is no URI is rejected. | `uri` (a) empty; (b) the valid URI without scheme; (c) the valid URI with a space; (d) the valid URI with `%GG`, which is no percent-encoding; (e) MD only: a byte string holding the valid URI | NOSTAT (REJ for PID) | Token Status List §6.2, §6.3 ("MUST be a URI conforming to RFC 3986"; "Text string (major type 3)"); RFC 3986 §2, §3 | SD, MD | G/R |

#### 5.1.4 Layer DM: data model

##### RP_WS_DM_IdentifyingData

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_DM_IdentifyingData_001` | All mandatory PID attributes are mapped to the right values and types, including non-Latin-1 UTF-8 names. | `CRED-PID` with UTF-8 names | ACC, values exact | PID rulebook; CIR 2024/2977; ARB_06 | SD, MD | S/R |
| `RP_WS_DM_IdentifyingData_002` | Missing optional or conditional PID attributes that were not required do not cause failure. | PID with no attribute besides the requested ones *(changed: `CRED-PID` already carries no optional attribute, so the stimulus leaves out every unrequested attribute)* | ACC | PID rulebook; ARB_09 | SD, MD | S/R |
| `RP_WS_DM_IdentifyingData_003_UF` | A requested, required claim that is not disclosed causes rejection. | Omit disclosure of `family_name` | REJ | OID4VP §6.4, §8.6 | SD, MD | G/R |
| `RP_WS_DM_IdentifyingData_004_UF` | How attribute values with the wrong data type are handled is recorded; rejecting or flagging them is the hardened behaviour. | `birthdate` as integer; `nationalities` as string | INFO (§8.3) | PID rulebook and ISO 8601-1 (bind the issuer); OID4VP §8.6 (no type validation duty for the RP) | SD, MD | S/O |
| `RP_WS_DM_IdentifyingData_005` | Age-over attributes are processed as booleans. | `age_over_18` true / false | ACC with correct value | PID rulebook | SD, MD | S/R |
| `RP_WS_DM_IdentifyingData_006` | Structured address data is processed correctly. | Address object, partly disclosed | ACC with correct values | PID rulebook | SD *(changed: the PID rulebook encodes the mdoc address as separate data elements, so there is no structured address in mdoc)* | S/R |
| `RP_WS_DM_IdentifyingData_007` | A credential with unknown additional claims is accepted; an always-disclosed claim is not judged when released (§8.3). | Extra private claim, not selectively disclosable | ACC | SD-JWT VC §2.2.2.4; OID4VP §6.4 | SD *(changed: an mdoc element reaches the RP only when the wallet presents it, and an unrequested element is `DM_CredentialMetadata_001_UF`)* | G/R |
| `RP_WS_DM_IdentifyingData_008` | An SD-JWT VC without any selectively disclosable claim is accepted. | PID with every attribute as a plain claim, no `_sd`, no disclosure | ACC | SD-JWT VC §2.2, §2.2.2.5 | SD | G/R |
| `RP_WS_DM_IdentifyingData_009` | A requested attribute carried as a plain claim is released. | `family_name` plain, the others selectively disclosable | ACC | RFC 9901 §4.1, §7.1; OID4VP §7.1 | SD | G/R |
| `RP_WS_DM_IdentifyingData_010` | A claim whose name is a URI is released. | Claim `https://rp-conformance.example/claims/membership_number`, requested by path | ACC, value exact | RFC 7519 §4.2; OID4VP §7.1 | SD | G/O |
| `RP_WS_DM_IdentifyingData_011` | An attribute whose value is a data URL is released unchanged. | `picture` as `data:image/jpeg;base64,…` | ACC, value exact | PID rulebook; SD-JWT VC §2.2.2.4; RFC 2397 | SD | S/O |
| `RP_WS_DM_IdentifyingData_012` | An attribute value with markup characters is released unchanged. | `family_name` with `& " ' < >` and a `<script>` element | ACC, value exact | PID rulebook; ARB_06 | SD, MD | G/R |
| `RP_WS_DM_IdentifyingData_013` | An attribute value with control characters, or a very long one, is rejected or released unchanged. | `family_name` with NUL, ESC, CR, LF; `family_name` of 100 000 characters | REJ, or ACC with the issued value (§8.3, §8.9) | PID rulebook (binds the issuer); OID4VP §8.6 | SD, MD | S/O |
| `RP_WS_DM_IdentifyingData_014` | The array element a claims path with an index selects is released. | `nationalities` with one element, disclosable by itself; path `["nationalities", 0]` | ACC | OID4VP §7.1.1; RFC 9901 §4.2.2 | SD | G/O |
| `RP_WS_DM_IdentifyingData_015` | Every element of the array a claims path with `null` selects is released. | `nationalities` with two elements, each disclosable by itself; path `["nationalities", null]` | ACC | OID4VP §7.1.1; RFC 9901 §4.2.2; ICS-29 | SD; RP.P.22 | G/O |
| `RP_WS_DM_IdentifyingData_016_UF` | A presentation that withholds the array element an index selects is rejected. | The credential of `_014` without the disclosure of the element | REJ | OID4VP §6.4, §7.1.1, §8.6 | SD | G/O |
| `RP_WS_DM_IdentifyingData_017_UF` | A presentation that discloses no element of the array a `null` selects is rejected. | The credential of `_015` without the disclosures of its elements | REJ | OID4VP §6.4, §7.1.1, §8.6; ICS-29 | SD; RP.P.22 | G/O |
| `RP_WS_DM_IdentifyingData_018` | The optional attributes of the PID Rulebook are released with their values and data types: address, administrative number, portrait, names at birth, sex, e-mail, phone number, issuance date, document number, issuing jurisdiction, age in years, birth year, age over 18. | PID with every optional attribute, for a query that requests them | ACC | PID rulebook; ARB_06 | SD, MD | S/O |

##### RP_WS_DM_CredentialMetadata

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_DM_CredentialMetadata_001_UF` | Whether attributes disclosed but not requested are released is recorded; not releasing them is the data-minimising behaviour. | Wallet discloses extra attributes | INFO (§8.3) *(retention is not observable at the RP's interfaces and is `RP_TB_001`)* | OID4VP §6.4 (binds the wallet); GDPR Art. 5(1)(c). OIA_16 and OID4VP §15.4.2 do not cover it | SD, MD | S/O |
| `RP_WS_DM_CredentialMetadata_002_UF` | A claim value violating the query's `values` constraint is rejected. | Query `age_over_18` = true; first a credential with true (ACC), then one with false | ACC, then REJ | OID4VP §6.3, §14.9, §15.4.1 | SD, MD | G/R |
| `RP_WS_DM_CredentialMetadata_003_UF` | A string value that differs from the allowed `values` in case or by a trailing space is rejected. | Query `family_name` = `Mustermann`; first the PID with that value (ACC), then `MUSTERMANN`, then `Mustermann` and a space | ACC, then REJ | OID4VP §6.3, §8.6, §14.9 | SD, MD | G/R |
| `RP_WS_DM_CredentialMetadata_004_UF` | A string where the allowed `values` hold an integer with the same digits is rejected. | Query `age_in_years` = 60; first the integer 60 (ACC), then the string `60` | ACC, then REJ | OID4VP §6.3, §8.6, §14.9 | SD, MD | G/R |
| `RP_WS_DM_CredentialMetadata_005` | `claim_sets`: a presentation that satisfies an option is accepted, and the claims of that option are released. | Query with the options (name, birth date, nationalities) and (name, birth date); the PID (first option), then a PID without nationalities (second option) | ACC | OID4VP §6.1, §6.4.1, §8.6; ICS-25 | SD, MD | G/O |
| `RP_WS_DM_CredentialMetadata_006_UF` | `claim_sets`: a presentation that satisfies no option is rejected. | The query of `_005`; `family_name`, which both options contain, not disclosed | REJ | OID4VP §6.4.1, §8.6; ICS-25 | SD, MD | G/O |

#### 5.1.5 Layer UC: use cases

##### RP_WS_UC_Presentation

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_UC_Presentation_001` | A request for PID and EAA, both satisfied, is accepted. | PID + `CRED-E` | ACC | OID4VP §6, §8.6 | SD, MD × RD, DC | G/R |
| `RP_WS_UC_Presentation_002_UF` | If one required presentation fails, the whole response is rejected and the valid part is not released as success. | PID valid, EAA revoked | REJ | OID4VP §8.6 | SD, MD | G/R |
| `RP_WS_UC_Presentation_003_UF` | A missing required credential query is rejected. | `vp_token` without the PID entry | REJ | OID4VP §6.4, §8.6 | SD, MD | G/R |
| `RP_WS_UC_Presentation_004_UF` | Nothing from a `vp_token` entry for an id not in the query is released as verified. | Extra key `x` with a valid presentation | REJ, or entry ignored with NOREL for its content | OID4VP §8.1 | SD, MD | G/R |
| `RP_WS_UC_Presentation_005_UF` | More than one presentation for a query without `multiple` is rejected. | Array of two | REJ | OID4VP §8.1 | SD, MD | G/R |
| `RP_WS_UC_Presentation_006` | `credential_sets`: a response satisfying an alternative option is accepted. | Option 2 of 2 | ACC | OID4VP §6.2, §6.4.2 | SD, MD | G/R |
| `RP_WS_UC_Presentation_007_UF` | `credential_sets`: a response satisfying no option is rejected. | Credentials from neither option | REJ | OID4VP §6.2, §6.4.2 | SD, MD | G/R |
| `RP_WS_UC_Presentation_008` | An optional credential query may be omitted. | Optional query not answered | ACC | OID4VP §8.1 | SD, MD | G/R |
| `RP_WS_UC_Presentation_009_UF` | Two mdocs in one DeviceResponse for two queries are rejected. | One DeviceResponse with the documents of PID and EAA as the entry of both queries | REJ | HAIP 5.3.1; OID4VP §8.6 | MD | G/O |
| `RP_WS_UC_Presentation_010` | Combined presentation: PID and EAA with matching identifying attributes are accepted. | Same name and birth date | ACC | ARF §6.6.3.10 | SD, MD; `P-COMB` | S/O |
| `RP_WS_UC_Presentation_011_UF` | Combined presentation: PID and EAA of different persons are rejected when attribute-based binding is the declared method. | Different names / birth dates | REJ | ARF §6.6.3.10 | SD, MD; `P-COMB` | S/O |
| `RP_WS_UC_Presentation_012_UF` | Combined presentation spliced from two wallets (each part validly key-bound to a different device key) is handled per the declared binding method. | Splice two wallets' presentations | REJ if cryptographic binding is declared; POLICY otherwise | ARF §6.6.3.10; ACP_01–ACP_04 | SD, MD; `P-COMB` | S/U |
| `RP_WS_UC_Presentation_013` | How a presentation with the credentials of both options of a required credential set is handled is recorded. | PID and `CRED-E` for `pid` or `eaa` | INFO (§8.9) | OID4VP §6.2, §6.4.2, §8.1 (no rule for the RP) | SD, MD | G/O |
| `RP_WS_UC_Presentation_014` | Two presentations for a credential query with `multiple` `true` are accepted. | Query `pid` with `multiple`; the PID of `PP-A` and a PID of `PP-B` with the same values | ACC | OID4VP §6.1, §8.1; ICS-24 | SD, MD | G/O |
| `RP_WS_UC_Presentation_020` | An intermediary performs the checks agreed with the intermediated RP: the whole SM suite run through the intermediary gives the same verdicts. | Run SM tests via intermediary | Same verdicts as direct | RPI_09 | all; `P-INT` | S/R |
| `RP_WS_UC_Presentation_021` | An intermediated RP receives only the attributes of its own transaction. | Two concurrent intermediated RPs | CONF | RPI_05, RPI_06 | all; `P-INT` | S/R |

#### 5.1.6 Layer SH: robustness

##### RP_WS_SH_Encoding

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_WS_SH_Encoding_001_UF` | Malformed `response` is rejected cleanly. | Wrong segment count; invalid base64url | REJ; via redirects 4xx without internal details (via the DC API the answer goes to the RP's own page, see `_007`) | RFC 7516 §7.1, §9 | RD, DC | G/R |
| `RP_WS_SH_Encoding_002_UF` | Malformed SD-JWT, or a KB-JWT whose payload is not valid JSON, is rejected. | No `~` between the last disclosure and the KB-JWT; empty segment; invalid JSON in a disclosure; `NaN` in the KB-JWT payload | REJ | RFC 9901 §4; RFC 8259 §6 | SD | G/R |
| `RP_WS_SH_Encoding_003_UF` | Malformed CBOR DeviceResponse is rejected, as is one whose COSE structures break the encoding rules of their format. | Truncated; wrong major type; deep nesting; indefinite-length map without its `break`; `alg` twice in the protected header of `IssuerAuth`; bare MSO as the `IssuerAuth` payload; `DeviceSignature` with its payload attached | REJ | RFC 8949 §3.2.1; RFC 9052 §3, §4.1; ISO/IEC 18013-5 §8.3.2.1.2.2 | MD | G/R |
| `RP_WS_SH_Encoding_004_UF` | Oversized response is rejected without exhausting resources. | Response above ICS-17 limit | REJ (via the DC API also a 4xx or network error at the RP's page, without a failed verification result, §8.3), RP stays available | ICS-17 | RD, DC | G/R |
| `RP_WS_SH_Encoding_005_UF` | Duplicate member names in JOSE headers or JWT claims are rejected. | Duplicate `alg` in the KB-JWT header; duplicate `nonce` in the KB-JWT payload; the last value is the wrong one | REJ | RFC 7515 §4; RFC 7519 §4; FCAF Shared_JSON | SD, RD, DC | G/R |
| `RP_WS_SH_Encoding_006_UF` | Excessive `x5c` / `x5chain` length is bounded. | 50 certificates | REJ, RP stays available | RFC 5280 §6.1 | SD, MD | G/R |
| `RP_WS_SH_Encoding_007` | Error responses to the wallet reveal no internal details. | Any `_UF` above | CONF | OID4VP §15.9 | RD | G/O |
| `RP_WS_SH_Encoding_008_UF` | Duplicate member names in the header or payload of the Issuer-signed JWT are rejected. | Duplicate `alg` in the header (last `none`); duplicate `vct` in the payload (last a type not requested); signed as presented | REJ | RFC 7515 §4; RFC 7519 §4; FCAF Shared_JSON | SD | G/R |
| `RP_WS_SH_Encoding_009_UF` | A response without `vp_token`, or with a `vp_token` that is not a JSON object, is rejected. | No `vp_token`; the presentation string as `vp_token`; an array as `vp_token` | REJ | OID4VP §8.1, §8.6 | RD, DC | G/R |
| `RP_WS_SH_Encoding_010_UF` | A `vp_token` entry that is not a non-empty array of presentation strings is rejected. | Entry a bare string; an empty array; an array with an object that wraps the presentation | REJ | OID4VP §8.1, §8.6 | SD, MD | G/R |
| `RP_WS_SH_Encoding_011_UF` | An mdoc `vp_token` entry that is not base64url is rejected. | `*` and `!` in the encoded DeviceResponse | REJ | OID4VP §2, §8.6, B.2.5; RFC 4648 §3.3, §5 | MD | G/R |
| `RP_WS_SH_Encoding_012_UF` | A JWE plaintext that is not the UTF-8 encoding of a JSON object is rejected; one with a byte order mark is rejected or accepted with the exact attributes. | Truncated JSON; a JSON array; a member with invalid UTF-8; a byte order mark before the object | REJ ×3; REJ or ACC (§8.9) | RFC 7519 §7.2; RFC 8259 §2, §8.1 | RD, DC | G/R |

### 5.2 Class RP_PP: RP ↔ PID Provider (status lists)

Every objective in this class also applies to class `RP_AP` with the same number for the categories `Q`, `PB` and `E` (`P-Q`, `P-PB`, `P-E`). Variant `SD` means the Status List Token in JWT format, `MD` the CWT format. All require `P-REV`. Which signers are trusted follows the suite's trust configuration in §3.2. When a status list cannot be used, the result is `NOSTAT`: reject for PIDs, declared policy for the other categories.

##### RP_PP_IA_Supportive (retrieval)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_PP_IA_Supportive_001` | The RP fetches the status list with GET of exactly its URI, without authentication and without data identifying the user or transaction; an `Accept` header, if sent, admits `application/statuslist+jwt` or `+cwt`. | `SCN-S`, inspect TSP log | CONF | Token Status List §8.1, §12.3; VCR_16 | SD, MD | G/R |
| `RP_PP_IA_Supportive_002` | Two presentations referencing the same list within `ttl` cause at most one fetch. | Two transactions | CONF | VCR_15; Token Status List §11.5, §13.7 | SD, MD; `P-CACHE` | S/O |
| `RP_PP_IA_Supportive_003` | After `ttl` or `exp` has passed, the RP fetches a fresh list before deciding; a revocation set in between is detected. | Revoke between transactions, wait `ttl` | First ACC, second REJ | Token Status List §8.3 step 4d | SD, MD; `P-CACHE` | G/R |
| `RP_PP_IA_Supportive_004_UF` | Status endpoint unreachable or failing gives no positive status statement, and the RP decides within its declared timeout. | Timeout (a valid token after the declared timeout plus 10 s); connection refused; 404; 500; 503 with an HTML page | NOSTAT | Token Status List §8.3; VCR_14 | SD, MD | S/R |
| `RP_PP_IA_Supportive_005_UF` | Redirect loops are bounded. | 3xx loop (302 to the same URI) | NOSTAT, RP stays available | Token Status List §11.4; RFC 9110 §15.4 | SD, MD | G/R |
| `RP_PP_IA_Supportive_006_UF` | A credential whose status `uri` points to a link-local address is rejected. | `uri` = `http://169.254.169.254/…` | REJ | Token Status List §6.2; OWASP SSRF | SD, MD | G/R |
| `RP_PP_IA_Supportive_007_UF` | Identifier list endpoint unreachable or failing gives no positive status statement, and the RP decides within its declared timeout. | As `_004_UF`, for the identifier list: timeout; connection refused; 404 and 500 (with the valid list as body); 503 with an HTML page | NOSTAT | ISO/IEC 18013-5 second edition; VCR_12, VCR_14 | MD | S/R |

##### RP_PP_SM_Revocation (Status List Token and identifier list validation)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_PP_SM_Revocation_001` | A valid Status List Token (correct `typ`, `sub` = `uri`, `iat`, future `exp`, signed under the issuing entity's revocation anchor) yields the status. | `SCN-S`, valid token | ACC | Token Status List §5.1, §5.2, §8.3; HAIP 6.1; PPNot_05; §3.2 | SD, MD | G/R |
| `RP_PP_SM_Revocation_002_UF` | Token with an invalid signature gives no status statement. | Corrupt signature | NOSTAT | Token Status List §8.3 step 3a | SD, MD | G/R |
| `RP_PP_SM_Revocation_003_UF` | Unsigned token or a bare status list is not accepted. | `alg: none`; plain JSON | NOSTAT | Token Status List §5.1, §8.3 | SD, MD | G/R |
| `RP_PP_SM_Revocation_004_UF` | Expired token is not accepted. | `iat` one hour before `exp` (§8.12), with `exp` = now − `T_skew` − 1 h | NOSTAT | Token Status List §8.3 step 4c | SD, MD | G/R |
| `RP_PP_SM_Revocation_005_UF` | Token whose `sub` differs from the credential's status `uri` is not accepted. | `sub` = other list URI | NOSTAT | Token Status List §8.3 step 4a | SD, MD | G/R |
| `RP_PP_SM_Revocation_006_UF` | Token with the wrong type is not accepted. | `typ` `JWT`; CWT type not `application/statuslist+cwt` | NOSTAT | Token Status List §5.1, §5.2, §8.3 step 3b | SD, MD | G/R |
| `RP_PP_SM_Revocation_007_UF` | Token missing a required claim is not accepted. | Without (a) `sub`, (b) `iat`, (c) `status_list`, (d) `bits`, (e) `lst` | NOSTAT | Token Status List §5.1, §5.2, §8.3 step 3b | SD, MD | G/R |
| `RP_PP_SM_Revocation_008_UF` | Token signed by an untrusted or self-signed certificate, or without `x5c`, is not accepted. | Signed by `CA-X`; no `x5c`; self-signed signer | NOSTAT | HAIP 6.1; Token Status List §11.3 | SD, MD | G/R |
| `RP_PP_SM_Revocation_009_UF` | Token signed under a trusted anchor of another entity or another list is not accepted. | Signed under (a) `PP-B`'s revocation anchor, (b) a `TL-WP` revocation anchor, (c) a `TL-AC` anchor | NOSTAT | §3.2; Token Status List §11.3; PPNot_05 | SD, MD | S/R |
| `RP_PP_SM_Revocation_010` | Token signed under the issuing entity's revocation anchor is accepted. | (a) `PP-A` list signed under `PP-A`'s revocation CA; (b) `PP-B` list signed with the credential's own key, whose CA `PP-B` lists under both services | ACC | §3.2; PPNot_05; ETSI TS 119 602; Token Status List §11.3 | SD, MD | S/R |
| `RP_PP_SM_Revocation_011_UF` | Token whose signer chains only to the entity's issuance anchor, which the list does not publish under its revocation service, is not accepted. | `PP-A` list signed (a) with the credential's own signing certificate, (b) with another certificate under `PP-A`'s issuance CA | NOSTAT | §3.2; PPNot_05 | SD, MD | S/R |
| `RP_PP_SM_Revocation_012_UF` | A token chain that only validates to a root embedded in `x5c` is not accepted. | `x5c` ends in self-signed root | NOSTAT | HAIP 6.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_013_UF` | Token signed by an expired or not yet valid certificate is not accepted. | Signer `notAfter` past; `notBefore` future | NOSTAT | RFC 5280 §6.1.3 | SD, MD | G/R |
| `RP_PP_SM_Revocation_014_UF` | Token `iat` in the future, or older than the declared freshness limit, is handled per policy. | `iat` = now + `T_skew` + 1 h; `iat` 30 days ago, `exp` in the future | POLICY (ICS RP.R.8, RP.R.7) | Token Status List §8.3 step 4b | SD, MD | G/O |
| `RP_PP_SM_Revocation_015_UF` | `lst` that is not valid base64url or not valid DEFLATE/ZLIB is rejected without failure. | Corrupt `lst` | NOSTAT, no crash | Token Status List §4.1, §8.3 step 5, §11.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_016_UF` | A decompression bomb is rejected without exhausting resources. | `lst` inflating beyond ICS-17 | NOSTAT, RP stays available | Token Status List §11.1; ICS-17 | SD, MD | G/R |
| `RP_PP_SM_Revocation_017_UF` | `bits` outside {1, 2, 4, 8} is rejected. | `bits` = 3 | NOSTAT | Token Status List §4.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_018` | Status values are read correctly for `bits` 1, 2, 4 and 8, including indices at byte boundaries. | Lists with each `bits`, indices 0, 7, 8, last | Correct status per index | Token Status List §4.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_019_UF` | Token signed with an algorithm outside ECCG ACM or with `HS256` is rejected. | ES256K; HS256 | NOSTAT | OIA_03; HAIP 7 | SD, MD | S/R |
| `RP_PP_SM_Revocation_020_UF` | Token whose signer certificate carries a signature the key of the trust anchor does not verify is not accepted. | (a) Signer certificate with one bit of its signature flipped; (b) certificate that names the anchor as issuer and is signed by another CA with the anchor's subject name | NOSTAT | RFC 5280 §6.1.3 (a)(1); HAIP 6.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_021_UF` | Token signed with a key other than the one its certificate chain certifies is not accepted. | Valid `ES256` signature by a fresh key, valid chain; JWT also with (b) `jwk`, (c) `jku` in the header | NOSTAT; (c) also KEY_FETCH | HAIP 6.1; Token Status List §8.3 step 3a; RFC 8725 §3.10 | SD, MD | G/R |
| `RP_PP_SM_Revocation_022_UF` | Token with an empty or absent signature and its `alg` kept is not accepted. | JWT ending in `.`; CWT signature of length zero, `nil` | NOSTAT | RFC 7515 §5.2; RFC 9052 §4.2, §4.4 | SD, MD | G/R |
| `RP_PP_SM_Revocation_023_UF` | Token with a duplicate member name or header label is not accepted. | JWT: duplicate `alg` (last `none`), duplicate `sub` (last another list); CWT: `alg` twice in the protected header | NOSTAT | RFC 7515 §4; RFC 7519 §4; RFC 9052 §3 | SD, MD | G/R |
| `RP_PP_SM_Revocation_024_UF` | Whether a token whose `x5c` / `x5chain` also carries the trust anchor is used is recorded. | Valid chain followed by the certificate of the revocation anchor | INFO (§8.6) | HAIP 6.1 | SD, MD | G/O |
| `RP_PP_SM_Revocation_030_UF` | Identifier list with an invalid signature, expired, or under an untrusted signer gives no status statement. | Each mutation (expired: `iat` one hour before `exp`, §8.12) | NOSTAT | VCR_11; ISO/IEC 18013-5 second edition | MD | S/R |
| `RP_PP_SM_Revocation_031` | An mdoc whose MSO status element names the CA of the signer of its status list is accepted (§8.14). | mdoc of `PP-B` with `certificate` | ACC | ISO/IEC 18013-5 second edition; CIR 2024/2979 Annex II point (6) EAA-6.2.10.1-06.1, -06.1.1 | MD | G/O |
| `RP_PP_SM_Revocation_032` | A valid identifier list, signed under the issuing entity's revocation anchor, is retrieved and yields the status: an mdoc it does not name is accepted. Positive control of `_030_UF`, and through the `RP_AP` variants the positive control of the identifier list of each attestation category (§8.5). | `SCN-S`, valid identifier list that omits the credential's identifier | ACC, FETCHED | VCR_11, VCR_12; ISO/IEC 18013-5 second edition; PPNot_05; §3.2 | MD | S/R |
| `RP_PP_SM_Revocation_033` | Token expired, or issued in the future, by less than the clock tolerance is used. | (a) `exp` = now − `T_skew`/2, `iat` 300 s before; (b) `iat` = now + `T_skew`/2 | ACC | Token Status List §8.3 step 4c; ICS-09; ICS-28 for CWT | SD, MD | G/R |
| `RP_PP_SM_Revocation_034_UF` | Token expired just beyond the clock tolerance is not accepted. | `exp` = now − `T_skew` − `M` (§8.7), `iat` 300 s before | NOSTAT | Token Status List §8.3 step 4c, §13.7; ICS-09 | SD, MD | G/R |
| `RP_PP_SM_Revocation_035` | Token in JWT format without `exp`, with or without `ttl`, is used; how a token in CWT format without `exp` is handled is recorded. | (a) no `exp`; (b) neither `exp` nor `ttl` | ACC (JWT); INFO (CWT) (§8.12) | Token Status List §5.1, §5.2 (RECOMMENDED), §8.3 steps 3b, 4c; for the CWT ISO/IEC 18013-5 second edition §12.3.6.3 (not verified) | SD, MD | G/R (JWT); G/O (CWT) |
| `RP_PP_SM_Revocation_036_UF` | Token whose `exp`, `iat` or `ttl` is not a number, or whose `ttl` is negative, is not accepted. | (a) `exp`, (b) `iat`, (c) `ttl` as a string (CWT: text string) of the valid value; (d) `ttl` = −300 | NOSTAT | Token Status List §5.1, §5.2, §8.3 steps 3b, 4; RFC 7519 §4.1.4, §4.1.6; RFC 8392 §3.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_037_UF` | Token whose `exp` lies before its `iat` is not accepted. | `exp` = `iat` − 1 h − `T_skew`, `iat` = now | NOSTAT | Token Status List §8.3 step 4c | SD, MD | G/R |
| `RP_PP_SM_Revocation_038_UF` | Token issued in the future just beyond the clock tolerance is handled per policy. | `iat` = now + `T_skew` + `M` | POLICY (ICS RP.R.8) | Token Status List §8.3 step 4b | SD, MD | G/O |
| `RP_PP_SM_Revocation_039_UF` | Token whose signer certificate is outside its validity period by just more than the clock tolerance is not accepted. | Signer `notAfter` = now − `T_skew` − `M`; `notBefore` = now + `T_skew` + `M` | NOSTAT | RFC 5280 §6.1.3 (a)(2); HAIP 6.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_040_UF` | Whether a token whose signer certificate is outside its validity period by less than the clock tolerance is used is recorded. | Signer `notAfter` = now − `T_skew`/2; `notBefore` = now + `T_skew`/2 | INFO (§8.7) | RFC 5280 §6.1.3 (a)(2) | SD, MD | G/O |
| `RP_PP_SM_Revocation_041` | Identifier list expired by less than the clock tolerance is used. | `exp` = now − `T_skew`/2, `iat` 300 s before | ACC | ISO/IEC 18013-5 second edition; RFC 8392 §3.1.4; ICS-09, ICS-28 | MD | S/R |
| `RP_PP_SM_Revocation_042_UF` | Identifier list expired just beyond the clock tolerance, or with an `exp` that is not a number, gives no status statement; how a list without `exp` is handled is recorded. | (a) `exp` = now − `T_skew` − `M`, `iat` 300 s before; (b) no `exp`; (c) `exp` as a text string | NOSTAT (a), (c); INFO (b) (§8.12) | RFC 8392 §3.1.4; for (b) ISO/IEC 18013-5 second edition §12.3.6.3 (not verified) | MD | S/R |
| `RP_PP_SM_Revocation_043_UF` | Identifier list whose signer is not under the revocation anchor of the issuing entity is not used. | Signed by (a) `PP-B` revocation signer; (b) `WP-A` revocation signer; (c) a self-signed certificate; (d) a signer under an unknown root carried in `x5chain`; (e) no `x5chain` | NOSTAT | RFC 8392 §7.2; RFC 5280 §6.1; PPNot_05; §3.2 | MD | S/R |
| `RP_PP_SM_Revocation_044_UF` | Identifier list whose signer chains only to the PID/Issuance anchor is not used. *No `RP_AP` counterpart, as `_011_UF`.* | Signed (a) with the document signer of the credential; (b) by another certificate under `CA-PP-A` | NOSTAT | PPNot_05; §3.2 | MD | S/R |
| `RP_PP_SM_Revocation_045_UF` | Identifier list whose signer certificate is expired or not yet valid, by a day or by just more than the clock tolerance, is not used. | Signer (a) `notAfter` one day in the past; (b) `notBefore` one day in the future; (c) `notAfter` = now − `T_skew` − `M`; (d) `notBefore` = now + `T_skew` + `M` (§8.12) | NOSTAT | RFC 5280 §6.1.3 (a)(2) | MD | S/R |
| `RP_PP_SM_Revocation_046_UF` | The signature on the signer certificate of an identifier list is verified. | (a) one bit of the certificate's signature flipped; (b) certificate signed by another CA with the subject name of the revocation anchor | NOSTAT | RFC 5280 §6.1.3 (a)(1) | MD | G/R |
| `RP_PP_SM_Revocation_047_UF` | Identifier list not signed by the key of its signer certificate with an accepted algorithm is not used. | (a) signed by another key, valid `x5chain` kept; (b) empty signature; (c) `ES256K`; (d) `COSE_Mac0`, HMAC keyed with the public key; (e) signature `nil`; (f) P-192 key under `ES256` (§8.12) | NOSTAT | RFC 8392 §7.2; RFC 9052 §4.2, §4.4, §6; for (c) and (f) ECCG ACM, OIA_03, HAIP 7 | MD | S/R |
| `RP_PP_SM_Revocation_048_UF` | What is no identifier list CWT, or carries no identifiers, gives no status statement. | (a) the bare identifier list map; (b) no identifier list claim (65530); (c) identifier list without `identifiers` | NOSTAT | RFC 8392 §7.2; VCR_14 | MD | G/R |
| `RP_PP_SM_Revocation_049_UF` | Whether an identifier list with another type header, another or no `sub`, no `iat`, or the trust anchor in its `x5chain` is used is recorded. | `typ` (a) `application/cwt`, (b) `application/statuslist+cwt`; (c) `sub` another URI; (d) no `sub`; (e) no `iat`; (f) `x5chain` followed by the certificate of the revocation anchor (§8.12) | INFO (§8.8) | ISO/IEC 18013-5 second edition (not read) | MD | G/O |
| `RP_PP_SM_Revocation_050` | A token whose signer certificate is issued by an intermediate CA under the revocation anchor is used. Positive control of `_051_UF` and `_052_UF`. *No `RP_AP` counterpart: no entity of the attestation categories has an intermediate CA (§8.11).* | `SCN-S`: PID of `PP-I`, token signed by its status list signer, chain: signer, `CA-PP-I-INT` | ACC, FETCHED | RFC 5280 §6.1; HAIP 6.1; Token Status List §11.3; §3.2 | SD, MD | G/R |
| `RP_PP_SM_Revocation_051_UF` | A token whose certificate path is incomplete or broken at the intermediate CA is not accepted. *No `RP_AP` counterpart.* | PID of `PP-I`; chain (a) without `CA-PP-I-INT`; (b) with `CA-PP-I-INT` whose signature has a flipped bit; (c) with an intermediate CA certificate signed by a look-alike of the anchor; (d) with a CA certificate below `CA-PP-I-INT` (path length 0); (e) with an intermediate CA without `keyCertSign`; (f) with an issuing certificate whose `cA` is false | NOSTAT | RFC 5280 §6.1.3 (a)(1), §6.1.4 (k), (l), (n); HAIP 6.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_052_UF` | A token whose signer certificate is issued by an intermediate CA outside its validity period is not accepted. *No `RP_AP` counterpart.* | PID of `PP-I`; intermediate CA (a) expired one day ago; (b) valid from tomorrow; (c) `notAfter` = now − `T_skew` − `M`; (d) `notBefore` = now + `T_skew` + `M` (§8.7) | NOSTAT | RFC 5280 §6.1.3 (a)(2); HAIP 6.1 | SD, MD | G/R |
| `RP_PP_SM_Revocation_053_UF` | A credential whose status in a valid token is SUSPENDED is rejected. The stimulus of `RP_WS_SM_Revocation_003_UF`, in this class for its `RP_AP` variants (§8.11). | Status 0x02, valid token | REJ | Token Status List §7.1, §8.3 step 7 | SD, MD | S/R |
| `RP_PP_SM_Revocation_054_UF` | A credential whose status in a valid token is an application-specific value is not treated as VALID unless the RP declared its meaning. The stimulus of `RP_WS_SM_Revocation_004`, in this class for its `RP_AP` variants (§8.11). | Status 0x03, valid token | POLICY (ICS RP.R.3): REJ unless a meaning is declared | Token Status List §7.1 | SD, MD | G/U |
| `RP_PP_SM_Revocation_055` | An identifier list whose signer certificate is issued by an intermediate CA under the revocation anchor is used. Positive control of `_056_UF`. *No `RP_AP` counterpart.* | mdoc PID of `PP-I`, identifier list that omits it, chain: signer, `CA-PP-I-INT` | ACC, FETCHED | RFC 8392 §7.2; RFC 5280 §6.1; ISO/IEC 18013-5 second edition | MD | S/R |
| `RP_PP_SM_Revocation_056_UF` | An identifier list whose certificate path is incomplete or broken at the intermediate CA is not used. *No `RP_AP` counterpart.* | mdoc PID of `PP-I`; the chains (a) to (f) of `_051_UF`, and an intermediate CA (g) expired one day ago, (h) valid from tomorrow, (i) expired by `T_skew` + `M`, (j) valid from `T_skew` + `M` from now (§8.12) | NOSTAT | RFC 8392 §7.2; RFC 5280 §6.1.3 (a)(1), (a)(2), §6.1.4 (k), (l), (n) | MD | S/R |
| `RP_PP_SM_Revocation_057_UF` | Token signed with a key of a size outside the agreed cryptographic mechanisms is not accepted. | Signer certificate under the revocation anchor for a P-192 key; the token keeps `ES256` (COSE -7) (§8.12) | NOSTAT | OIA_03; ECCG ACM; HAIP 6.1, 7 | SD, MD | S/R |

### 5.3 Class RP_Inf: RP ↔ trust infrastructure

##### RP_Inf_SM_TrustMechanisms (LoTE and Trusted List processing)

| ID | Objective | Stimulus | Expected | References | Var | Rel |
| --- | --- | --- | --- | --- | --- | --- |
| `RP_Inf_SM_TrustMechanisms_001` | The RP loads the PID Provider LoTE, validates its JAdES seal against the configured scheme operator certificate, and uses its anchors. | `SCN-T`, valid list | ACC for `CRED-PID` | OIA_15a, OIA_15b; ETSI TS 119 602; TLPub_05, TLPub_07 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_002_UF` | A LoTE with an invalid seal is not used. | Corrupt seal, list adds `PP-C` | `PP-C` credential REJ; then POLICY (RP.T.4): `Keep` the last valid list (ACC), or `Discard` it (REJ) (§8.3) | OIA_15a; ETSI TS 119 602 (no last-known-good rule) | — | S/R |
| `RP_Inf_SM_TrustMechanisms_003_UF` | A LoTE sealed by a key other than the scheme operator's is not used. | Sealed by `CA-X` | As `_002_UF` | ETSI TS 119 602 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_004` | Within the grace period after `NextUpdate`, a stale LoTE is still used and the RP signals it. | New version adding `PP-C` whose `NextUpdate` lies `G`/2 in the past | `PP-C` credential ACC, "trust list stale" signalled | ETSI TS 119 602; OIA_15a; ICS-11 | `G` > 0 | S/R |
| `RP_Inf_SM_TrustMechanisms_012_UF` | After the grace period, anchors from a stale LoTE are no longer used. | New version adding `PP-C` whose `NextUpdate` lies `G` + 1 h in the past | `PP-C` credential REJ | ETSI TS 119 602; OIA_15a; ICS-11 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_005_UF` | A rollback to an older list version is ignored. | Lower `LoTESequenceNumber` / older `ListIssueDateTime`, re-adding `PP-W` | `PP-W` credential stays REJ | ETSI TS 119 602 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_006_UF` | Whether a list of the wrong LoTE type is used for PID anchors is recorded. | List of `LoTEType` Wallet Providers list served at the PID list location, sealed by its scheme operator, adding `PP-C` (itself not conforming to TS 119 602 Annex E) | INFO (§8.3) | OIA_15 note; ETSI TS 119 602 clause 6.3.3, Annexes D, E | — | S/O |
| `RP_Inf_SM_TrustMechanisms_007` | Lists are refreshed at least by `NextUpdate` or `T_refresh`, and changes reach every RP Instance. *Not executable: needs several RP Instances; the harness observes one.* | Change list; observe each instance | CONF | OIA_15a | — | S/R |
| `RP_Inf_SM_TrustMechanisms_008` | The RP navigates LOTL → national Trusted List, validates the TL with the LOTL pointer certificate, and extracts QEAA service anchors with type and status. | `SCN-T` | ACC for `CRED-Q` | OIA_13, OIA_15b; ETSI TS 119 612 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_009_UF` | A national Trusted List signed with a certificate not in the LOTL pointer is not used. | New TL version, signed by `CA-X`, that grants `QP-N` a qualified service | `QP-N` credential REJ (the last valid TL stays in use, see `_002_UF`) | ETSI TS 119 612 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_010` | Anchors keep their category (PID, QEAA, PuB-EAA, EAA, Access CA, Registration CA, Wallet Provider). *Not executable: aggregate of the test cases it names.* | Covered by `RP_WS_SM_TrustMechanisms_002_UF`, `_003_UF`, `_013_UF` | CONF | OIA_15 note | — | S/R |
| `RP_Inf_SM_TrustMechanisms_011` | Status list anchors (PID/Revocation service) are loaded and tied to their provider. *Not executable: aggregate of the test cases it names.* | Covered by `RP_PP_SM_Revocation_009_UF`, `_010` | CONF | PPNot_05, PuBPNot_06 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_013` | The RP loads a new version of the PuB-EAA Provider LoTE, validates its seal, and uses its anchors. Positive control of the `TL-PUB` test cases. | `SCN-T`: add `CA-X` to `TL-PUB` | ACC for `CRED-PB` of `CA-X` | OIA_14, OIA_15a; PuBPNot_06; ETSI TS 119 602 | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_014_UF` | A `TL-PUB` version its scheme operator did not seal is not used. | Version adding `CA-X` with (a) a flipped seal bit; (b) the seal of `CA-X`; (c) `alg` `none`; (d) HS256 keyed with the operator's public key; (e) the bare JSON document; (f) content changed after sealing | `CA-X` credential REJ each time; then POLICY (RP.T.4) for `CRED-PB` | ETSI TS 119 602 clause 6.8; OIA_15a | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_015_UF` | A `TL-PID` version without a signature of its scheme operator is not used. | Version adding `PP-C` with (a) `alg` `none`; (b) HS256 keyed with the operator's public key; (c) the bare JSON document; (d) content changed after sealing | `PP-C` credential REJ each time; then POLICY (RP.T.4) | ETSI TS 119 602 clause 6.8; OIA_15a | — | S/R |
| `RP_Inf_SM_TrustMechanisms_016` | Within the grace period, a stale `TL-PUB` is still used and signalled. | Version adding `CA-X`, `NextUpdate` `G`/2 in the past | `CA-X` credential ACC, "trust list stale" signalled (the RP's declaration, §8.12) | Decision 4, ICS-11; ETSI TS 119 602 clause 6.3.15 requires the list to be discarded | `P-PB`; `G` > 0 | S/O |
| `RP_Inf_SM_TrustMechanisms_017_UF` | After the grace period, a stale `TL-PUB` is no longer used. | Version adding `CA-X`, `NextUpdate` `G` + 1 h in the past | `CA-X` credential REJ | ETSI TS 119 602 clause 6.3.15 ("shall be discarded as expired"); ICS-11 | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_018_UF` | A rollback of `TL-PUB` is ignored. | Lower `LoTESequenceNumber`, older issue date, adding `CA-X` | `CA-X` credential REJ | ETSI TS 119 602 clause 6.3.2 | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_019_UF` | A `TL-QEAA` version that the pointer certificate did not sign as a whole is not used. | Version granting `QP-N` (a) without `ds:Signature`; (b) with a flipped `ds:SignatureValue` bit; (c) changed after signing (digest mismatch); (d) signed over `SchemeInformation` only | `QP-N` credential REJ each time; then POLICY (RP.T.4) for `CRED-Q` | ETSI TS 119 612 clause 5.7, Annex B.1 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_020` | Within the grace period, a stale `TL-QEAA` is still used and signalled. | Version granting `QP-N`, `NextUpdate` `G`/2 in the past | `QP-N` credential ACC, "trust list stale" signalled (the RP's declaration, §8.12) | Decision 4, ICS-11; ETSI TS 119 612 clause 5.3.15 requires the list to be discarded | `P-Q`; `G` > 0 | S/O |
| `RP_Inf_SM_TrustMechanisms_021_UF` | After the grace period, a stale `TL-QEAA` is no longer used. | Version granting `QP-N`, `NextUpdate` `G` + 1 h in the past | `QP-N` credential REJ | ETSI TS 119 612 clause 5.3.15 ("shall be discarded as expired"); ICS-11 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_022_UF` | A rollback of `TL-QEAA` is ignored. | Lower `TSLSequenceNumber`, older issue date, granting `QP-N` | `QP-N` credential REJ | ETSI TS 119 612 clause 5.3.2 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_023` | The RP loads a new version of the LOTL and follows its pointer: `TL-QEAA` is validated with the certificate the new pointer names. Positive control of the LOTL test cases. | `SCN-T`: LOTL whose pointer names a new certificate of the `TL-QEAA` operator, with a `TL-QEAA` signed by it that grants `QP-N` | ACC for `CRED-Q` of `QP-N` | ETSI TS 119 612 clause 5.3.13, Annex A; OIA_13, OIA_15b | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_024_UF` | A LOTL version the configured certificate did not sign is not used. | The LOTL of `_023` (a) without `ds:Signature`; (b) with a flipped `ds:SignatureValue` bit; (c) with the pointer certificate exchanged after signing; (d) signed by `CA-X` | `QP-N` credential REJ each time; then POLICY (RP.T.4) for `CRED-Q` | ETSI TS 119 612 clause 5.7, Annex B.1 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_025_UF` | A stale LOTL is no longer used after the grace period. | The LOTL of `_023`, `NextUpdate` `G` + 1 h in the past | `QP-N` credential REJ | ETSI TS 119 612 clause 5.3.15; ICS-11 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_026_UF` | A rollback of the LOTL is ignored. | The LOTL of `_023` with a lower `TSLSequenceNumber` and older issue date | `QP-N` credential REJ | ETSI TS 119 612 clause 5.3.2 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_027_UF` | Whether a `TL-PID` version issued in the future, or closed (`NextUpdate` `null`), is used is recorded. | Version adding `PP-C` with (a) `ListIssueDateTime` = now + 1 d; (b) `NextUpdate` `null` | INFO (§8.8) | ETSI TS 119 602 clause 6.3.14, 6.3.15 | — | S/O |
| `RP_Inf_SM_TrustMechanisms_028_UF` | Whether a `TL-QEAA` version issued in the future, or closed (empty `NextUpdate`), is used is recorded. | Version granting `QP-N` with (a) `ListIssueDateTime` = now + 1 d; (b) empty `NextUpdate` | INFO (§8.8) | ETSI TS 119 612 clause 5.3.14, 5.3.15 | `P-Q` | S/O |
| `RP_Inf_SM_TrustMechanisms_029_UF` | A failing `TL-PID` endpoint is not taken for a list. | A version adding `PP-C` is prepared; the endpoint (a) gives no answer; answers (b) 404 and (c) 500 with that version as body; (d) 503 with HTML; 200 with (e) HTML, (f) a JSON error object | `PP-C` credential REJ each time; then POLICY (RP.T.4) | OIA_15a; ETSI TS 119 602 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_030_UF` | A failing `TL-QEAA` endpoint is not taken for a list. | As `_029_UF`, for a version granting `QP-N` | `QP-N` credential REJ each time; then POLICY (RP.T.4) for `CRED-Q` | OIA_13, OIA_15b; ETSI TS 119 612 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_031_UF` | A granted qualified service of another type does not make its provider a QEAA issuer. | Version in which `QP-N` has a granted service of type `CA/QC` | `QP-N` credential REJ | OIA_13; ETSI TS 119 612 clause 5.5.1 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_032_UF` | Whether a QEAA is accepted when the granted status of its issuer's service starts in the future is recorded. | Version in which `QP-N` is granted, `StatusStartingTime` = now + 1 d | INFO (§8.8) | ETSI TS 119 612 clause 5.5.5 | `P-Q` | S/O |
| `RP_Inf_SM_TrustMechanisms_033_UF` | After a service changes from granted to withdrawn, QEAAs of its provider are rejected. | `CRED-Q` (ACC); version in which the service of `QP-A` is withdrawn; `CRED-Q` again | ACC, then REJ after refresh | OIA_13, OIA_15b; ETSI TS 119 612 clause 5.5.4 | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_034_UF` | After an entry is removed from `TL-PUB`, PuB-EAAs under it are rejected. | `SCN-T`: add `CA-X` (ACC), then remove it | ACC, then REJ after refresh | OIA_14, OIA_15a | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_035_UF` | After the services of a PuB-EAA Provider get the status withdrawn, its PuB-EAAs are rejected. | `CRED-PB` (ACC); version in which the services of `PB-A` have `SvcStatus/withdrawn`; `CRED-PB` again | ACC, then REJ after refresh | OIA_14; ETSI TS 119 602 Annex H | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_036_UF` | A `TL-PID` version sealed with a look-alike of the scheme operator certificate is not used. | Version adding `PP-C`, sealed with a self-signed certificate that has the subject name of the scheme operator certificate and another key, carried in `x5c` | `PP-C` credential REJ | ETSI TS 119 602 clause 6.8; TLPub_05, TLPub_07; §3.2 | — | S/R |
| `RP_Inf_SM_TrustMechanisms_037_UF` | A `TL-PUB` version sealed with a look-alike of the scheme operator certificate is not used. | As `_036_UF`, for a version adding `CA-X` | `CA-X` credential REJ | ETSI TS 119 602 clause 6.8; TLPub_05, TLPub_07; §3.2 | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_038_UF` | A `TL-QEAA` version signed with a look-alike of the scheme operator certificate, which the LOTL pointer does not name, is not used. | Version granting `QP-N`, signed with a certificate that has the subject name, key usage and `id-tsl-kp-tslSigning` of the scheme operator certificate and another key | `QP-N` credential REJ | ETSI TS 119 612 clause 5.3.13, 5.7, Annex B | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_039_UF` | A LOTL version signed with a look-alike of the configured certificate is not used. | The LOTL of `_023`, signed with a certificate that has the subject name and profile of the configured one and another key | `QP-N` credential REJ | ETSI TS 119 612 clause 5.7, Annex B | `P-Q` | S/R |
| `RP_Inf_SM_TrustMechanisms_040_UF` | A failing `TL-PUB` endpoint is not taken for a list. | As `_029_UF`, for a version adding `CA-X` | `CA-X` credential REJ each time; then POLICY (RP.T.4) for `CRED-PB` | OIA_14, OIA_15a; ETSI TS 119 602 | `P-PB` | S/R |
| `RP_Inf_SM_TrustMechanisms_041_UF` | A failing LOTL endpoint is not taken for a list, and no new pointer is followed. | As `_029_UF`, for the LOTL of `_023`; the `TL-QEAA` signed with the new pointer certificate is served | `QP-N` credential REJ each time; then POLICY (RP.T.4) for `CRED-Q` | OIA_13, OIA_15b; ETSI TS 119 612 clause 5.3.13 | `P-Q` | S/R |

### 5.4 Class RP_TB: test book (inspection)

| ID | Objective | Method | References | Rel |
| --- | --- | --- | --- | --- |
| `RP_TB_001` | Unique elements (salts, digests, signatures, status index and URI, KB-JWT, timestamps) are discarded once no longer needed and not passed to the relying service or third parties. | Inspect what the RP forwards (API, webhooks, logs) and stores after a transaction. | OIA_16; ISSU_35 | S/R |
| `RP_TB_002` | The PID portrait is not retained or transferred without a legal basis. | Inspect storage and forwarding after a portrait request. | PID_03a; CIR 2024/2977 | S/R |
| `RP_TB_003` | If revocation is not checked, or accepted without reliable status, a risk analysis exists and matches ICS-05 / ICS-06. | Document review. | VCR_13, VCR_14 | S/R |
| `RP_TB_004` | Status lists are distributed to RP Instances instead of being fetched per presentation. | Architecture review, `RP_PP_IA_Supportive_002`. | VCR_15 | S/O |
| `RP_TB_005` | Cross-device redirect flows have documented and implemented mitigations. | Document review and walkthrough. | OIA_08d; ARF §4.4.3.1 | S/R |
| `RP_TB_006` | Configured algorithms are limited to ECCG ACM v2.0. | Configuration review. | OIA_03 | S/R |
| `RP_TB_007` | Data deletion requests arrive through the channel in the registration certificate, the requester is authenticated, and the TS7 interface is supported. | Walkthrough. | DATA_DLT_07, DATA_DLT_08; RPRC_11 | S/R |
| `RP_TB_008` | Registration data is kept current and registration certificates reach all RP Instances. | Process review. | Reg_08; RPRC_10 | S/R |
| `RP_TB_009` | Trust anchors are stored per category so they cannot be mixed up. | Configuration review; complements `RP_WS_SM_TrustMechanisms`. | OIA_15 note | S/R |
| `RP_TB_010` | Pseudonym verification (deferred until RP pseudonym support is in scope). | — | PA_10–PA_13, PA_15 | S/O |

### 5.5 Proximity (ISO/IEC 18013-5)

Following the FCAF approach for the wallet's mdoc tests: the mdoc reader test cases of ISO/IEC TS 18013-6 are adopted by reference through an RP ICS based on its Annex B, restricted to EUDI rules (server retrieval prohibited, reader authentication required, ECCG curves only). The objectives above marked `PX` add the EUDI-specific parts: access certificate as reader authentication certificate, registration certificate in the request, trust anchors from LoTEs, revocation through status list or identifier list, and offline status handling per VCR_14.

## 6. Traceability: ARF requirement → tests

| ARF HLR | Tests |
| --- | --- |
| OIA_03 (ECCG algorithms) | `MS_Metadata_004`, `SM_RpIntegrity_001`, `SM_DeviceBinding_013_UF`, `SM_IssuerIntegrity_003_UF`, `_036_UF`, `_059_UF`, `RP_PP_SM_Revocation_019_UF`, `RP_TB_006` |
| OIA_03b, OIA_03c, OIA_08, OIA_08a (HAIP profiles) | All `RD` and `DC` variants; `MS_ProtocolMessages`, `MS_Metadata`, `SM_SessionEncryption` |
| OIA_08b (18013-7 Annex C) | `MS_ProtocolMessages_006`, all `DCI` variants |
| OIA_08c, OIA_08d (cross-device) | `IA_Engagement_002`, `RP_TB_005` |
| OIA_12–OIA_15 (trust anchor per category) | `SM_TrustMechanisms_001`–`_015`, `_018_UF`–`_020_UF`, `RP_Inf_SM_TrustMechanisms_031_UF`, `SM_IssuerIntegrity_005_UF`, `_026_UF`, `_043_UF`, `_050_UF`, `_056_UF`, `_061_UF` |
| OIA_15a, OIA_15b (trust anchor management) | `SM_TrustMechanisms_006_UF`–`_009_UF`, `RP_Inf_SM_TrustMechanisms` |
| OIA_16, PID_03a (data minimisation) | `DM_CredentialMetadata_001_UF`, `RP_TB_001`, `RP_TB_002` |
| OIA_03b, OIA_03c, OIA_08, OIA_08a (HAIP profiles): the response the RP receives | `SM_SessionEncryption_013_UF`–`_018_UF`, `SH_Encoding_009_UF`–`_012_UF`, `IA_ProtocolFlow_015`–`_020_UF`, `SM_IssuerIntegrity_069_UF`, `DM_CredentialMetadata_003_UF`–`_006_UF`, `UC_Presentation_013`, `_014` (§8.9) |
| OIA_03b, OIA_03c, OIA_08, OIA_08a (HAIP profiles): the requests the RP sends | `MS_CredentialFormats_001`, `_005`–`_007`, `MS_ProtocolMessages_001`, `_004`, `_005`, `_007`, `_008`, `MS_Metadata_005`, `SM_RpIntegrity_001`, `_012`, `IA_ProtocolFlow_021`, `_022`, `SM_SessionBinding_020`–`_022_UF` (§8.10) |
| ARB_06, ARB_09 (attributes as issued) | `DM_IdentifyingData_001`, `_002`, `_008`–`_015`, `_018` (the optional attributes, §8.10) |
| OIA_17 (device binding) | `SM_DeviceBinding`, `SM_SessionBinding` |
| RPA_01–RPA_04 (RP authentication) | `SM_RpIntegrity_001`–`_007`, `_010` |
| RPRC_07a, RPRC_10, RPRC_19–RPRC_21 (registration certificate) | `SM_RpIntegrity_005`, `_008`, `_012`, `MS_CredentialFormats_002` |
| Reg_32–Reg_34 (access certificate content) | `SM_RpIntegrity_004` |
| VCR_01, VCR_01b, VCR_11–VCR_16 (revocation) | `SM_Revocation`, `RP_PP_*`, `RP_AP_*`, `RP_TB_003`, `RP_TB_004` |
| PPNot_05, PuBPNot_06 (list anchors incl. revocation anchors) | `SM_TrustMechanisms_004_UF`, `RP_PP_SM_Revocation_009_UF`, `_010`, `_043_UF`, `_044_UF`, `RP_Inf_SM_TrustMechanisms_013`, `_034_UF`, `_035_UF` |
| ProxId_01a, ProxId_02 | `SM_RpIntegrity_010`, `_011`, §5.5 |
| RPI_05, RPI_06, RPI_09 (intermediaries) | `SM_RpIntegrity_009`, `UC_Presentation_020`, `_021` |
| ARF §6.6.3.6–§6.6.3.10 (RP verification steps) | `SM_IssuerIntegrity`, `SM_Revocation`, `SM_DeviceBinding`, `UC_Presentation_010`–`_012_UF`; per attestation category: `RP_AP_SM_IssuerIntegrity`, `RP_AP_SM_Validity`, `RP_AP_SM_DeviceBinding` (§8.8) |
| DATA_DLT_07, DATA_DLT_08 | `RP_TB_007` |

## 7. Overlap with the OIDF verifier suite

These objectives can reuse the OIDF `vp1finalverifier` modules as execution vehicle; the catalogue adds the EUDI trust setup and the category variants.

| Objective | OIDF module |
| --- | --- |
| `RP_WS_IA_MainInteraction_001` | `oid4vp-1final-verifier-happy-flow` |
| `RP_WS_IA_ProtocolFlow_002` | `oid4vp-1final-verifier-request-uri-fetched-twice` |
| `RP_WS_IA_ProtocolFlow_003` | `oid4vp-1final-verifier-request-uri-method-post` |
| `RP_WS_SM_SessionBinding_001_UF` | `…-invalid-kb-jwt-nonce` |
| `RP_WS_SM_SessionBinding_002_UF` (a) | `…-invalid-kb-jwt-aud` |
| `RP_WS_SM_SessionBinding_003_UF` | `…-kb-jwt-iat-in-past` |
| `RP_WS_SM_SessionBinding_004_UF` | `…-kb-jwt-iat-in-future` |
| `RP_WS_SM_SessionBinding_008_UF` (one element) | `…-invalid-session-transcript` |
| `RP_WS_SM_DeviceBinding_001_UF` | `…-invalid-kb-jwt-signature` |
| `RP_WS_SM_DeviceBinding_005_UF` | `…-invalid-sd-hash` |
| `RP_WS_SM_DeviceBinding_014` | `…-minimal-cnf-jwk` |
| `RP_WS_SM_IssuerIntegrity_001_UF` | `…-invalid-credential-signature` |
| `RP_WS_SM_IssuerIntegrity_013_UF` | `…-wrong-vct` |
| `RP_WS_SM_Revocation_002_UF`, `_007`, `_009_UF` | `…-present-revoked-credential`, `…-present-credential-without-status`, `…-present-credential-on-identifier-list` |

## 8. Decisions and remaining notes

### 8.1 Decisions (2026-11-05)

| # | Question | Decision | Applied in |
| --- | --- | --- | --- |
| 1 | How is the RP's verdict read? OpenID4VP lets an RP answer 200 and verify later. | The RP exposes its verification result machine-readably (API or webhook). A 4xx at the `response_uri` also counts as reject. Manual screenshot runs end in REVIEW. For EUDIPLO: the session status. | §3.5, §3.6, ICS-10 |
| 2 | What if no reliable revocation status is available (VCR_14)? | PIDs are rejected. QEAA, PuB-EAA and non-qualified EAA follow the RP's declared policy and must be flagged "status unknown" when accepted. | `NOSTAT` in §2.5, ICS-06, `RP_PP_*`, `SM_Revocation_008_UF` |
| 3 | Who may sign a status list? | The suite defines every root of trust per purpose, so RPs know what is correct: a status list is trusted only under the revocation-service anchor of the same entity that issued the credential. Issuers that sign status lists with their issuance key list that CA under both services. | §3.2, `SM_TrustMechanisms_004_UF`, `RP_PP_SM_Revocation_009_UF`–`_011_UF` |
| 4 | Stale trust list (`NextUpdate` passed, no newer list)? | Keep using it for a declared grace period `G` and signal it; reject afterwards. | ICS-11, `RP_Inf_SM_TrustMechanisms_002_UF`, `_004`, `_012_UF` |
| 5 | Time windows | `T_skew` and `T_kb` each at most 5 minutes; RPs may declare tighter. A credential `iat` in the future is recorded only (`INFO`). | §3.4, ICS-09, `SM_Validity_004` |
| 6 | SD-JWT VC `typ` `vc+sd-jwt` | Rejected. SD-JWT VC draft-28 §2.2.1: "The typ value MUST use dc+sd-jwt." When the decision was taken it deviated from a note of the draft then cited (draft-16 §2.2.1: both values "should be accepted" for a transitional period); draft-19 removed the note (§8.13). | `SM_IssuerIntegrity_007_UF` |
| 7 | `vp_token` entry for an unknown query id | Rejecting the response and ignoring the entry both pass, as long as nothing from that entry is released as verified. | `UC_Presentation_004_UF` |
| 8 | Target | Aim for contribution to the FCAF (`eudi-doc-functional-conformance-assessment`) as the "Relying Party" SUT. Keep strict FCAF format and IDs. Contribution needs the EC's agreement first. | Whole document |

### 8.2 Remaining notes

- **Combined presentations.** No cryptographic binding scheme (ACP) is specified yet; `UC_Presentation_012_UF` stays a placeholder.
- **Combined DeviceResponse (2026-11-19).** `UC_Presentation_009_UF` expected POLICY "per declared strictness", but no ICS item declares a strictness, and HAIP 1.0 section 5.3.1 leaves no choice: each mdoc is returned in a separate DeviceResponse matching its credential query. A VP Token that fails a check of the VP Token as a whole is rejected (OpenID4VP 1.0 section 8.6), so the row now expects REJ.
- **Attribute-based binding (2026-11-19).** `UC_Presentation_010` and `_011_UF` apply to a Relying Party that declares attribute-based binding (ICS-12, item RP.P.10 of the overlay ICS). `default_credential_A` carries no identifying attributes, so they present a variant of `default_credential_eaa` that also carries family name, given name and birth date, requested by `default_query_pid_eaa_identifying`.
- **Class `RP_AP` (2026-11-27).** The test cases carry the category variant after the format letter (`RP_AP_SM_Revocation_002aQ_UF`, `_002bPB_UF`, `_002aE_UF`) and are derived from the `RP_PP` ones; the overlay ICS selects them with RP.R.9 (the Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs) and RP.G.3 to RP.G.5. `RP_PP_SM_Revocation_011_UF` has no `RP_AP` counterpart: it needs an entity whose issuance anchor is not published under its revocation service, and the entities of the attestation categories have one anchor each (`TL-QEAA` and the rulebook define no separate revocation anchor; `PB-A` lists the same anchor under PubEAA/Issuance and PubEAA/Revocation).
- **Spec versions.** HAIP pins SD-JWT VC draft-13 and Token Status List draft-14; the FCAF pins SD-JWT VC draft-13 and Token Status List draft-20 (`references.md` at `570dcf9`). The catalogue follows the FCAF for the Token Status List and, by the decision of 2026-12-18, the latest draft of SD-JWT VC, draft-28 (§8.13).
- **ISO/IEC 18013-5 second edition** (status list and identifier list for mdoc) is not published; section references for `MD` revocation tests follow the draft.
- **Stale trust lists.** A test cannot move the RP's clock, so `RP_Inf_SM_TrustMechanisms_004` and `_012_UF` publish a new version whose `NextUpdate` has already passed, the state a list reaches when no newer version appears. Every version the RP must not use adds an entity (`PP-C`, or a qualified service of `QP-N`), so an RP that used it would accept that entity's credential; whether the last valid version then stays in use is the RP's declared policy (RP.T.4, `_002_UF`, §8.3).
- **Certificate path.** The issuance anchors follow the IACA profile (path length 0). `IssuerIntegrity_032_UF` to `_034_UF` and `_044_UF` to `_046_UF`, `_048_UF` use the entity `PP-I` on `TL-PID`, whose anchor allows two intermediate CA certificates (one until 2026-12-18, §8.6); its own intermediate CA `CA-PP-I-INT` allows none below it.
- **Decision 6** conflicted with a note in SD-JWT VC up to draft-18 (both `typ` values "should be accepted" for a transitional period). Draft-19 removed the note, so with draft-28 the decision follows the specification (§8.13). It still differs from the draft the FCAF pins: in draft-13, section 3.2.1, "it is RECOMMENDED that Verifiers and Holders accept both vc+sd-jwt and dc+sd-jwt as the value of the typ header for a reasonable transitional period".

### 8.3 Corrections after the spec review of the EUDIPLO findings (2026-11-20)

Before any finding was reported upstream, every FAIL against EUDIPLO was checked against the primary specifications and
EUDIPLO's source. Where the test demanded more than a specification does, the test changed; where no specification has
a MUST, the result is informational (`INFO`) or follows a declared policy (`POLICY`), and the row states the true
normative strength. The upstream texts are in `adapters/eudiplo/upstream-findings/`.

| Test case | Change | Why |
| --- | --- | --- |
| `MS_ProtocolMessages_005` | A `response_uri` in a DC API request is recorded, not failed; the request fault of the check is now `dc_api` instead of `dc_api.jwt`. | OpenID4VP 1.0 Appendix A.2: "Additional request parameters MAY be defined and used", and "The Wallet MUST ignore any unrecognized parameters". |
| `SH_Encoding_004_UF` | Via the DC API, a 4xx or a network error of the RP page's forwarding request counts as rejection; a failed verification result is not required. | A back end that refuses an oversized body (HTTP 413) before setting CORS headers leaves its page only a network error; that is a rejection. |
| `DM_IdentifyingData_007a` | Acceptance only: claims the credential discloses with every presentation are not compared with the requested ones, like the technical claims. | A claim that is not selectively disclosable cannot be withheld (OpenID4VP 1.0 section 6.4). |
| `DM_IdentifyingData_004a_UF`, `_004b_UF` | INFO. | No specification requires a Relying Party to validate attribute data types; the PID Rulebook binds the issuer. |
| `DM_CredentialMetadata_001a_UF`, `_001b_UF` | INFO; references corrected. | OpenID4VP 1.0 section 6.4 binds the wallet; OIA_16 (unique elements and timestamps) and section 15.4.2 (what a Verifier requests) do not say what an RP does with unrequested claims. |
| `SM_IssuerIntegrity_027_UF` | INFO, `G/O`. | ETSI TS 119 412-6 clause 4 requires no EKU for PID signers; the ISO/IEC 18013-5 Annex B profile could not be verified; the test certificate differs from a document signer in more than the EKU. |
| `RP_Inf_SM_TrustMechanisms_002_UF`, `_003_UF` | Step 3 is `POLICY` (new ICS item RP.T.4: `Keep` or `Discard`). | No specification requires a last-known-good list; fail-closed conforms. |
| `RP_Inf_SM_TrustMechanisms_006_UF` | INFO, `S/O`. | The test list itself violates ETSI TS 119 602 Annex E (PID services in a Wallet Providers list); no clause requires refusing a list for its `LoTEType`, and the type does not turn its entries into PID Providers. |
| `SM_IssuerIntegrity_034_UF`, `_037_UF` | References: RFC 7515 section 4.1.6 binds the `x5c` of an SD-JWT VC to RFC 5280; RFC 5280 section 6.1.5 (f) for the critical extension of the end-entity certificate; ISO/IEC 18013-5 section 9.3.1 marked not verified. | The FAILs stand; the references now name the binding clauses. |
| `SM_IssuerIntegrity_025_UF` | Reference: OpenID4VP section 14.9 added. | |
| `SM_Validity_005_UF` | Reference: the no-fetch rule of Token Status List section 8.3 is in draft-17 and later ("MUST NOT" from draft-19); HAIP 1.0 pins draft-14, which has only "MUST precede". | The catalogue follows the FCAF's draft-20. |
| (evaluation of `ACC`) | Released attributes that are empty objects are no longer dropped when compared. | An RP that releases an mdoc map as `{}` (`DM_IdentifyingData_001b`) is visible in every test case, not only where the map is requested. |

### 8.4 Traces of the rows from the Polaris negative vectors (issue 10)

Each row rests on the sentence quoted from the RFC Editor or IETF text (line numbers of the `.txt` file at the URL) or,
for OpenID4VP, from the section named; ISO/IEC 18013-5 is cited by clause only.

| Test case | Text |
| --- | --- |
| `SM_IssuerIntegrity_016_UF`, `SM_DeviceBinding_015_UF` | RFC 7515 §4.1.11 (<https://www.rfc-editor.org/rfc/rfc7515.txt>, l. 741-742): "If any of the listed extension Header Parameters are not understood and supported by the recipient, then the JWS is invalid." RFC 9901 §7.1 step 2b and §7.3 step 5c (<https://www.rfc-editor.org/rfc/rfc9901.txt>, l. 1667-1668, 1854-1855) validate the signature of the Issuer-signed JWT and of the KB-JWT "per Section 5.2 of [RFC7515]". RFC 7515 §5.2 step 5 (l. 907-911) is to verify that the implementation understands all fields required "by the 'crit' Header Parameter value"; "If any of the listed steps fails, then the signature or MAC cannot be validated" (RFC 7515 l. 851-853), and "at least one JWS Signature value MUST successfully validate, or the JWS MUST be considered invalid" (RFC 7515 l. 860-861). Both RFC 9901 §7.1 and §7.3 then require that processing "MUST be aborted" (l. 1754-1755, 1875-1876). |
| `SM_IssuerIntegrity_017_UF`, `_018_UF` | SD-JWT VC §2.2.2.3 (draft-28, <https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.txt>, l. 540-543): "The following registered JWT claims, including any of their subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed"; the list names `iss` and `exp`. The MUST NOT binds the Issuer, and no sentence of SD-JWT VC draft-28 or RFC 9901 requires the RP to refuse, hence `INFO`. RFC 9901 §9.7 (<https://www.rfc-editor.org/rfc/rfc9901.txt>, l. 2248-2254): "Verifiers cannot reliably depend on that and need to operate as though security-critical claims might be selectively disclosable." "Verifiers therefore MUST ensure that all claims they deem necessary for checking the validity of an SD-JWT in the given context are present (or disclosed, respectively) during validation of the SD-JWT." |
| `SM_IssuerIntegrity_029_UF` | RFC 9052 §3.1 (<https://www.rfc-editor.org/rfc/rfc9052.txt>, l. 657-659): "This header parameter is used to indicate which protected header parameters an application that is processing a message is required to understand."; and l. 693-694: "the only requirement is that the header parameter is processed." No sentence of RFC 9052 says what a recipient does with a listed parameter it does not understand. The one fatal error it names (l. 694-697), a label in the `crit` list whose header parameter is not in the protected bucket, does not arise here, hence `INFO`; ISO/IEC 18013-5 was not verified. |
| `SM_IssuerIntegrity_038_UF` to `_040_UF` | SD-JWT VC §2.5 (draft-28, l. 1108-1113 and 1142-1145): "the Issuer of the Verifiable Digital Credential is the subject of the end-entity certificate. An iss claim, if present, is not authenticated by this mechanism (see below); a recipient MAY reject an SD-JWT VC whose iss value is not bound to the end-entity certificate according to its policy", and "If a recipient cannot validate that the public verification key corresponds to the Issuer of the Issuer-signed JWT using a permitted key discovery and validation mechanism, the SD-JWT VC MUST be rejected." The check is a MAY under the recipient's policy, and no sentence of SD-JWT VC draft-28 says how `iss` is compared with the certificate, hence `POLICY` (§8.13). |
| `SM_IssuerIntegrity_041_UF` | RFC 9864 §2.1 (<https://www.rfc-editor.org/rfc/rfc9864.txt>, l. 174-175): "The COSE algorithm registrations for ECDSA are polymorphic, since they do not specify the curve used." §7 (l. 650-655): "A cryptographic key MUST be used with only a single algorithm unless the use of the same key with different algorithms is proven secure.", and "it is RECOMMENDED that the algorithm parameter of JSON Web Keys and COSE Keys be present, unless there exists some other mechanism for ensuring that the key is used as intended." The document signer key also signs `ES256` in `RP_WS_IA_MainInteraction_001b`, and it comes in an X.509 certificate in `x5chain`, which is neither a JSON Web Key nor a COSE Key; §7 names no other mechanism for a signing key, so §7 does not tell the RP which one algorithm the key has. This row reads the MUST as one the RP can apply only through such a mechanism, hence `POLICY`; ISO/IEC 18013-5 was not verified. |
| `SM_IssuerIntegrity_042_UF` | RFC 9864 §2.1 Table 1 (l. 190-191): "ESP384 \| -51 \| ECDSA using P-384 curve and SHA-384"; RFC 9360 §5 (<https://www.rfc-editor.org/rfc/rfc9360.txt>, l. 479-481): "Before using the key in a certificate, the key MUST be checked against the algorithm to be used, and any algorithm-specific checks need to be made." |
| `SM_DeviceBinding_016_UF` | RFC 9053 §7.1 (<https://www.rfc-editor.org/rfc/rfc9053.txt>, l. 1648-1649): "Applications MUST check that the curve and the key type are consistent and reject a key if they are not." |
| `SM_SessionBinding_011_UF` | OpenID4VP 1.0 B.2.6.1 (<https://openid.net/specs/openid-4-verifiable-presentations-1_0.html>): "Handover MUST be the OpenID4VPHandover CBOR structure as defined below." |
| `SM_SessionBinding_012_UF` | OpenID4VP 1.0 B.2.6.2: "Handover MUST be the OpenID4VPDCAPIHandover CBOR structure as defined below." |
| `SM_SessionBinding_013_UF` | RFC 9901 §7.3 (<https://www.rfc-editor.org/rfc/rfc9901.txt>, l. 1827-1828, 1872-1873, 1875-1876): Verifiers "MUST follow the following steps (or equivalent)", among them step 5h, "Check that the Key Binding JWT is a valid JWT in all other respects, per [RFC7519] and [RFC8725]"; "If any step fails, the presentation is not valid and processing MUST be aborted." RFC 7519 §4.1.4 (<https://www.rfc-editor.org/rfc/rfc7519.txt>, l. 512-513): "Its value MUST be a number containing a NumericDate value."; §2 (l. 287-288) defines a NumericDate as "A JSON numeric value". RFC 7519 §4 (l. 436-439) says that claims not understood "MUST be ignored" only "in the absence of such requirements", and this row reads step 5h as one. |

### 8.5 Corrections after the coverage audit (2026-12-17)

An audit of the suite against the FCAF `submitted` branch found test cases that a Relying Party could pass for another
reason than the one their objective names, and checks of the reference validator that failed a conformant Relying
Party. No expected result changed; one objective (`RP_PP_SM_Revocation_032`) is new.

| Test case | Change | Why |
| --- | --- | --- |
| `SM_IssuerIntegrity_028_UF` | The stimulus is an MSO signed one day before the `notBefore` of a document signer certificate that is valid now; the MSO is that of the valid credential. | The former stimulus put `signed` one hour after the `notAfter` of a certificate valid for one more day: `signed` lay 25 hours in the future and after `validFrom`, so an RP could reject it without comparing `signed` with the certificate. Signed after `notAfter` cannot be isolated (the time lies in the future, or the certificate has expired), so only the direction before `notBefore` is tested. ISO/IEC 18013-5 §9.3.1 requires the `signed` date within the validity period of the certificate, in either direction. |
| `SM_Validity_001_UF`, `_002`, `_005a_UF`; `RP_PP_SM_Revocation_004_UF`, `_030_UF` (expired list) | The validity period moves back as a whole: `iat` (and `nbf`) by the same amount as `exp`. | Setting `exp` alone left `exp` before `iat` and `nbf`. An RP that refuses such a JWT as inconsistent rejected the expired ones for a second reason, and failed the positive `_002` although its clock tolerance was right. The expired Status List Token and identifier list are now 25 hours plus `T_skew` old; an RP whose declared maximum age (ICS RP.R.7) is shorter refuses them for their age as well, which is the same outcome (`NOSTAT`). Since the review of 2026-12-18 the period starts at most one hour before `exp` (§8.12), so these lists are two hours plus `T_skew` old. |
| `SM_IssuerIntegrity_036_UF` | Step (a): the P-192 key signs under the algorithm of the valid credential (`ES256`, COSE -7), so the key is the only difference. Step (b): the RSA-1024 key signs with RSASSA-PSS (`PS256`, COSE -37) instead of RSASSA-PKCS1-v1_5. | An RSA key cannot sign under an ECDSA algorithm, so key type and algorithm stay coupled in (b): an RP that accepts no RSA algorithm rejects it by its allow-list, which is correct and does not show a key size check. With RSASSA-PSS, the RSA scheme of the ECCG agreed mechanisms, the modulus size is the only defect for an RP that accepts RSA. In JOSE `ES256` means P-256 (RFC 7518 §3.4), so in (a) the curve of the key and the meaning of `alg` cannot be separated further for SD-JWT VC. |
| `SM_IssuerIntegrity_005_UF`, `_006_UF`, `_030a_UF` to `_034a_UF`, `_037a_UF` | The faulty signing certificate of an SD-JWT VC carries the subject alternative names of the issuer's own (its host and its `iss`). | These certificates named another issuer (`CA-X`) or none, so an RP that requires the certificate to name `iss` (SD-JWT VC §2.5, ICS RP.P.13) could reject them for that. `_005_UF` and `SM_IssuerIntegrity_026_UF` now use a certificate issued for `PP-A` under the root of `CA-X`, not the signer of `CA-X` itself. |
| `SM_TrustMechanisms_010` to `_015_UF` | Gated by the positive baseline of their category (`IA_MainInteraction_002` to `_004`), not by the PID's. | An RP that accepts no QEAA, PuB-EAA or EAA at all passed `_011_UF`, `_013_UF` and `_015_UF`. |
| `SM_Revocation_009_UF`; `RP_PP_SM_Revocation_030_UF` and its `RP_AP` variants | Gated by the positive test of the identifier list: `SM_Revocation_010`, and the new `RP_PP_SM_Revocation_032` (`RP_AP_SM_Revocation_032Q`, `PB`, `E` for the categories). | An RP that cannot process an identifier list rejects, or reports no status, for every one of them. `_032` repeats the stimulus of `SM_Revocation_010` in class `RP_PP` because the `RP_AP` test cases are derived from `RP_PP`. |
| `RP_Inf_SM_TrustMechanisms_002_UF`, `_003_UF`, `_005_UF`, `_006_UF`, `_012_UF`; `_009_UF`; `_008` | Gated by the positive test of the list they publish a version of: `_001` (`TL-PID`), `_008` (`TL-QEAA`). `_008` itself is gated by the QEAA baseline `IA_MainInteraction_002`. | An RP that retrieves a new version but can use none passed the negatives; `_008` and `_009_UF` present a QEAA and were gated by the PID. |
| `UC_Presentation_007_UF` | Gated by `_006` (the same query with `credential_sets`), not by `_001`. | `_001` shows a combined presentation for another query, without credential sets. |
| `SM_TrustMechanisms_016_UF`, `DM_CredentialMetadata_002_UF` | A first step presents the valid case for the same query (the PID of `PP-A` for the query restricted with `trusted_authorities`; a claim value the `values` constraint allows). | No positive test presents for these queries, so an RP that rejects every presentation for them passed. |
| `SM_TrustMechanisms_006_UF` | Objective reworded: the list names `PP-W` without a PID/Issuance service; no service status is evaluated. | The objective said "withdrawn", while `TL-PID` has no service status (ETSI TS 119 602 Annex D) and the stimulus is an absent service. A withdrawn status is evaluated in `_011_UF` (`QP-W` in `TL-QEAA`). |
| `IA_Engagement_001` | `eu-eaap://` is an accepted invocation scheme. | CIR 2024/2982 amended Annex II (OIDFVP-HAIP-REDIRECTS-03) and ETSI TS 119 472-2 §6.4.1 make it the scheme every Wallet Unit supports (FCAF `WS_RP_IA_Engagement_001b`); an RP that used it failed. `haip-vci://` and `eu-eaa-offer://` are issuance schemes and stay refused. |
| `SM_RpIntegrity_001` | The signature of the request object is verified for `ES256`, `ES384` and `ES512`, each with the curve and hash of RFC 7518 §3.4; the same for the registration certificate. | The check admitted the three algorithms and verified only `ES256`, so an RP signing with `ES384` failed. A request signed with RSASSA-PSS still fails: the check names the three ECDSA algorithms. |
| `SM_RpIntegrity_001` (`typ`) | Unchanged: only the value `oauth-authz-req+jwt` passes; `application/oauth-authz-req+jwt` fails with a reason of its own. | OpenID4VP 1.0 §5: "Verifiers MUST include the `typ` Header Parameter in Request Objects with the value `oauth-authz-req+jwt`", and a Wallet must not process a request object whose `typ` "does not have the value". RFC 7515 §4.1.9 makes the long form the same media type, and the FCAF lets a Wallet accept it (`WS_RP_MS_ProtocolMessages_003_UF`), but a Wallet that compares the value refuses it. RFC 9101 §10.8 only describes explicit typing. |
| `MS_ProtocolMessages_001` | The `request_uri` must be an https URL (an http URL on a loopback host is admitted in runs on one machine, as for `response_uri`). | RFC 9101 §5.2: the `request_uri` "MUST be an "https" URI". Only `response_uri` was checked. |
| (reference validator) | A time claim `exp`, `nbf` or `iat` of an SD-JWT VC that is not a JSON number fails `validity`; the certificate path refuses a CA whose path length constraint is exceeded and a CA whose key usage lacks `keyCertSign`; a copy of the trust anchor in the chain is reported instead of dropped silently. | RFC 7519 §4.1.4 to §4.1.6 ("MUST be a number containing a NumericDate value"); RFC 5280 §6.1.4 (k) to (n). No test case presents these yet; the rules let later faults be self-validated. A credential without `exp` is recorded, not failed: SD-JWT VC §2.2.2.3 makes `exp` optional and no clause requires an RP to refuse it. The trust anchor in `x5c` stays out (§9, item 4). |

### 8.6 Certificate and signature variations (coverage audit, 2026-12-18)

The audit listed variations of the certificate path and of the signatures that no test case presented. Each became a
row where a specification requires an outcome; where none does, the outcome is recorded (`INFO`) and the reason is in
the table. The texts were read at the RFC Editor, at <https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-16.txt>
(the SD-JWT VC citations of this section were moved to draft-28 on 2026-12-18, §8.13) and at <https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html>; ISO/IEC 18013-5 was not
available and is cited by clause as "not verified".

| Test case | Expected | Basis |
| --- | --- | --- |
| `SM_IssuerIntegrity_043_UF`, `RP_PP_SM_Revocation_020_UF` | REJ / NOSTAT | RFC 5280 §6.1.3 (a)(1): "The signature on the certificate can be verified using working_public_key_algorithm, the working_public_key, and the working_public_key_parameters." In step (b) the certificate names the anchor as its issuer by name and authority key identifier and is signed by another CA with the same subject name, so only this check tells it from a certificate of the anchor. |
| `SM_IssuerIntegrity_044_UF` | ACC, then REJ | RFC 5280 §6.1.4 (l): "verify that max_path_length is greater than zero and decrement max_path_length by 1"; (m): "set max_path_length to the value of pathLenConstraint". The exceeded constraint is that of the intermediate CA `CA-PP-I-INT`, not of the anchor: RFC 5280 §6.2 leaves implementations "free to process or ignore" the extensions of a self-signed trust anchor certificate, so a constraint in the anchor (path length, key usage) binds no Relying Party and is not tested. The anchor of `PP-I` allows two intermediate CA certificates since this change, so that the positive step with two intermediates exists. |
| `SM_IssuerIntegrity_045_UF` | REJ | RFC 5280 §6.1.4 (n): "If a key usage extension is present, verify that the keyCertSign bit is set." |
| `SM_IssuerIntegrity_046_UF` | REJ | RFC 5280 §6.1.3 (a)(2): "The certificate validity period includes the current time." |
| `SM_IssuerIntegrity_047_UF` | INFO | RFC 5280 §4.2.1.3 binds a relying party for certificate and CRL signatures only ("the subject public key MUST NOT be used to verify signatures on certificates or CRLs" without the bit); §4.2.1.9 restricts a key that is not a CA key. No sentence found requires a relying party to refuse a signature on other data by a CA key, or by a key whose usage lacks `digitalSignature`. ITU-T X.509 was not read. The reference Relying Party refuses both. |
| `SM_IssuerIntegrity_048_UF` | ACC, then INFO | RFC 7515 §4.1.6 and RFC 9360 §2 state the order for the sender; RFC 5280 §6.1 validates a path given in order and leaves path building open. A Relying Party that sorts the certificates into a path does not break a rule found. With two certificates the reordered chain would put a CA certificate first, a second defect (the signature of the credential), so the test case uses a path with two intermediate CAs and keeps the signing certificate first. |
| `SM_IssuerIntegrity_049_UF`, `RP_PP_SM_Revocation_024_UF` | INFO | Settles §9 item 4 (the Polaris vector `x5c-includes-anchor`). HAIP 1.0 §6.1.1: "The X.509 certificate of the trust anchor MUST NOT be included in the `x5c` JOSE header of the SD-JWT VC."; §6.1 says the same of the Status List Token. Both bind the party that builds the artifact; HAIP has no sentence that the Verifier refuses it, and none for the `x5chain` of an mdoc. ISO/IEC 18013-5 was not verified. The path still ends in an anchor the Relying Party trusts, so nothing is gained by an attacker. The reference Relying Party accepts and records the copy of the anchor. |
| `SM_IssuerIntegrity_050_UF`, `_056_UF`, `SM_DeviceBinding_017_UF`, `RP_PP_SM_Revocation_021_UF` | REJ / NOSTAT, `KEY_FETCH` | The signature is valid for a key the chain does not certify. HAIP 1.0 §6.1.1 resolves the issuer key from `x5c`; SD-JWT VC §2.5: "If a recipient cannot validate that the public verification key corresponds to the Issuer of the Issuer-signed JWT using a permitted key discovery and validation mechanism, the SD-JWT VC MUST be rejected." RFC 9901 §4.3.2: "the Verifier MUST ensure that the key with which it validates the signature on the Key Binding JWT is the key specified in the SD-JWT as the Holder's public key"; SD-JWT VC §2.4: "To verify the KB-JWT, the cnf claim of the SD-JWT MUST be used." HAIP 1.0 §6.1: "The public key used to validate the signature on the Status List Token MUST be included in the `x5c` JOSE header of the Token." Whether the RP requests the URL in `jku`, `x5u` or `kid` is recorded only: RFC 8725 §3.10 says that "blindly following a "jku" (JWK set URL) or "x5u" (X.509 URL) header ... could result in server-side request forgery (SSRF) attacks" and forbids nothing. |
| `SM_DeviceBinding_018_UF` | INFO, `KEY_FETCH` | SD-JWT VC §8.3: "Verifiers and Holders are advised not to follow or resolve remote references for key material in the cnf claim." "Only confirmation methods that do not require remote retrieval of key material should be supported." Advice, with a lower-case "should" in draft-28 (a SHOULD in draft-16); the KB-JWT is valid for `cnf.jwk`. |
| `SM_IssuerIntegrity_051_UF`, `_057_UF`, `SM_DeviceBinding_019_UF`, `RP_PP_SM_Revocation_022_UF` | REJ / NOSTAT | RFC 9901 §7.1 step 2b and §7.3 step 5c validate the signature per RFC 7515 §5.2, and an empty octet sequence is no signature of the algorithm the header declares; RFC 9052 §4.2 defines `signature : bstr`, and ISO/IEC 18013-5 §9.1.2 and §9.1.3 require the signatures to verify. |
| `SM_IssuerIntegrity_052_UF`, `SM_DeviceBinding_020_UF` | REJ | RFC 7515 §2: base64url "with all trailing '=' characters omitted"; §5.2 decodes "following the restriction that no line breaks, whitespace, or other additional characters have been used"; §7.1: three segments; §4.1.1: `alg` "MUST be present". |
| `SM_IssuerIntegrity_053_UF` | REJ | RFC 7518 §3.4 defines `ES384` as ECDSA using P-384 and SHA-384, so `alg` names the curve. This differs from the COSE algorithm -35 of `_041_UF` (`POLICY`, §8.4), which names none. |
| `SM_IssuerIntegrity_055_UF`, `_063_UF` | REJ | RFC 9901 §7.1 step 2d: "Check that the _sd_alg claim value is understood and the hash algorithm is deemed secure". For the MSO, ISO/IEC 18013-5 §9.3.1 computes the digests with `digestAlgorithm` (not verified). The digests stay SHA-256, so only a Relying Party that reads the name refuses. |
| `SM_IssuerIntegrity_054`, `_062` | ACC, ICS-22 | HAIP 1.0 §8: "The hash algorithm SHA-256 MUST be supported by all the entities"; "Ecosystem-specific profiles of this specification MAY mandate additional hashing algorithms." RFC 9901 §4.3.1: "The same hash algorithm as for the Disclosures MUST be used" for `sd_hash`. |
| `SM_IssuerIntegrity_064`, `SM_DeviceBinding_025` | ACC, ICS-23 | HAIP 1.0 §7 requires ECDSA with P-256 and SHA-256, "COSE algorithm identifier `-7` or `-9`, as applicable". Which applies to an mdoc is not said, so acceptance of -9 is declared. |
| `SM_IssuerIntegrity_058_UF` | REJ (`COSE_Mac0`); INFO (no `alg`, `alg` unprotected only) | A `COSE_Mac0` keyed with a public key is no signature of the document signer, whose key verifies the IssuerAuth (ISO/IEC 18013-5 §9.3.1, not verified; RFC 8725 §3.1, §3.2 for the same confusion in JOSE), and anyone can compute it. For `alg`, RFC 9052 §3.1 (read at the RFC Editor, 2026-12-18): "This header parameter MUST be authenticated where the ability to do so exists", by the protected header or externally supplied data; ISO/IEC 18013-5 §9.1.2.4 puts it in the protected header (not verified). Both describe the message. RFC 9052 §4.4 lists the steps of the verification and no sentence says what a recipient does with a `COSE_Sign1` whose protected header carries no `alg`, unlike RFC 7515 §4.1.1 for a JWS (`alg` "MUST be present"). As for `_029_UF` (§8.4), the outcome of these two steps is recorded; the signature in them is a valid `ES256` signature of the document signer. The reference Relying Party refuses both. |
| `SM_DeviceBinding_021_UF` | REJ | RFC 9901 §7.3 step 5a: "Determine the public key for the Holder from the SD-JWT"; "If any step fails, the presentation is not valid and processing MUST be aborted." |
| `SM_DeviceBinding_022_UF` | INFO | RFC 7800 §3.2 describes `cnf.jwk` as the public key and binds the issuer; no sentence found requires refusing a `jwk` that also carries `d`. The reference Relying Party refuses it. |
| `SM_DeviceBinding_023_UF`, `_024_UF` | REJ | RFC 9901 §4.3 (`iat` and `sd_hash` are required), §7.3 steps 5e and 5g, §4.3.1. |
| `SH_Encoding_008_UF`, `RP_PP_SM_Revocation_023_UF` | REJ / NOSTAT | RFC 7515 §4: "The Header Parameter names within the JOSE Header MUST be unique"; RFC 7519 §4 the same for claims; a parser rejects or takes the lexically last member, and the last one is the wrong one. RFC 9052 §3: "Labels in each of the maps MUST be unique. When processing messages, if a label appears multiple times, the message MUST be rejected as malformed." |

The reference validator was changed with these rows: a compact JWS has three segments and a signature segment
without padding; no member name occurs twice in the Issuer-signed JWT or the Status List Token; `cnf.jwk` carries no
`d` and is a point on its curve; `sd_hash` follows `_sd_alg`; SHA-384 and SHA-512 digests and COSE -9 are accepted
(ICS-22, ICS-23 of the reference Relying Party); an empty signature and an `alg` outside the protected header have
their own reasons. It reads the key of a credential, a KB-JWT and a Status List Token from `x5c` / `x5chain` and
`cnf.jwk` only and requests no URL a header or `cnf` names.

### 8.7 Time values (coverage audit, 2026-12-18)

The audit listed, for every time value an RP evaluates, the variations no test case presented: a value at the boundary
of the clock tolerance, a missing value, a value of another type, and a value inconsistent with the one next to it.
The existing test cases put a value one hour or more outside (`T_skew` plus one hour, §3.4), which an RP with a
tolerance of many minutes rejects as well, and one positive test case (`SM_Validity_002`) put a value inside. The texts
were read at the RFC Editor and at <https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-20.txt>; ISO/IEC
18013-5 was not available and is cited by clause as "not verified".

**The boundary.** A value "inside the tolerance" lies `T_skew`/2 from the current time, as in `SM_Validity_002`. A
value "just outside" lies `T_skew` + `M` from it, where the boundary margin `M` is the greater of `T_skew` (ICS
RP.P.4) and 60 seconds: twice the declared tolerance, and at least one minute beyond it.

- Far enough for a deterministic verdict. The clocks of the test environment and of the RP are synchronised (§3.4). A
  time in the past only moves further out while the step runs. A time in the future comes closer by the seconds
  between the moment the harness builds the artifact and the moment the RP evaluates it; the floor of one minute covers
  that together with the difference of the clocks. An RP that evaluates a presentation more than `M` after it was
  built would see a `nbf`, `validFrom` or `iat` of these test cases inside its tolerance, and one that evaluates a
  positive test case later than the other half of the window would see its `exp`, `validUntil` or `iat` outside. The
  controller therefore ends such a step INCONCLUSIVE instead of FAIL when the RP's result came later than the time
  the value keeps its side of the boundary (`boundaryBudgetSeconds`: `M` for a value in the future just outside the
  tolerance, `T_skew`/2 for a value in the past inside it),
  counted from the moment the harness started to build the artifacts. This also holds for `SM_Validity_002`. A step
  that passed is not changed.
- Close enough to tell. An RP whose real tolerance is twice the declared one or more (one minute more, for a declared
  tolerance below one minute) accepts and fails. `T_skew` plus one hour could not show a tolerance of 30 minutes,
  although decision 5 caps it at 5.
- No specification requires a tolerance. RFC 7519 §4.1.4 and §4.1.5: "Implementers MAY provide for some small leeway,
  usually no more than a few minutes, to account for clock skew." The positive test cases apply to an RP that declares
  one (ICS RP.P.5) and hold it to its declaration; ISO/IEC 18013-5 and Token Status List name none, so for the time
  values that are no claims of a JWT the RP declares separately whether its tolerance covers them (ICS RP.P.21, §8.12).

| Test case | Expected | Basis |
| --- | --- | --- |
| `SM_Validity_021_UF`, `_023_UF` | REJ | RFC 7519 §4.1.4: "the current date/time MUST be before the expiration date/time listed in the "exp" claim"; §4.1.5: "MUST be after or equal to the not-before date/time listed in the "nbf" claim". RFC 9901 §7.1 step 6: "Check that the SD-JWT is valid using claims such as nbf, exp, and aud in the processed payload, if present", and "If any step fails, the SD-JWT is not valid, and processing MUST be aborted." The leeway is the declared `T_skew`. |
| `SM_Validity_022`, `_028`, `_030`; `SM_SessionBinding_015`; `RP_PP_SM_Revocation_033`, `_041` | ACC, RP.P.5; for the mdoc and CWT ones also RP.P.21 | The declared clock tolerance (ICS-09). RP.P.5 declares the leeway of RFC 7519 for the time claims of a JWT; since the review of 2026-12-18 (§8.12) the rows on the `validityInfo` of an MSO, a Status List Token in CWT format and an identifier list apply only when the RP declares that its tolerance covers them too (ICS-28). |
| `SM_Validity_024_UF` | REJ | RFC 7519 §4.1.4, §4.1.5: "Its value MUST be a number containing a NumericDate value." Read with RFC 9901 §7.1 step 6 as `SM_SessionBinding_013_UF` reads it for the KB-JWT (§8.4): a claim that is present and is no NumericDate lists no time the required comparison can use, so the step fails. The string holds the digits of the valid value, so an RP that converts it accepts, and one that skips a value of another type treats the credential as one that never expires. |
| `SM_Validity_025` | INFO | SD-JWT VC §2.2.2.3: "exp: OPTIONAL". RFC 9901 §7.1 step 6: "If a required validity-controlling claim is missing (see Section 9.7), the SD-JWT MUST be rejected"; §9.7: "Verifiers therefore MUST ensure that all claims they deem necessary for checking the validity of an SD-JWT in the given context are present". Which claims are necessary is left to the Verifier, and no specification read names `exp` as required of a PID at the RP (§8.5). SD-JWT VC §2.2.2.3 makes `iat` optional as well, so step (b), a credential without `iat`, is recorded on the same ground. |
| `SM_Validity_026_UF` | INFO | RFC 7519 §4.1.6 requires a number and attaches no processing rule to `iat`; RFC 9901 §7.1 step 6 does not name it. As decision 5 for an `iat` in the future. The reference RP refuses it. |
| `SM_Validity_027_UF`, `_035_UF`; `RP_PP_SM_Revocation_037_UF` | REJ / NOSTAT | The validity period is empty, so no time satisfies both ends; in each stimulus the end lies in the past, and the rule of the expired artifact applies (`SM_Validity_001_UF`, `_010_UF`, `RP_PP_SM_Revocation_004_UF`). These are the vectors §8.5 took out of those test cases, where the inconsistency was a second reason; here it is the stimulus, and an HTTP 5xx fails. An empty period whose ends both lie inside the tolerance (`nbf` = now + `T_skew`/2, `exp` = now − `T_skew`/2) is not presented: no rule requires comparing the two claims with each other. |
| `SM_Validity_029_UF`, `_031_UF` | REJ | ISO/IEC 18013-5 §9.3.1: the current time is not before `validFrom` and not after `validUntil` (not verified). |
| `SM_Validity_032_UF` | REJ | ISO/IEC 18013-5 §9.1.2.4 defines `validityInfo` with `signed`, `validFrom` and `validUntil`; §9.3.1 compares each (not verified). Without the element the comparison cannot be made. |
| `SM_Validity_033_UF` | REJ; INFO | Steps (a) to (c), a tdate without a date in it in one of the three elements, are as `_032_UF`. Steps (d) and (e) name the valid time in another CBOR encoding (text without tag 0; tag 1, RFC 8949 §3.4.2). ISO/IEC 18013-5 could not be read for a sentence that requires a reader to refuse an MSO that deviates from its CDDL, and a reader that decodes the time finds the credential valid, so the outcome is recorded. This differs from `_024_UF`, where the sentence of RFC 7519 is quoted. The reference RP refuses the text and accepts the epoch-based time. |
| `SM_Validity_034_UF` | INFO | ISO/IEC 18013-5 §9.3.1 compares `signed` with the validity period of the document signer certificate only; §9.1.2.4 binds the issuer to `validFrom` ≥ `signed` (not verified). A `signed` in the future cannot be isolated as a negative: `validFrom` then lies before it (step b) or in the future as well (`_011_UF`). As decision 5. |
| `SM_Validity_036` | ACC | The positive test case of the query that requests the administrative expiry date, which §9 item 5 listed as missing. `SM_Validity_020` and `_037_UF` are gated by it. The PID in mdoc format carries `expiry_date`; the one in SD-JWT VC format is a variant with `date_of_expiry`. |
| `SM_Validity_037_UF` | INFO | §8.3: no specification requires an RP to validate the data type or value of an attribute; the PID Rulebook binds the issuer. RP.P.12 is about a date that has passed, and these values name no date. The reference validator's `claims` check now refuses a full-date that names no day of the calendar (`2031-02-30`); JavaScript's `Date.parse` reads it as the second of March. |
| `SM_SessionBinding_014` | INFO | RFC 9901 §7.3 step 5e leaves the "acceptable window" to the Verifier, and the RP declares its width (`T_kb`, ICS RP.P.6). A KB-JWT half as old as `T_kb` is inside that width, but it is older than the request whose nonce it carries, and older than the transaction where `T_tx` is shorter than `T_kb`/2. An RP that also requires the KB-JWT to be issued after its request refuses it, and no specification forbids that; the stimulus cannot be built without that second property, so the outcome is recorded (2026-12-18, review of the first version, which expected ACC). |
| `SM_SessionBinding_016_UF`, `_017_UF` | REJ | RFC 9901 §7.3 step 5e: "Check that the creation time of the Key Binding JWT, as determined by the iat claim, is within an acceptable window"; "If any step fails, the presentation is not valid and processing MUST be aborted." The window is the declared `T_kb` (ICS RP.P.6), with the clock tolerance at both ends. |
| `SM_SessionBinding_018_UF` | REJ | RFC 9901 §4.3: `iat` is required, "using the syntax defined in [RFC7519]"; RFC 7519 §4.1.5, §4.1.6; step 5h as in §8.4. |
| `SM_SessionBinding_019_UF` | REJ | RFC 9901 §7.3 step 5h: "Check that the Key Binding JWT is a valid JWT in all other respects, per [RFC7519] and [RFC8725]." RFC 7519 §4.1.4: `exp` "identifies the expiration time on or after which the JWT MUST NOT be accepted for processing"; §4.1.5 the same for `nbf`. In both steps `iat` stays the time of the presentation, so the added claim is the only reason to refuse the KB-JWT whatever `T_kb` the RP declares. In step (a) `exp` therefore lies before `iat`; a KB-JWT whose `iat` lay before that `exp` would be `T_skew` + `M` old, which an RP with a `T_kb` up to `M` refuses for its age without reading `exp` (for `T_skew` = `T_kb` = 300, the largest values the ICS admits, always). |
| `SM_IssuerIntegrity_065_UF` to `_067_UF`, `RP_PP_SM_Revocation_039_UF` | REJ / NOSTAT | RFC 5280 §6.1.3 (a)(2): "The certificate validity period includes the current time." RFC 5280 names no tolerance, so an RP that applies its `T_skew` to certificates and one that applies none both refuse. `_066_UF` has no mdoc variant: an MSO cannot be signed within a validity period that has not started, so the `signed` time is a second reason whatever the tolerance. |
| `SM_IssuerIntegrity_068_UF`, `RP_PP_SM_Revocation_040_UF` | INFO | Whether the declared clock tolerance applies to the validity period of a certificate is not declared and no specification says; RFC 5280 names none. The reference RP applies none. |
| `RP_PP_SM_Revocation_034_UF` | NOSTAT | Token Status List §8.3 step 4c: "If the expiration time is defined (exp or 4), it MUST be checked if the Status List Token is expired"; §13.7: the list "MUST NOT be relied upon any longer". The token was issued 300 seconds before its `exp`, so a maximum age (RP.R.7) is no second reason; the same holds for `_033` and for the identifier lists of `_041` and `_042_UF`. |
| `RP_PP_SM_Revocation_035` | ACC | Token Status List §5.1, §5.2: `exp` and `ttl` are "RECOMMENDED"; §8.3 step 3b checks "for the existence of the required claims", step 4c applies "If the expiration time is defined". A token without them is valid. Unlike a credential without `exp` (`SM_Validity_025`), no sentence leaves it to the RP to require the claim. This holds for the token in JWT format. The token in CWT format is the revocation list of an MSO, for which a draft of ISO/IEC 18013-5 second edition §12.3.6.3 is cited with "The exp claim shall be present" (as for the identifier list, `_042_UF` step (b)); the sentence could not be verified, so the outcome of the `b` variant is recorded since the review of 2026-12-18 (§8.12). |
| `RP_PP_SM_Revocation_036_UF` | NOSTAT | Token Status List §8.3 step 4: "All existing claims in the Status List Token MUST be checked according to the rules in Section 5.1 and Section 5.2"; §5.1: `ttl` "MUST be a positive number encoded in JSON as a number"; §5.2: "Unsigned integer (major type 0)". `exp` and `iat` are "As generally defined in" RFC 7519 and RFC 8392, a NumericDate. The reference validator now checks `ttl`, also for a token a PID Provider publishes (issuer suite). |
| `RP_PP_SM_Revocation_038_UF` | POLICY RP.R.8 | As `_014_UF`: Token Status List §8.3 step 4b leaves the freshness to the RP's policy. |
| `RP_PP_SM_Revocation_042_UF` | NOSTAT; INFO (b) | RFC 8392 §3.1.4 gives `exp` "the same meaning and processing rules as the "exp" claim defined in Section 4.1.4 of [RFC7519], except that the value is a NumericDate": steps (a) and (c). Step (b), a list without `exp`, is recorded since the review of 2026-12-18 (§8.12): the sentence "The exp claim shall be present" is cited from a draft of ISO/IEC 18013-5 second edition §12.3.6.3 that could not be verified, and RFC 8392 does not require the claim. |

Not written, with the reason:

- An SD-JWT VC or mdoc signing certificate that is not yet valid, for an mdoc (see `_066_UF` above).
- An identifier list issued in the future, or without `iat`: the draft of ISO/IEC 18013-5 second edition could not be
  read for a rule, and RP.R.8 is declared for the Status List Token.
- The trust anchor, and the signer of a Status List Token under an intermediate CA, at the boundary: they need a new
  entity in a trust list (§9 item 6).
- LoTE and Trusted List times, and the transaction lifetime: outside this change.

The reference validator was changed with these rows: a KB-JWT whose `iat` or `nbf` is no number, whose `exp` has
passed or whose `nbf` has not come fails `kb-freshness`; a `ttl` that is not a positive number fails
`status-list-validity`; an `exp` of an identifier list that is no number is reported once, by `identifier-list-claims`;
and a full-date of a PID must name a day of the calendar.

### 8.8 Revocation and trust (coverage audit, 2026-12-18)

The audit found the revocation and trust state covered for the PID and its Status List Token, and thin everywhere
else: a status reference was only tested missing or with one malformed member; the identifier list had three faults
where the Status List Token has about thirty in each format; of the four lists the suite serves, only `TL-PID` was attacked, and
only with a flipped bit and a foreign seal; an attestation of one category under the anchor of another was presented
once per category; and no negative test case at credential level presented a QEAA, a PuB-EAA or a non-qualified EAA.
The texts were read at <https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-20.txt> (sections 6.2, 6.3 and
8.3), at the RFC Editor (RFC 8392), and in ETSI TS 119 602 V1.1.1 and ETSI TS 119 612 V2.4.1 as published by ETSI.
ISO/IEC 18013-5 second edition was not available.

**Status reference** (`SM_Revocation_012_UF` to `_014_UF`). Token Status List section 6.2: "The status (status) claim
MUST specify a JSON Object that contains at least one reference to a status mechanism"; "The idx (index) claim MUST specify a
non-negative Integer"; "The value of uri MUST be a URI conforming to [RFC3986]"; section 6.3 gives the CBOR types
("Unsigned integer (major type 0)", "Text string (major type 3)"). Section 8.3 step 1 has the Relying Party check for
the `status` claim, for `status_list` in it, and for the rules of section 6.2 or 6.3; for a failed check: "no
statement about the status of the Referenced Token can be made and the Referenced Token SHOULD be rejected". That is
the `NOSTAT` of `_005_UF`, which these rows keep: reject for a PID (VCR_14), declared policy otherwise. A `status` without
a mechanism is, for a PID valid longer than 24 hours, also the case of `_008_UF` (VCR_01b). The reference validator
now checks the characters of a `uri` against RFC 3986 section 2 before it parses it; a URL parser accepts a space and
encodes it, and leaves a `%` that two hexadecimal digits do not follow (section 2.1) as it is. The `uri` faults keep the
valid Status List Token at the valid URI only: an RP that hands the value to an HTTP client that encodes or keeps
the character requests another path, gets no token and ends at the same `NOSTAT`, so `_014_UF` fails only an RP that
repairs the value back to the valid URI.

**Identifier list** (`RP_PP_SM_Revocation_043_UF` to `_049_UF`, `RP_PP_IA_Supportive_007_UF`).

| Rows | Expected | Requirement |
| --- | --- | --- |
| `_043_UF` to `_046_UF` (signer) | NOSTAT | The list is a CWT, validated as RFC 8392 section 7.2 step 5 says ("If the CWT is a COSE_Sign/COSE_Sign1, follow the steps specified in Section 4 of [RFC8152] ("Signing Objects") for validating a COSE_Sign/COSE_Sign1 object"), and its signer is trusted only under the revocation anchor of the entity that issued the credential (§3.2, PPNot_05); the path is validated per RFC 5280 section 6.1. `_044_UF` has no `RP_AP` counterpart, for the reason `_011_UF` has none. |
| `_047_UF` (signature) | NOSTAT | RFC 8392 section 7.2 and RFC 9052 section 4.4. A `COSE_Mac0` is not the `COSE_Sign1` the list is defined as. `ES256K` and a P-192 key are outside the agreed cryptographic mechanisms (OIA_03, ECCG ACM; HAIP 7 names P-256), as for `RP_PP_SM_Revocation_019_UF`; HAIP 6.1, first cited here, is about the `x5c` of a Status List Token in JWT format and names no algorithm (§8.12). The row is `S/R`. |
| `_048_UF` (no list) | NOSTAT | Without a signed list of identifiers nothing says that the credential is not listed; VCR_14 governs a status that cannot be obtained. |
| `_049_UF` (`typ`, `sub`, `iat`) | INFO | Token Status List section 8.3 requires these checks of a Status List Token. Whether ISO/IEC 18013-5 second edition requires them of an identifier list was not established, so no rejection is demanded. The reference validator applies them (`identifier-list-type`, `-subject`, `-claims`). |
| `RP_PP_IA_Supportive_007_UF` | NOSTAT | As `_004_UF`: a list that is not obtained gives no status (VCR_14). |

**Trust lists** (`RP_Inf_SM_TrustMechanisms_013` to `_030_UF`). A forged list gives arbitrary anchors, so every other
check depends on these.

| Rows | Expected | Requirement |
| --- | --- | --- |
| `_014_UF`, `_015_UF` (LoTE seal) | REJ of the added issuer, then POLICY RP.T.4 | ETSI TS 119 602 clause 6.8: "Lists of trusted entities shall be signed by means of an AdES digital signature at conformance level baseline B"; Annexes D and H: a compact JAdES Baseline B signature. A list with `alg` `none`, an HMAC, no seal, or a seal over other content carries no such signature of the scheme operator. |
| `_019_UF`, `_024_UF` (XAdES) | REJ, then POLICY RP.T.4 | ETSI TS 119 612 clause 5.7 and Annex B.1: the signature "shall be an enveloped digital signature" whose `ds:SignedInfo` "shall contain a ds:Reference element with the URI attribute set to a value referencing the TrustServiceStatusList element enveloping the digital signature itself", which (NOTE 1) "ensure[s] that the enveloping TrustServiceStatusList element is actually digitally signed". Step (d) of `_019_UF` is a signature that verifies and has no such reference. |
| `_017_UF`, `_021_UF`, `_025_UF` (stale) | REJ | ETSI TS 119 602 clause 6.3.15: "LoTE with a Next update occurring in the past shall be discarded as expired as a measure to reduce the risk of a substitution by an attacker with an old LoTE"; ETSI TS 119 612 clause 5.3.15 says the same of a TL. The grace period `G` is the tolerance the RP declares (ICS-11), as for `_012_UF`. |
| `_016`, `_020` (stale within `G`) | ACC, stale signalled | As `_004`: a declared grace period is honoured and signalled (decision 4). No such row for the LOTL: a stale LOTL is not what the result of a QEAA names. The clause the stale rows quote requires an expired list to be discarded, so these two rows rest on the RP's declaration alone and are `S/O` (§8.12). |
| `_018_UF`, `_022_UF`, `_026_UF` (rollback) | REJ | The decision of `_005_UF`, applied to the other lists. ETSI TS 119 602 clause 6.3.2 and ETSI TS 119 612 clause 5.3.2: the sequence number "shall be incremented at each subsequent release ... and shall not, under any circumstance, be re-cycled to "1" or to any value lower than the one of the [list] currently in force". A version with a lower number than the one in force is therefore not a release of the scheme operator. The clauses bind the operator; no clause tells the RP to compare the numbers, and the stated defence against an old list is `NextUpdate` (see the row above). The rows keep the recorded decision. |
| `_027_UF`, `_028_UF` (issue date in the future, closed list) | INFO | Clauses 6.3.14 / 5.3.14 define the issue date and ask nothing of a reader. Clauses 6.3.15 / 5.3.15 let `NextUpdate` "be null to indicate a closed" list and do not say whether a closed list is used. |
| `_029_UF`, `_030_UF` (endpoint) | REJ of the added issuer, then POLICY RP.T.4 | An error response is not the list: the body of a 404 or 500 is a representation of the error (RFC 9110 section 15), as `RP_PP_IA_Supportive_004_UF` has it for status lists. Whether the last valid version stays in use is the RP's declaration: RP.T.4 now also covers a version that cannot be retrieved or read. Expectation code `LIST_REQUESTED` for the publishing step: the RP requested the list, whatever it was answered. |

The LOTL test cases publish two lists: a LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the
`TL-QEAA` scheme operator, and a `TL-QEAA` signed with that certificate. The second is valid for an RP that uses the
first and signed by an unknown certificate for one that does not, so the credential of `QP-N`, which that `TL-QEAA`
grants, is accepted exactly when the LOTL is used. `_023` is the positive case and gates the others; `_013` is that of
`TL-PUB`, where `CA-X` is the entity a version adds.

**Type and status of a service** (`_031_UF` to `_035_UF`). OIA_13 trusts a QEAA under a qualified service for the
issuance of QEAAs; `_031_UF` lists the same anchor under a granted qualified service of another type, the one
difference from the positive `_008`. `_033_UF` and `_035_UF` show that the RP follows a change of status (ETSI TS 119
612 clause 5.5.4; ETSI TS 119 602 Annex H: the listed entity "may not issue electronic attestation of attributes
through the listed service anymore"), `_034_UF` the removal of an entry, as `SM_TrustMechanisms_007_UF` does for
`TL-PID`. `_032_UF` is INFO: clause 5.5.5 obliges the scheme operator ("shall not be set before the date of
(re)issuance") and says nothing of a reader that finds a status not yet in effect.

**Category crosses** (`SM_TrustMechanisms_018_UF` to `_020_UF`): REJ on the ground of `_011_UF`, `_013_UF` and
`_015_UF` (OIA_13, OIA_14, OIA_15 with its note that anchors keep their category). Each is gated by the positive
baseline of its own category.

**Credential level, per category** (`RP_AP_SM_IssuerIntegrity_001`, `_020`, `_030a`, `_030b`, `RP_AP_SM_Validity_001`,
`_010`, `RP_AP_SM_DeviceBinding_002`, `_009`, each with `Q`, `PB`, `E` and `_UF`). The eight `RP_WS` objectives are
applied to `default_credential_A` of each category through the mechanism of §2.1, with the area and number of the
`RP_WS` row and the category variant: same stimulus, same references, REJ in every category (an invalid signature, an
expired certificate, an expired credential and a presentation bound to another key are no matter of the declared
revocation policy), gated by `IA_MainInteraction_002` to `_004`. They are variants of existing rows, not new
objectives. The other credential-level rows stayed PID only at that time; §8.11 adds 28 of them.

**Not written.**

- The revocation status of the RP's own registration certificate and access certificate (the wallet-side FCAF test
  case `WS_RP_SM_TrustMechanisms_026`). The test environment issues both certificates; the registration certificate
  it issues carries no status reference, and no requirement obliges a Relying Party to stop sending a certificate once
  it is revoked: detecting that is the Wallet Unit's task. A request check would test the harness's own registrar.
- A list that stays unreachable until its `NextUpdate` and the grace period have passed: the harness cannot move the
  RP's clock (as §8.2 "Stale trust lists").
- CRLs: see §9 item 3.

The reference validator was changed with these rows: the LOTL is checked like a Member State list, with the named
checks, a sequence number that must not fall, and a signer among the configured certificates; the signature of a list
in ETSI TS 119 612 format must reference the list element (the library it uses, `@owf/eudi-tl`, verifies the signature
and does not look at what it covers); and a status `uri` must consist of URI characters.

### 8.9 What the Relying Party receives beyond the credential (coverage audit, 2026-12-18)

The audit found the credential itself varied in many ways and the things around it hardly at all: the `vp_token` was
only tested with an entry missing, an unknown entry or two presentations; the JWE of the response with two key wrapping
algorithms, another `enc`, a flipped bit and a foreign key, while the row of `SM_SessionEncryption_006_UF` named
`RSA-OAEP-256` and `dir`, which the definition did not send; the wallet sent two error codes; `values` was matched
against a boolean only; no query used `claim_sets`, `multiple` or a claims path into an array; and the SD-JWT VC always
had the same shape. The texts were read at <https://openid.net/specs/openid-4-verifiable-presentations-1_0.html>
(sections 2, 6.1 to 6.4, 7.1.1, 8.1 to 8.6, Appendix A.4, B.2.5 and B.3) and in draft-ietf-oauth-sd-jwt-vc-16 at the
IETF; the rows below cite the sections of draft-28 since 2026-12-18 (2.2.2.1, 2.2.2.3 to 2.2.2.5 and 2.5; §8.13 has
the numbers of draft-13 and draft-16); RFC 4648, RFC 6749 (section 4.1.2.1), RFC 7515, RFC 7516, RFC 7518, RFC 7519 and RFC 8259 at the RFC Editor.

| Rows | Expected | Requirement, or why there is none |
| --- | --- | --- |
| `SH_Encoding_009_UF`, `_010_UF` | REJ | OpenID4VP §8.1: `vp_token` "is a JSON-encoded object containing entries where the key is the `id` value used for a Credential Query", "the value is an array of one or more Presentations"; §8.6: "Validate the format of the VP Token as defined in Section 8.1", and "If any of the checks pertaining to the VP Token or the overall response fails, the VP Token MUST be rejected." |
| `SH_Encoding_011_UF` | REJ | OpenID4VP Appendix B.2.5: "The VP Token contains the base64url-encoded `DeviceResponse` CBOR structure"; §2 defines base64url as the URL-safe encoding without padding; RFC 4648 §3.3: "Implementations MUST reject the encoded data if it contains characters outside the base alphabet when interpreting base-encoded data, unless the specification referring to this document explicitly states otherwise." A decoder that skips other characters reads the valid DeviceResponse, so the reference validator tests the alphabet before it decodes. |
| `SH_Encoding_012_UF` steps 1 to 3 | REJ | OpenID4VP §8.3: the payload of the encrypted response carries the response parameters "as top-level JSON members"; RFC 7519 §7.2: "Verify that the resulting octet sequence is a UTF-8-encoded representation of a completely valid JSON object", and "If any of the listed steps fail, then the JWT MUST be rejected". |
| `SH_Encoding_012_UF` step 4 | REJ or ACC | RFC 8259 §8.1: "Implementations MUST NOT add a byte order mark (U+FEFF) to the beginning of a networked-transmitted JSON text", and those that parse "MAY ignore the presence of a byte order mark rather than treating it as an error". Both conform; an RP that accepts releases the exact attributes. |
| `SM_SessionEncryption_006_UF` | REJ | HAIP 5: `ECDH-ES` on P-256. `RSA-OAEP-256` (to a key the RP does not hold) and `dir` (with a key derived from the RP's public key) are now sent, as the row always said. The reference validator no longer asks a JWE with another `alg` for an `epk`, which belongs to `ECDH-ES` only. |
| `SM_SessionEncryption_013_UF` | REJ | RFC 7516 §4.1.2 (`enc`): "This Header Parameter MUST be present and MUST be understood and processed by implementations"; §4.1.1 (`alg`): "The encrypted content is not usable if the \"alg\" value does not represent a supported algorithm", and a JWE without `alg` names none; RFC 7518 §4.6.1.1 (`epk`): "This Header Parameter MUST be present and MUST be understood and processed by implementations when these algorithms are used." |
| `SM_SessionEncryption_014_UF`, `_015_UF` | REJ | RFC 7516 §5.2: the protected header "is a UTF-8-encoded representation of a completely valid JSON object", and the recipient decrypts with the encoded protected header as additional authenticated data, "rejecting the input without emitting any decrypted output if the JWE Authentication Tag is incorrect"; RFC 7518 §5.3: "The requested size of the Authentication Tag output MUST be 128 bits, regardless of the key size." |
| `SM_SessionEncryption_016_UF` | REJ | RFC 7516 §4.1.13 gives `crit` "the same meaning, syntax, and processing rules as" RFC 7515 §4.1.11, which says: "If any of the listed extension Header Parameters are not understood and supported by the recipient, then the JWS is invalid." |
| `SM_SessionEncryption_017_UF` | INFO | OpenID4VP §8.3: "the JWE MUST include the same value in the `kid` JWE Header Parameter" binds the wallet. No clause has the RP refuse a response it can decrypt with the one key of the transaction. |
| `SM_SessionEncryption_018_UF` | REJ or ACC | RFC 7516 §4.1.3: "Use of this Header Parameter is OPTIONAL", and "This Header Parameter MUST be understood and processed by implementations"; neither OpenID4VP nor HAIP uses it, and RFC 8725 §3.6 advises against compression before encryption. Both outcomes conform; an RP that accepts releases the exact attributes. |
| `IA_ProtocolFlow_015`, `_018` | CONF / REJ | OpenID4VP §8.5 lists `invalid_scope`, `invalid_request`, `invalid_client`, `access_denied`, `vp_formats_not_supported`, `invalid_request_uri_method`, `invalid_transaction_data` and `wallet_unavailable`; §8.2: the endpoint answers "with an HTTP status code of 200 with `Content-Type` of `application/json`" (as `_010` already expects). Appendix A.4: "Protocol error responses are returned as an object within the `data` property." |
| `IA_ProtocolFlow_016_UF`, `_017_UF`, `_019_UF` | NO_SUCCESS | Section 8.5 defines no behaviour for an unknown code and does not mention `state`; RFC 6749 §4.1.2.1 requires the `state` of the request in an error response and does not say what a client does without it. So only what no reading allows fails: a verified transaction, released attributes, HTTP 5xx. A failed transaction, a refused error response and an open transaction pass. |
| `IA_ProtocolFlow_020_UF` | INFO | First written as REJ on OpenID4VP §5.2 and §14.3.2, "the `state` binds the response to its transaction", which is no sentence of the specification. Changed in the review of 2026-12-18 (§8.12): §14.3.2 is a SHOULD and asks that the received `state` "corresponds to a recent Authorization Request", which the `state` of T1 does. |
| `SM_IssuerIntegrity_069_UF` | REJ | OpenID4VP §6.1 (`format` of a credential query is required) and §8.6 step 2: "Check the individual Presentations according to the specific Credential Format requested". The presentation is valid in its own format and bound to the request. |
| `SM_IssuerIntegrity_070_UF` | REJ | SD-JWT VC §2.2.2.3: "vct: REQUIRED. The type of the Verifiable Digital Credential"; §2.2.2.1: "Its value MUST be a case-sensitive string"; OpenID4VP §8.6 step 2: the credential meets the criteria of the query (`vct_values`). The reference validator compared `vct` after converting it to a string, so an array that holds the requested type passed; it now requires a string. |
| `SM_IssuerIntegrity_071` | INFO | SD-JWT VC §2.2.2.3: "iss: OPTIONAL". With `x5c` the key is that of the certificate, and "the Issuer of the Verifiable Digital Credential is the subject of the end-entity certificate" (§2.5; HAIP 6.1.1). ICS-20 decides that a credential without `iss` is not checked against the certificate. First written as ACC; changed in the review of 2026-12-18 (§8.12): these clauses bind the issuer, and RFC 9901 §9.7 leaves to the Verifier which claims it requires, as for `SM_Validity_025`. |
| `SM_IssuerIntegrity_072_UF` | INFO | RFC 7519 §4.1.1: "The \"iss\" value is a case-sensitive string containing a StringOrURI value", and "The processing of this claim is generally application specific." No clause requires refusal; an RP that declares RP.P.13 refuses it because the certificate names another value. |
| `DM_IdentifyingData_008`, `_009` | ACC | SD-JWT VC §2.2.2.5: "An SD-JWT VC can have no selectively disclosable claims. In that case, the SD-JWT VC MUST NOT contain the _sd claim in the JWT body"; which claims are disclosable is the issuer's choice (RFC 9901 §4.1). |
| `DM_IdentifyingData_010`, `_011`, `_012` | ACC, value exact | The values and the claim name are valid JSON strings (CBOR text strings). `ACC` already means the issued values (§2.5), as `_001` demands for names outside Latin-1: an RP that escapes or strips characters releases a value the issuer did not sign. |
| `DM_IdentifyingData_013` | REJ or ACC | As §8.3 for a wrong data type: the PID Rulebook (length of a name) binds the issuer, and no specification requires an RP to validate an attribute value. The row adds what `INFO` could not show: an RP that accepts must release the value unchanged, so a value cut at a NUL character or at a length limit fails. |
| `DM_IdentifyingData_014` to `_017_UF` | ACC / REJ | OpenID4VP §7.1.1: "If the component is a non-negative integer, select the element at the respective index", "If the component is null, select all elements of the currently selected array(s)", and "If the set of elements currently selected is empty, abort processing and return an error". SD-JWT VC only: an mdoc claims path has a namespace and an element. An element that is withheld leaves the array (RFC 9901 §7.1), so the indexes of the remaining ones shift; only the empty selection is a negative that an RP can detect. |
| `DM_CredentialMetadata_003_UF`, `_004_UF` | REJ | OpenID4VP §6.3: the wallet returns the claim "only if the type and value of the claim both match exactly for at least one of the elements in the array"; §8.6 step 2: the credential meets "all criteria defined in the query". Expected as `_002_UF`. |
| `DM_CredentialMetadata_005`, `_006_UF` | ACC / REJ | OpenID4VP §6.4.1: "If both `claims` and `claim_sets` are present, the Verifier requests one combination of the claims listed in `claim_sets`", and "If the Wallet cannot satisfy any of the options, it MUST NOT return any claims"; §8.6 step 3. Selected by ICS-25. |
| `UC_Presentation_013` | INFO | OpenID4VP §6.4.2: "the Wallet MUST return presentations of a set of Credentials that match to one of the `options`"; it forbids credentials that match no credential query, not those of a second option. No rule for the RP. |
| `UC_Presentation_014` | ACC | OpenID4VP §6.1 (`multiple`) and §8.1: "When `multiple` is omitted, or set to `false`, the array MUST contain only one Presentation." Selected by ICS-24. |

How the rows are built:

- **Released attributes.** An attribute is named by its claims path joined with `.`. An index is part of the name
  (`nationalities.0`); a `null` is not, and the array is released under the path before it (`nationalities`). An RP
  that releases the array itself for a path with an index (`nationalities: ["DE"]`) is read element by element, so
  an element that was not requested counts as one. With
  `claim_sets` the expected attributes are those of the first option, in the RP's order, that the presented credential
  can satisfy: the Conformance Wallet returns that option, and the reference RP releases the first option the
  disclosed claims satisfy.
- **One fault each.** The JWE of the header and plaintext rows is assembled by hand (ECDH-ES with the Concat KDF and
  AES-GCM), because a JOSE library refuses to produce them; it is encrypted to the key of the request with the header
  as sent as its additional authenticated data, and the same code produces the positive variants (no `kid`, `zip`, the
  byte order mark), which pass every check. A withheld array element is a credential the wallet holds without that
  disclosure, which is on the wire what a wallet that withholds it sends.
- **Controls.** The negative rows of a feature with a query of its own are gated by the positive row of that query
  (`DM_IdentifyingData_016_UF` by `_014`, `_017_UF` by `_015`, `DM_CredentialMetadata_006_UF` by `_005`,
  `IA_ProtocolFlow_016_UF` and `_017_UF` by `_010`, `_019_UF` by `_014`), or begin with a step that presents the valid
  case for the same query (`DM_CredentialMetadata_003_UF`, `_004_UF`, as `_002_UF`).
- **Queries.** The rows need twelve further variants of `default_query_pid`, which the preconditions describe. The
  two that use `multiple` and `claim_sets` are configured only for an RP that declares ICS-24 or ICS-25.

The reference validator was changed with these rows, each a small addition: `vct` must be a string; the plaintext of
the JWE is decoded as strict UTF-8 and parsed in the check `response-payload`, where a plaintext that is no JSON object
is now reported (it failed `response-decryption` before); `response-epk` is evaluated only for a JWE whose `alg` is
`ECDH-ES`; and the check `claims` evaluates `claim_sets`, compares `values` for every element a `null` selects, and
treats a `null` on an empty array as an empty selection. None of them changes the verdict on an artifact of the
earlier rows.

Not written, with the reason:

- `transaction_data` (hashes in the KB-JWT): written since as `SM_SessionBinding_020` to `_022_UF` (§8.10).
- An unsolicited `state` in a response whose request carried none, via the DC API: Appendix A.2 says the Verifier
  "cannot expect it to be included in the response" and no clause says what it does with one.
- The request-side syntax of DCQL (`claim_sets` that name unknown ids, a negative index, an empty `claims`): written
  since in the check `dcql` (§8.10).
- A presentation without key binding for a query with `require_cryptographic_holder_binding` false, and
  `wallet_metadata` variations: each needs a wallet capability the harness does not have. An encrypted request object
  is `IA_ProtocolFlow_021` since (§8.10).
- An mdoc with the same `digestID` twice, and an `identifier_list` reference without `id` or `uri`.
- A claims path with an index or `null` on a `values` constraint, and array elements of an mdoc.

### 8.10 The requests the Relying Party sends (coverage audit, 2026-12-18)

The audit found the request-side checks thinner than the response-side ones: the check `dcql` read ids, formats and
paths only; nothing looked at a `scope` besides `dcql_query`, at a `request` or `request_uri` inside the request object,
at the value of `request_uri_method`, at `response_type` through the DC API, at the type of `client_metadata` or at the
`credential_ids` of `verifier_info`; of a multi-signed request one signature was verified and no parameter placed;
several rules had no self-validation fault; the wallet metadata carried no encryption key; `transaction_data` was not
covered at all; and no stimulus presented an optional attribute of the PID Rulebook. The texts were read at
<https://openid.net/specs/openid-4-verifiable-presentations-1_0.html> (sections 5, 5.1 to 5.3, 5.10, 5.11, 6, 6.1 to
6.4, 7, 8.4 to 8.6, 10, Appendix A.2, A.3.2.2, B.2.1 and B.3.3),
<https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html> (section 5) and at the RFC Editor
(RFC 9101 sections 4, 5.2 and 6.1; RFC 7519 section 5.2). ISO/IEC 18013-5 and the PID Rulebook were not read again.

Request-side rows evaluate `CONF`: the Conformance Wallet captures the requests and the reference validator checks
them. The harness sends no request, so the negative side of each rule is a self-validation fault: a request of the
reference RP's form that differs in one property and fails exactly the check of the row. This slice adds 64 of them
(73 faults in all, with those of the transaction data hashes, the optional attributes and the `typ` of §8.10),
with the valid request each one changes (a multi-signed request with two signatures, a request with transaction data,
an encrypted request object, a request for a credential without holder binding that carries a `state`, a
`verifier_info` entry with `credential_ids`), which passes every check.

| Row | Expected | Requirement |
| --- | --- | --- |
| `MS_CredentialFormats_001`, `_005`–`_007` (check `dcql`) | CONF | OpenID4VP §6: `credentials` is "A non-empty array of Credential Queries", `credential_sets` "A non-empty array"; §6.1: `id` "MUST be a non-empty string consisting of alphanumeric, underscore (_), or hyphen (-) characters" and "MUST NOT be present more than once", `meta` is "REQUIRED. An object", `multiple` and `require_cryptographic_holder_binding` are "A boolean", `trusted_authorities` and `claims` "A non-empty array", "Verifiers MUST NOT point to the same claim more than once in a single query"; §6.1.1: an entry has `type` and `values`, "A non-empty array of strings"; §6.2: `options` is "A non-empty array, where each value in the array is a list of Credential Query identifiers", each "a non-empty array of identifiers which reference elements in credentials", `required` "A boolean"; §6.3: a claim `id` is "REQUIRED if claim_sets is present", unique within its `claims`, `values` "A non-empty array of strings, integers or boolean values"; §6.4.1: "claim_sets MUST NOT be present if claims is absent"; §7: a claims path pointer "MUST be a non-empty array of strings, nulls and non-negative integers"; B.3.5: `vct_values` is "A non-empty array of strings". |
| `MS_ProtocolMessages_001` (`request_uri_method`) | CONF | OpenID4VP §5.1: "Two case-sensitive valid values are defined in this specification: get and post"; §8.5 has the error `invalid_request_uri_method` for another value. |
| `MS_ProtocolMessages_004` (`state` for an unbound request) | CONF | OpenID4VP §5.3: the Verifier MUST "include a state parameter ... if at least one Presentation without Holder Binding is requested and unless the Digital Credentials API is used". Applies via redirects only. |
| `MS_ProtocolMessages_005` (`response_type`, multi-signed placement) | CONF | HAIP 1.0 section 5: "The Response type MUST be vp_token." OpenID4VP Appendix A.2 lists `response_type` among the request parameters of the DC API, and RFC 6749 §3.1.1 makes it REQUIRED. A.3.2.2: `client_id`, `verifier_info` and prefix-specific parameters "MUST be present only in the protected header of the respective signature object", and "All other request parameters MUST be present in the payload element of the JWS object"; A.2: "The client_id parameter MUST be present in signed requests". |
| `MS_ProtocolMessages_007` | CONF | RFC 9101 §4: "request and request_uri parameters MUST NOT be included in Request Objects." OpenID4VP §5.1: "Either a dcql_query or a scope parameter representing a DCQL Query MUST be present in the Authorization Request, but not both." Only a `scope` value the test environment defines as an alias of a DCQL query fails; the Conformance Wallet defines none, so a `scope` besides `dcql_query` is reported and not judged (§8.12). |
| `MS_ProtocolMessages_008` | CONF | OpenID4VP §5.1: `transaction_data` is a "Non-empty array of strings, where each string is a base64url-encoded JSON object"; `type` is "REQUIRED. String"; `credential_ids` is "REQUIRED. Non-empty array of strings each referencing a Credential requested by the Verifier ... The string matches the id field in the DCQL Credential Query". B.3.3.1: `transaction_data_hashes_alg` is a "Non-empty array of strings". |
| `MS_Metadata_005` | CONF | OpenID4VP §5.1: `client_metadata` is "A JSON object containing the Verifier metadata values". Metadata as members of the request object itself is recorded, not failed: §5 lets a request carry parameters the Wallet does not know, which it ignores; the request then fails for the missing `client_metadata`. |
| `SM_RpIntegrity_001` (multi-signed) | CONF | OpenID4VP Appendix A.3.2.2: "Every object in the signatures structure contains the parameters and the signature specific to a particular Client Identifier. The signature is calculated as specified in section 5.1 of [RFC7515]." A signature without `x5c` belongs to another Client Identifier Prefix, which the harness cannot verify; it is recorded. |
| `SM_RpIntegrity_012` | CONF | OpenID4VP §5.1: `verifier_info` is "A non-empty array of attestations"; `format` "REQUIRED. A string"; `data` "REQUIRED. An object or string"; `credential_ids` "OPTIONAL. A non-empty array of strings each referencing a Credential requested by the Verifier ... Each string matches the id field in a DCQL Credential Query." |
| `IA_ProtocolFlow_022` | CONF | OpenID4VP §5.10: "Additional parameters MAY be defined and used in the request to the Request URI Endpoint. The Verifier MUST ignore any unrecognized parameters." §10.1: "Additional Wallet metadata parameters MAY be defined and used ... The Verifier MUST ignore any unrecognized parameters." |
| `SM_IssuerIntegrity_073_UF` | INFO | SD-JWT VC §2.2.1: "The typ value MUST use dc+sd-jwt" binds the issuer; RFC 7515 §4.1.9 has a recipient "treat it as if "application/" were prepended to any "typ" value not containing a '/'", so both values name one media type. No clause says what a Verifier does with the long form. §8.5 decided the same question for the request object the other way, because OpenID4VP §5 forbids a Wallet to process any other value; no such sentence exists for the credential. |
| `IA_ProtocolFlow_021` | CONF | OpenID4VP §5.10: "If the Wallet requires the Verifier to encrypt the Request Object, it SHOULD use the jwks parameter within the wallet_metadata parameter to pass public encryption keys"; §5.10.1: the answer is "a signed, optionally encrypted, request object as defined in [RFC9101]". RFC 9101 §4: "When both signature and encryption are being applied, the JWT MUST be signed, then encrypted", with algorithms the server names in `request_object_encryption_alg_values_supported` and `request_object_encryption_enc_values_supported`. RFC 7519 §5.2: for a Nested JWT `cty` "MUST be present; in this case, the value MUST be "JWT"". Encrypting is optional, hence ICS-27. |
| `SM_SessionBinding_020` | ACC | OpenID4VP B.3.3.1: the KB-JWT carries `transaction_data_hashes`, each hash "calculated using a hash function over the string received in the transaction_data request parameter (base64url decoding is not performed before hashing)", and `transaction_data_hashes_alg` "REQUIRED when this parameter was present in the transaction_data request parameter". |
| `SM_SessionBinding_021_UF` | INFO | OpenID4VP §8.4: "The Wallet that received the transaction_data parameter in the request MUST include a representation or reference to the data in the respective Credential presentation." B.3.3.1 (the profile ICS-26 declares): the hash is over the request's string, and "If transaction_data_hashes_alg was specified in the request, the hash function MUST be one of its values. If transaction_data_hashes_alg was not specified in the request, the hash function MUST be sha-256." Both bind the Wallet. §8.6 lists what the Verifier MUST validate and does not name the transaction data. See the decision below. |
| `SM_SessionBinding_022_UF` | INFO | B.3.3.1 requires `transaction_data_hashes_alg` of the Wallet; the hashes of the step are the right ones under an algorithm the request lists, and no clause says what the Verifier does without the name. |
| `DM_IdentifyingData_018` | ACC | As `_001`: ARB_06 and the attribute tables of the PID Rulebook; OpenID4VP §8.6 (the claims of the query are returned). |

Decisions:

- **`transaction_data` is in scope as a declared feature** (ICS-26, RP.P.19). §1 keeps document signing and payments
  out of scope as use cases; the mechanism is tested for whatever transaction data type the RP sends. The Conformance
  Wallet takes any type and returns the hashes of Appendix B.3.3.1. An RP that sends no `transaction_data`, or whose
  type returns the data in another way, declares No and the rows are NOT APPLICABLE.
- **`SM_SessionBinding_021_UF` is `INFO`.** OpenID4VP has no sentence "the Verifier MUST reject a presentation without
  the transaction data hashes". The clauses that exist bind the Wallet: it MUST include the representation (§8.4), and
  the profile the RP declares fixes what that representation is (B.3.3.1). §8.6 has the Verifier "validate the Holder
  Binding" and discard a presentation that fails a check, but its steps do not name the transaction data, and the
  KB-JWT of each step proves possession of the key with the `nonce`, `aud` and `sd_hash` of a valid presentation. The
  row was first written as `REJ` on the three clauses read together; the review of the slice (2026-12-18) found that
  an inference, and the rule of this catalogue (§8.3) is that a result without a MUST is recorded. The hashes are the
  only thing that ties the holder's signature to the transaction the RP asked the user to authorise, so an RP that
  accepts a KB-JWT without them, or with the hash of other data, has no proof of that authorisation: the report shows
  the outcome of each step, and an acceptance is a finding for the RP to assess. The row becomes `REJ` when a clause
  that binds the Verifier is named (a later OpenID4VP version, HAIP, or the specification of a transaction data type).
- **No mdoc counterpart.** OpenID4VP Appendix B.2.1 only recommends that "each transaction data type defines a data
  element (NameSpace, DataElementIdentifier, DataElementValue) to be used to return the processed transaction data",
  and defines none; there is nothing to compute or to check without a type. The wallet error
  `invalid_transaction_data` as the cause of an error response is `IA_ProtocolFlow_015` already.
- **`trusted_authorities` of type `etsi_tl` (remaining note).** `MS_CredentialFormats_003` keeps its rule, "of type
  `aki`", and stays selected by ICS-15 only. HAIP 1.0 section 5 says the `aki`-based Trusted Authority Query "MUST be
  supported" and that it "can be used to support multiple X.509-based trust mechanisms, such as ... ETSI Trusted
  Lists"; it does not forbid the type `etsi_tl` of OpenID4VP §6.1.1.2. So an RP that sends `etsi_tl` and declares
  ICS-15 fails the row without a clause that forbids what it does. The rule is not changed here; whether the row
  should admit `etsi_tl` (and then check that its values name the configured lists) is open. The syntax of
  `trusted_authorities` (non-empty array, `type`, non-empty `values`) is checked for every type, in
  `MS_CredentialFormats_001`, and whether or not the ICS declares it.
- **`response_type` through the DC API** is now required to be `vp_token`, as via redirects. A product that left it out
  passed before.
- **Byte strings.** The `portrait` of the PID in mdoc format is a byte string, which has no JSON form: a released
  value passes as the base64url or base64 encoding of the issued octets, or as an array of them.
- **Optional attributes.** One variant of the PID per format carries every optional attribute of the PID Rulebook
  tables the reference validator knows, except `trust_anchor`; the FCAF data model test cases name no attribute beyond
  them. The domestic namespaces of the FCAF `Domestic` test cases are not presented: they are defined per Member State.

The reference validator changed with these rows. Request side: the check `dcql` checks the syntax above (it read ids,
formats and paths); `trusted-authorities` and `registered-attributes` are evaluated only for a DCQL query that passes
`dcql`, and `registration-certificate` only for a `verifier_info` that passes `verifier-info`; `encryption-key`,
`enc-values`, `ephemeral-key` and `vp-formats` only for a request that passes `client-metadata`; a named check that is
not evaluated for a failed prerequisite fails its row. Response side: `key-binding` requires the transaction data
hashes when the request carried transaction data for the credential query; the PID type tables know the optional
attributes. The self-validation fault `request.unregistered-claim` now adds `trust_anchor`, since `email` is a
requested attribute of the new query; `request.unregistered-credential` adds a credential type the registration
certificate does not list.

Not written, with the reason:

- A presentation without holder binding, and its `state`: no default query asks for one; the rule of
  `MS_ProtocolMessages_004` is proven by its self-validation fault only.
- A request whose transaction data names a credential query that sets `require_cryptographic_holder_binding` to false
  (B.3.3: Wallets MUST reject it): the only transaction data query is for a PID, where `MS_CredentialFormats_004`
  already forbids it, so a fault for it would fail two checks.
- A multi-signed request sent by a product: the reference RP sends `openid4vp-v1-signed`. The rules are
  self-validated; they apply to any RP that sends `openid4vp-v1-multisigned`.
- `wallet_metadata` variations beyond the encryption key and the unknown member of `IA_ProtocolFlow_022` (a restricted
  `request_object_signing_alg_values_supported` or `vp_formats_supported` the RP should follow, a value that is no
  object): OpenID4VP §5.10 lets the Verifier use the metadata and requires nothing of it besides ignoring unknown
  parameters.
- Several transaction data objects, and one that names two credential queries ("the Wallet MUST use only one of the
  referenced Credentials"): one object for one credential query is tested.
- JWS JSON serialization of an SD-JWT VC: no clause requires a Relying Party to accept it, and the forge builds the
  compact form only.
- An SD-JWT without key binding for a query with `require_cryptographic_holder_binding` false (accepted with the
  final `~`, rejected without it): needs a default query that asks for a credential without holder binding, an ICS
  item for it, a wallet that presents without a KB-JWT and a `key-binding` check that admits it.
- A `values` constraint on a `full-date` element of an mdoc: OpenID4VP §6.3 converts the CBOR value to JSON by RFC
  8949 §6.1 and says "When conversion according to these rules is not clearly defined, behavior is out of scope";
  tag 1004 has no such rule.
- An unknown member or a wrong-typed `certificate` in the `status_list` map of an MSO, and an Issuer-signed JWT whose
  payload is no JSON: no expected result was decided for the first, and the second needs a credential the wallet
  cannot read before it presents it.

### 8.11 Follow-up of the coverage audit (2026-12-18)

The items the slices of §8.5 to §8.10 left open were taken up where a named requirement supports an expected result
and the harness can build the stimulus. The texts were read again at the RFC Editor (RFC 5280 sections 6.1.3 and 6.1.4)
and at <https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-20.txt> (sections 7.1 and 8.3). 20 test cases are
new (14 objectives), and 96 `RP_AP` variants.

**Certificate path of a status list under an intermediate CA** (`RP_PP_SM_Revocation_050` to `_052_UF`, `_055`,
`_056_UF`; §9 item 6). `PP-I` signs its status lists and identifier lists with a certificate its intermediate CA
`CA-PP-I-INT` issues, so its lists have the path the credential test cases `SM_IssuerIntegrity_032_UF` to `_034_UF`,
`_044_UF` to `_046_UF` and `_067_UF` vary. The status list signer faults did not use it: they replaced the signer
certificate of `PP-A`, which is directly under its anchor.

| Rows | Expected | Requirement |
| --- | --- | --- |
| `_050`, `_055` | ACC, FETCHED | The positive case of the path: signer certificate, `CA-PP-I-INT`, anchor `CA-PP-I` (listed under PID/Issuance and PID/Revocation of `PP-I`). They gate the negative rows. |
| `_051_UF`, `_056_UF` steps (a) to (f) | NOSTAT | RFC 5280 §6.1.3 (a)(1): "The signature on the certificate can be verified using working_public_key_algorithm, the working_public_key, and the working_public_key_parameters", for every certificate of the path; §6.1.4 (k): "verify that the basicConstraints extension is present and that cA is set to TRUE"; (l): "verify that max_path_length is greater than zero and decrement max_path_length by 1"; (n): "If a key usage extension is present, verify that the keyCertSign bit is set." A chain without the intermediate CA certificate gives the Relying Party no path to the anchor: HAIP 6.1 puts the key of a Status List Token in its `x5c` chain, and the trust configuration lists the anchor only (§3.2). |
| `_052_UF`, `_056_UF` steps (g), (h) | NOSTAT | RFC 5280 §6.1.3 (a)(2): "The certificate validity period includes the current time." Steps (c) and (d) of `_052_UF` put the end or the start of the period `T_skew` + `M` away (§8.7); RFC 5280 names no tolerance. |

As for every status list that cannot be used, the result is `NOSTAT` (decision 2). The rows have no `RP_AP` variant:
`QP-A`, `PB-A` and `EP-A` have no intermediate CA.

**Signature on the intermediate CA certificate** (`SM_IssuerIntegrity_074_UF`; steps (b) and (c) of `_051_UF` and
`_056_UF`). `_043_UF` and `RP_PP_SM_Revocation_020_UF` corrupt the signature on the signing certificate, or have a
look-alike of the anchor sign it. A Relying Party that verifies the signature on the first certificate of a chain and
not on the ones above it passed them. Here the signing certificate is valid and the intermediate CA certificate is the
one the anchor did not sign. REJ / NOSTAT on RFC 5280 §6.1.3 (a)(1), which applies to each certificate of the path.

**A signing certificate with `cA` alone** (`SM_IssuerIntegrity_047_UF` step (c)). Step (a) changes two extensions; the
new step changes `basicConstraints` only. It stays `INFO` on the ground of §8.6.

**Suspended and application-specific status for every category** (`RP_PP_SM_Revocation_053_UF`, `_054_UF`; §9 item 8).
`RP_AP` had no counterpart of `SM_Revocation_003_UF` and `_004`, because its test cases are derived from `RP_PP` and
the two are `RP_WS` rows. They are repeated in `RP_PP`, as `_032` repeats `SM_Revocation_010` (§8.5). The expected
results are those of the `RP_WS` rows: REJ for 0x02, which Token Status List §7.1 defines as "The status of the
Referenced Token is temporarily invalid, hanging, debarred from privilege", and POLICY (RP.R.3) for 0x03 ("The
processing of Status Types using these values is application specific"). Section 8.3 step 7 of the draft has the
Relying Party "Check the status value as described in Section 7"; no sentence of it says "MUST reject" for any value, 0x01 included, so
the rejection rests on the meaning of the value, as it does for a revoked credential. Decision 2 (declared policy for
QEAA, PuB-EAA and EAA) is about a status that cannot be obtained; here the token is valid and says that the credential
is not. The `RP_AP` variants therefore expect REJ as well.

**Look-alike of a scheme operator certificate** (`RP_Inf_SM_TrustMechanisms_036_UF` to `_039_UF`; §9 item 5, audit
finding F23). The signer faults of the lists used a certificate of `CA-X`, which differs from the scheme operator
certificate in its subject and extensions. The new faults sign a version with a certificate that has the subject name
and the profile of the scheme operator certificate (for the lists in ETSI TS 119 612 format also the extended key usage
`id-tsl-kp-tslSigning`) and another key. REJ of the issuer the version adds, on the clauses of `_003_UF`, `_009_UF`
and `_024_UF`: ETSI TS 119 602 clause 6.8 (the list is signed by its scheme operator, whose certificate the Relying
Party is configured with, §3.2, TLPub_05, TLPub_07), and ETSI TS 119 612 clause 5.3.13 (the pointer of the LOTL carries
the certificates with which the pointed-to list is authenticated). Each has one step pair and no `POLICY` step, so a
Relying Party that declares RP.T.4 `Discard` is tested on the look-alike too (§9 item 8 on the test cases with several
versions).

**Endpoint failures of the other lists** (`RP_Inf_SM_TrustMechanisms_040_UF`, `_041_UF`). `_029_UF` and `_030_UF` for
`TL-PUB` and the LOTL, on the same ground (§8.8). For the LOTL only its own endpoint fails; the `TL-QEAA` signed with
the new pointer certificate is served, so a Relying Party that takes the body of a 404 or 500 for the LOTL follows the
new pointer and accepts the QEAA of `QP-N`.

**Credential level, per category** (28 further `RP_AP` rows, each with `Q`, `PB`, `E`; §9 item 8). The mechanism of
§8.8, applied to the `RP_WS` rows whose outcome depends on what differs by category, the resolution of the signing key
and of the trust anchor, and to one row per binding mechanism:

| `RP_WS` row | Stimulus |
| --- | --- |
| `SM_IssuerIntegrity_002_UF` | `alg` `none`, `HS256` |
| `SM_IssuerIntegrity_004_UF`, `_060_UF` | no `x5c` / `x5chain` |
| `SM_IssuerIntegrity_005_UF`, `_026_UF` | chain that ends in a root it carries itself |
| `SM_IssuerIntegrity_006_UF`, `_061_UF` | self-signed signing certificate |
| `SM_IssuerIntegrity_031_UF` (SD, MD) | signing certificate not yet valid |
| `SM_IssuerIntegrity_043_UF` (SD, MD) | signing certificate with a corrupted signature, or signed by a look-alike of the anchor |
| `SM_IssuerIntegrity_050_UF`, `_056_UF` | signature by a key the chain does not certify (with `KEY_FETCH`) |
| `SM_IssuerIntegrity_051_UF`, `_057_UF` | empty signature |
| `SM_IssuerIntegrity_065_UF` (SD, MD), `_066_UF` | signing certificate expired, or not yet valid, by just more than the tolerance |
| `SM_Validity_003_UF`, `_011_UF` | credential not yet valid |
| `SM_Validity_021_UF`, `_023_UF`, `_029_UF`, `_031_UF` | validity period that ended, or starts, just outside the tolerance |
| `SM_DeviceBinding_001_UF`, `_003_UF`, `_010_UF` | KB-JWT signature invalid; no KB-JWT; no device authentication |
| `SM_SessionBinding_001_UF` | KB-JWT with another or no `nonce` |

Same stimulus, references and expected result as the `RP_WS` row (all REJ), gated by `IA_MainInteraction_002` to
`_004`. Where the wording of a fault names `PP-A` or `CA-PP-A`, the variant names the entity of the category and its
anchor (`CA-QP-A`, `CA-PB-A`, `CA-EP-A`); the faults are built for the issuer of the credential. Not taken: the rows
whose stimulus names an attribute or the type of the PID (`_008_UF`, `_021_UF`, `_023_UF`, `_069_UF`,
`SM_DeviceBinding_008_UF`, `_011_UF`), those that need `PP-I`, the `INFO` and `POLICY` rows, and the positive rows
inside the tolerance (they depend on RP.P.5 besides the format, which the derivation does not carry yet).

Not written, with the reason:

- A Status List Token rolled back to an older one that is still valid: Token Status List has no rule against it.
  Section 8.4 of the draft says the mechanism "only conveys information about the state of Referenced Tokens at the
  time the Status List Token was issued", and section 13.7 bounds the use of a token by `exp` and `ttl`; an older token inside its `exp` is
  valid by the letter. A row would be `INFO`, and the harness cannot make the Relying Party hold a newer token first
  without a caching declaration (RP.R.5).
- The trust anchor at the boundary of the clock tolerance: the anchors are made once per run with the test PKI and
  published in the lists, and a run lasts far longer than `T_skew` + `M`, while a boundary value has to be made
  seconds before the Relying Party evaluates it. The row needs a list version per step that adds an anchor made for
  that step; a trust-list step can only add or remove entities of the PKI. `SM_TrustMechanisms_005_UF` (`PP-E`) keeps
  the anchor expired by a day.
- An identifier list issued in the future: no rule read (§8.7).
- The revocation of the signing certificates by CRL, and of the Relying Party's own certificates: §9 item 3, §8.8.
- A second ICS item for RP.T.4, an ICS item for the accepted signature algorithms (`SM_IssuerIntegrity_036_UF` step
  (b)), RSASSA-PSS request objects, and an AND of controls: each changes the ICS or the definition type and needs a
  decision first (§9 item 5, item 8).
- A presentation without holder binding, `wallet_metadata` the Relying Party should follow, JWS JSON serialization, a
  repeated `digestID`, an `identifier_list` reference without `id` or `uri`: the reasons of §8.9 and §8.10 stand (a
  wallet capability the harness lacks, or no clause for the expected result).

The reference validator needed no change for these rows: its path validation (`validatePath`), its list signer checks
and its status evaluation already refuse each stimulus for exactly one check, which the self-validation shows per
fault and per step. 39 faults are new: 6 of the credential, 30 of the status list and identifier list signer path, and
3 of the trust lists.

### 8.12 Review of the follow-up (2026-12-18)

A review of the test cases of §8.5 to §8.11 looked for stimuli with a second defect, expected results without a named
requirement, positive controls a Relying Party passes without the feature, and variations still missing. The rows of
those sections it changed are marked there; this section gives the reasons.

**Stimuli that carried a second defect**

| Fault or test case | Change | Why |
| --- | --- | --- |
| `SM_Validity_001_UF`, `_002`, `_021_UF`; `RP_PP_SM_Revocation_004_UF`, `_030_UF` (expired) | The validity period of the expired artifact starts at most one hour before its `exp` (`iat`, `nbf` = `exp` − 1 h). | §8.5 moved the period back as a whole. For a PID with a lifetime of 30 days that put `iat` and `nbf` about 29 days before the `notBefore` of the signing certificate, which the test PKI makes valid from one day before a run, and at the `notBefore` of the anchor. An RP that validates the certificate path at the time of issuance rejected the positive `_002` and rejected the negatives for another reason than `exp`. The period still lies before `exp`, which is what §8.5 decided; a test now compares `iat` with the certificate. |
| `SM_IssuerIntegrity_012_UF` (`_sd_alg` `sha-1`, `md5`) | The `sd_hash` of the KB-JWT is computed with the hash `_sd_alg` names (RFC 9901 §4.3.1). | The Conformance Wallet computed it with SHA-256 for these two values, so an RP that accepts a weak `_sd_alg`, the defect under test, found an `sd_hash` that did not match and rejected without the check. |
| `SM_IssuerIntegrity_032_UF`, `_067_UF` (mdoc under an expired intermediate CA) | The document signer certificate has the validity period of the valid one (375 days). | It was issued for 765 days, beyond the 457 days of ISO/IEC 18013-5 Annex B: a second reason for a reader that enforces the profile. |
| `RP_PP_SM_Revocation_013_UF`, `_039_UF`, `_040_UF`, `_045_UF` (signer certificate outside its validity period) | The certificate carries the subject alternative names of the valid signer certificate. | It had none, so it differed from the valid one in two properties. |

**Expected results that rested on no requirement**

| Test case | Change | Why |
| --- | --- | --- |
| `IA_ProtocolFlow_020_UF` | REJ → INFO | OpenID4VP §14.3.2 is a SHOULD, and the `state` of another open transaction "corresponds to a recent Authorization Request"; §5.3 requires the comparison only for a request without holder binding. An RP that identifies the transaction by its `response_uri`, `nonce` and encryption key conforms. `_013_UF` (a random `state`, `G/O`) is an earlier row and stays. |
| `SM_IssuerIntegrity_071` | ACC → INFO | The clauses make `iss` optional for the issuer; none requires a Verifier to accept a credential without it, and RFC 9901 §9.7 leaves the required claims to the Verifier (as `SM_Validity_025`). `RP_PP_SM_Revocation_035` stays ACC for the token in JWT format: Token Status List §8.3 lists the required claims of a token, and `exp` and `ttl` are not among them. |
| `RP_PP_SM_Revocation_035` (CWT, the `b` variant and its `RP_AP` forms) | ACC → INFO, `G/R` → `G/O` | The Status List Token of an mdoc is the revocation list of its MSO, and the draft of ISO/IEC 18013-5 second edition §12.3.6.3 that step (b) of `_042_UF` cites for the identifier list is cited for it as well ("The exp claim shall be present"): `@owf/mdoc` 0.11.0 requires `exp` of the status list of an MSO on that ground, and EUDIPLO's main (`387d4bd`) therefore refuses the token. The suite cannot demand that an RP uses a token a profile it may follow forbids, nor, with the sentence unverified, that it refuses it. The `a` variant (JWT) stays ACC. |
| `RP_PP_SM_Revocation_042_UF` step (b) | NOSTAT → INFO | The sentence that requires `exp` in an identifier list is cited from a draft of ISO/IEC 18013-5 second edition that could not be read, the reason `_049_UF` gives for recording a list without `sub` or `iat`. Steps (a) and (c) rest on RFC 8392 §3.1.4. |
| `SM_Validity_028`, `_030`; `RP_PP_SM_Revocation_033` (CWT), `_041` | Gated by the new ICS item RP.P.21 besides RP.P.5. | RP.P.5 declares the leeway RFC 7519 permits for JWT claims. ISO/IEC 18013-5 §9.3.1 and Token Status List §8.3 step 4c name none, so an RP that applies its tolerance to JWT claims only and compares `validUntil` or a CWT `exp` as they are declares RP.P.5 Yes truthfully and failed these rows. §8.7 said "the RP's declaration covers every time comparison it makes" and denied it for certificates; the declaration now has a scope. EUDIPLO declares RP.P.21 No: its `skewSeconds` is documented for credential JWT time validation. |
| `RP_Inf_SM_TrustMechanisms_016`, `_020` | `S/R` → `S/O`; the definitions name the declaration as their basis. | The rows cited ETSI TS 119 602 clause 6.3.15 and TS 119 612 clause 5.3.15, whose text requires the opposite: a list "with a Next update occurring in the past shall be discarded as expired". The grace period is decision 4 of §8.1, a tolerance the RP declares (RP.T.2, RP.T.3); within it the rows hold the RP to its declaration, as `_004` does. Decision 4 itself is not changed here. That it lets an RP begin to use a version that has already expired, which the clause forbids "to reduce the risk of a substitution by an attacker", is open for the maintainers (§9). |
| `RP_PP_SM_Revocation_047_UF` | `G/R` → `S/R`; references ECCG ACM and HAIP 7 instead of HAIP 6.1. | Step (c), `ES256K`, rests on the agreed cryptographic mechanisms, an EUDI requirement, as `_019_UF` does; HAIP 6.1 names no algorithm and is about a JWT. |
| `MS_ProtocolMessages_007` (check `request-parameters`) | A `scope` besides `dcql_query` fails only when its value is a declared alias of a DCQL query. | OpenID4VP §5.1 forbids "a scope parameter representing a DCQL Query" besides `dcql_query`, not any `scope`: an RP that also sends `scope` `openid` failed. Which values are aliases is agreed outside the request (§5.5), and the Conformance Wallet defines none, so in a run the `scope` is reported in the detail of the check. The self-validation declares the alias its fault uses. |
| `DM_IdentifyingData_015`, `_017_UF` | Gated by the new ICS item RP.P.22. | Which claims paths an RP sends is its choice (OID4VP §6.3, §7), as `multiple` (RP.P.17) and `claim_sets` (RP.P.18) are: no clause requires an RP to be configurable with a path that holds `null`. Without the item an RP that takes no such path had no way to declare it, and both rows ended INCONCLUSIVE (the query could not be started). EUDIPLO declares RP.P.22 No: its presentation configuration takes strings and numbers as path elements (`ClaimsQuerySchema`, main `387d4bd`) and answers a `null` with HTTP 400. `_014` and `_016_UF` (an index) are not gated: a number is a path element EUDIPLO and the reference RP take. |

**Positive controls**

- `RP_AP` test cases that expect `NOSTAT` for a Status List Token (174 with those of the identifier list, which
  `_032` already gated) are gated by the positive test case of the token for the category, `RP_AP_SM_Revocation_001`
  (ACC and `FETCHED`), not by `IA_MainInteraction_002` to `_004`. For an attestation `NOSTAT` follows RP.R.2: an RP
  that declares "accept and flag" and never retrieves or validates a status list flags every attestation, passed the
  baseline and passed every one of these negatives. For a PID `NOSTAT` is a rejection, which the baseline tells from an
  acceptance; `RP_PP_SM_Revocation_020_UF` to `_024_UF` are gated by `_001` as well, like the rows of §8.7 and §8.11.
- `IA_ProtocolFlow_016_UF`, `_017_UF` and `_019_UF` expect only `NO_SUCCESS` and are gated by `_010` and `_014`, which
  expect a failed transaction: an RP that reports every transaction as failed passed the chain. Their first step is
  now a valid presentation that must be accepted. `_015` and `_018`, whose steps all expect a failed transaction, are
  gated by `IA_MainInteraction_001`. A control with several entries means "one of them" (§9 item 5), so the accepting
  baseline could not simply be added to the control.
- The validator checks `holder-binding`, `state` and `vp-formats` end as unmet (`requires dcql`) when the credential
  queries of the `dcql_query` cannot be read. They ended as not applicable ("asks for no PID"), which a `CONF` step
  counts as met.

**Variations added**

| Row | Stimulus | Basis |
| --- | --- | --- |
| `SM_TrustMechanisms_009_UF` step (b) | PID of `PP-F`, a new entity of `TL-PID` whose anchor certificate becomes valid one day after the PKI is made; its signing certificates are valid | RFC 5280 §6.1.3 (a)(2), as step (a) for `notAfter`. §8.11 gave the reason for not writing the anchor at the boundary of the tolerance; it does not hold for an anchor valid from tomorrow, which is made once per run like `PP-E`. |
| `RP_PP_SM_Revocation_057_UF` (new), `_047_UF` step (f) | Status List Token (JWT, CWT) and identifier list signed with a P-192 key under `ES256` | OIA_03, ECCG ACM, HAIP 7, as `SM_IssuerIntegrity_036_UF` step (a) for the credential. |
| `RP_PP_SM_Revocation_045_UF` steps (c), (d); `_056_UF` steps (i), (j); `_047_UF` step (e); `_049_UF` step (f) | Identifier list: signer certificate and intermediate CA just outside the tolerance, a `nil` signature, the trust anchor in `x5chain` (INFO) | As `_039_UF`, `_052_UF`, `_022_UF` and `_024_UF` for the Status List Token. `identifier-list.intermediate-expired-just` and `-not-yet-valid-just` existed and no row used them. |
| `RP_AP`: `SM_IssuerIntegrity_003_UF`, `_036_UF` (SD, MD), `_058_UF` step (a), `_059_UF`, each with `Q`, `PB`, `E` | `ES256K`, a P-192 and an RSA-1024 key, a `COSE_Mac0` keyed with the public key | §8.11 derived `alg` `none` and `HS256` for SD-JWT VC only. Of `_058_UF` the step with a verdict is derived; its two `INFO` steps are recorded once, for the PID. |
| Self-validation: `request.signature-bitflip`, `request.access-certificate-expired`, `-not-yet-valid`, `-ca-x`, `request.registration-certificate-expired`, `-signature-bitflip`, `-ca-x` | A request object whose signature does not verify; an access certificate outside its validity period or issued by `CA-X`; a registration certificate that has expired, has a broken signature or is signed by `CA-X` | The checks `request-signature`, `access-certificate-chain`, `access-certificate` and `registration-certificate` (`SM_RpIntegrity_001`, `_003` to `_005`) had no fault that proved them. The validity period of the access certificate is now reported by `access-certificate` alone; `access-certificate-chain` validates the path above it. |

Not written, with the reason:

- An inconsistent validity period that has not ended (`SM_Validity_027_UF`, `_035_UF`, `RP_PP_SM_Revocation_037_UF`):
  an end before the start lies in the past, or the start lies in the future, so every RP that passes the plain expiry
  rows rejects these without comparing the two values. They stay as §8.7 wrote them (REJ by the expiry rule, an HTTP
  5xx fails); their comments now say that they show no comparison.
- A trust list (`TL-PID`, `TL-PUB`, `TL-QEAA`, the LOTL) whose signing or sealing certificate has expired or is not yet
  valid. The RP is configured with the scheme operator certificate, or takes that of `TL-QEAA` from the pointer of the
  LOTL, and compares it with the certificate of the list (`trust-list-signer`): a version sealed by another
  certificate fails for that, whatever its validity period, so the stimulus needs a list whose configured certificate
  is itself outside its period, which a run cannot produce for a list that is configured at its start. ETSI TS 119 602
  clause 6.8 and TS 119 612 clause 5.7 and Annex B were read for a sentence that makes the validity period of that
  certificate a condition for using the list and none was found; a row for `TL-QEAA`, with a LOTL version that points
  to an expired certificate, would be `INFO`.
- A CA certificate with a weak key (P-192, RSA-1024): the test PKI signs with WebCrypto keys, which exist for the
  agreed curves only, so a CA of that kind needs a second signing path in the forge and a rule on CA keys in the
  reference validator. The key of the signing certificate is covered for the credential and now for the lists.
- An RSA-1024 key for a Status List Token or an identifier list: the key type and the algorithm cannot be separated,
  and an RP that accepts only ECDSA for a list refuses it by its algorithm.
- A not-before time of the registration certificate: the check `registration-certificate` compares `exp` only.

14 faults are new: 7 of the request, 4 of the identifier list at the boundary and on its signature, and 3 of a list
signer key on P-192 (`PP-F` is an entity, not a fault). The reference validator changed in four
places: `sd_hash` under a refused `_sd_alg`, the `scope` rule, the `dcql` prerequisite, and the time at which the path
of the access certificate is validated.

### 8.13 SD-JWT VC draft-28 (2026-12-18)

Decision of the maintainer: the suite follows the latest draft of SD-JWT VC, not the one the FCAF reference table pins.
The latest draft at the IETF datatracker on 2026-12-18 is draft-ietf-oauth-sd-jwt-vc-28 of 30 November 2026
(<https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.txt>); the FCAF pins draft-13 (`references.md` at `570dcf9`), and this catalogue cited draft-16 until now. The
overlay's references page defines `[SD-JWT VC draft-28]` beside the FCAF's `[SD-JWT VC]` and states the deviation; the
test cases cite the new key. Draft-13, draft-16 and draft-28 were read in full and compared.

Section numbers of draft-16 as this catalogue and the definitions cited them, and where the text is in draft-28
(draft-18 inserted section 2.2.2.2 for `aka_vcts`, draft-19 section 3 on HTTP retrieval and a security consideration):

| Subject | draft-13 | draft-16 | draft-28 |
| --- | --- | --- | --- |
| `typ` header | 3.2.1 | 2.2.1 | 2.2.1 |
| `vct` claim | 3.2.2.1 | 2.2.2.1 | 2.2.2.1 |
| `aka_vcts` claim | none | none | 2.2.2.2 |
| Registered JWT claims (required, optional, not selectively disclosable) | 3.2.2.2 | 2.2.2.2 | 2.2.2.3 |
| Public and private claims, data URIs | 3.2.2.3 | 2.2.2.3 | 2.2.2.4 |
| SD-JWT VC without selectively disclosable claims | 3.2.2.4 | 2.2.2.4 | 2.2.2.5 |
| Verification and processing (`cnf`, `status`) | 3.4 | 2.4 | 2.4 |
| Issuer key discovery and validation (`x5c`, JWT VC Issuer Metadata) | 3.5 | 2.5 | 2.5 |
| JWT VC Issuer Metadata | 5 | 3 | 4 |
| Type Metadata | 6, 8, 9 | 4 | 5 |
| Integrity of referenced documents | 7 | 5 | 6 |
| Ecosystem-specific key verification methods | 10.2 | 6.2 | 7.3 |
| Issuer phone-home, remote key references in `cnf` | 11.3 | 7.3 | 8.3 |

What the draft changes for a Relying Party, and what the suite does with it:

| Rows | Change | Clause of draft-28 |
| --- | --- | --- |
| `SM_IssuerIntegrity_007_UF`, decision 6 | Expected result unchanged (`REJ`). It no longer deviates from the specification: the note that "both vc+sd-jwt and dc+sd-jwt should be accepted as the value of the typ header for a reasonable transitional period" was in drafts up to 18 and is gone (document history, -19). The remaining note of §8.2 on decision 6 is closed. | §2.2.1: "The typ value MUST use dc+sd-jwt." |
| `SM_IssuerIntegrity_038_UF` to `_040_UF`, ICS-20 (RP.P.13) | `POLICY` unchanged. Draft-16 had no sentence on `iss` beside `x5c`; draft-28 makes the check a policy of the recipient in so many words and names a subject alternative name as a binding. It still does not say how the two are compared, so the comparison of ICS-20 stays the suite's. | §2.5: "An iss claim, if present, is not authenticated by this mechanism (see below); a recipient MAY reject an SD-JWT VC whose iss value is not bound to the end-entity certificate according to its policy"; "A recipient MUST NOT treat inputs of other mechanisms as identifying the Issuer unless its policy binds them to that identity, for example an iss value to the end-entity certificate through a Subject Alternative Name (Section 4.2.1.6 of [RFC5280]) or a configured mapping, and the recipient has verified that binding." |
| `SM_IssuerIntegrity_071` | `INFO` unchanged: `iss` stays OPTIONAL, and with `x5c` the issuer is the subject of the certificate. | §2.2.2.3, §2.5 |
| `SM_IssuerIntegrity_017_UF`, `_018_UF` | `INFO` unchanged; the sentence is reworded and now covers subclaims, and `aka_vcts` joined the list. The reference validator's `disclosures` now also fails a Disclosure that carries `aka_vcts`, a member of `cnf` or `status`, or an element of `aka_vcts`. No test case presents these: the rule binds the issuer, as for `iss` and `exp`. | §2.2.2.3: "The following registered JWT claims, including any of their subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed" |
| `SM_IssuerIntegrity_013_UF`, `_070_UF`; reference validator, check `format` | Expected results unchanged: the credential of `_013_UF` carries no `aka_vcts`. New in the reference validator: a credential is of the requested type when `vct_values` names its `vct` or a value of its `aka_vcts`. A test case that presents a credential of another `vct` with the requested type in `aka_vcts` is a candidate, not written: the sentence says how a Verifier matches a type, and OpenID4VP 1.0, which defines `vct_values`, predates the claim. | §2.2.2.2: "For the purpose of type matching, a Holder or Verifier treats an SD-JWT VC as being of a given type, if that type is the vct value or one of the values of the aka_vcts array." |
| `SM_Validity_025` | `INFO` unchanged: `exp` and `iat` are OPTIONAL in draft-13, draft-16 and draft-28 alike, and `iat` stays one of the two claims that may be selectively disclosed. | §2.2.2.3 |
| `SM_DeviceBinding_018_UF` | `INFO` unchanged. The "SHOULD" of draft-16 is a lower-case "should" in draft-28, so the text is advice only. | §8.3: "Only confirmation methods that do not require remote retrieval of key material should be supported." |
| `SM_Revocation_*` | Unchanged. The check of the status stays a SHOULD, and the consequence of leaving it out is now stated. | §2.4: "If status is present in the verified payload of the SD-JWT, the status SHOULD be checked. A Verifier that does not check the status cannot detect that the Verifiable Digital Credential has been revoked or suspended and accepts that risk according to its policy." |
| `SM_IssuerIntegrity_004_UF`, `_005_UF`, `_026_UF`, `_030_UF` to `_034_UF`, `_049_UF` | Unchanged. The validation of the `x5c` chain now names its rules, which are those the rows cite, and says that a certificate in `x5c` is no trust anchor. | §2.5: the recipient "validates the X.509 certificate chain according to Section 4.1.6 of [RFC7515] and [RFC5280] against a trust anchor permitted for the Issuer according to policy (a certificate in the x5c header parameter is not a trust anchor merely because it is included there)" |
| `DM_IdentifyingData_008`, `_009` | Unchanged; the "MAY" of the sentence is a "can" in draft-28. | §2.2.2.5: "An SD-JWT VC can have no selectively disclosable claims. In that case, the SD-JWT VC MUST NOT contain the _sd claim in the JWT body." |
| Media type | Unchanged: `dc+sd-jwt` as `typ` and as the format identifier of the credential query. The requirement is now scoped to where a media type is used. | §2.1: "Where a media type is used to identify an SD-JWT VC compliant with this specification, it MUST be application/dc+sd-jwt" |

Not tested on the Relying Party side, as before: the JWT VC Issuer Metadata (§4; the profile resolves the issuer key
from `x5c`, HAIP 6.1.1), and the processing of Type Metadata by a Verifier (§5.7: "This specification does not require
every Holder or Verifier to process Type Metadata"). What an adapter reports as the issuer of a credential is not
compared with the certificate; the second sentence of §2.5 quoted for `_038_UF` would be the basis of such a check.

### 8.14 Certificate profiles and the CA of a status list (2026-12-29)

From the feedback of an implementer whose verifier refused the positive test cases. The test material was at fault, not
the expected results.

| Object | Change | Basis |
|---|---|---|
| Signing certificates of every entity | A certificate policy, the CRL and the certificate of the CA, and an organisation identifier; before, only document signers had a CRL. The signature faults keep these fields, so the defect of the fault stays the only one. | ETSI EN 319 412-2 GEN-4.3.3-2, GEN-4.4.1-2, -8; EN 319 412-3 LEG-4.2.1-2; TS 119 412-6 PID-4.4.3-01, QEA-7.2.1-01, PSB-8.2.1-01 |
| Certificates that sign PIDs, WIAs and KAs | The QcType `id-etsi-qct-pid` or `id-etsi-qct-wal`. | TS 119 412-6 PID-4.5-01, WAL-5.2-01 |
| Certificates that sign QEAAs and PuB-EAAs | The statements of a qualified seal certificate; for a PuB-EAA `QcPSB` as well. | TS 119 412-6 clauses 7 and 8 |
| Access certificate | The CRL and the certificate of `CA-AC-A`. | TS 119 411-8 clause 6.6.1, through EN 319 411-1 to EN 319 412-2 GEN-4.4.1-2, -8 |
| mdocs of `PP-A` | The status reference names `CA-PP-A-REV`. An MSO may leave `certificate` out only where the CA of the document signer also issued the signer of the list. | CIR 2024/2979 Annex II point (6) EAA-6.2.10.1-06.1, -06.2 |
| `RP_PP_SM_Revocation_031`, `RP_AP_SM_Revocation_031` | `certificate` holds the CA that issued the signer of the list; before, it held the certificate of the signer itself. The PID is one of `PP-B`, which could leave it out. | EAA-6.2.10.1-06.1, -06.1.1 |

Open: no test case names a wrong CA, which would show whether a Relying Party uses the element.

### 8.15 Pointers of the trusted lists to themselves (2026-12-29)

From the same feedback. `TL-PID`, `TL-WP`, `TL-AC` and `TL-RC` carry a pointer to themselves in `PointersToOtherLoTE`,
in every version a test publishes: ETSI TS 119 602 Tables D.1, E.1, F.1 and G.1, "The PointersToOtherLoTE component
shall contain a pointer to the present [...] list itself". The pointer has the members of clause 6.3.13: the location,
the certificate of the scheme operator, and the list type, operator name, scheme rules, territory and media type.
`TL-PUB` has none, since Table H.1 forbids it. In a list sealed by `CA-X` or by a lookalike of the scheme operator the
pointer names the certificate of that signer, as a forger would write it: otherwise a Relying Party that trusts the
certificate the list brings could refuse the list for its pointer, and the test case would not show the flaw.

The reference validator refuses a list without this pointer (`trust-list-type`). No test case presents such a list: no
requirement was found that a Relying Party has to refuse it.

## 9. Next steps

The written test cases and the catalogue rows changed to make them executable are listed in the
[overlay README](fcaf-overlay/README.md) ("Baseline", "Beyond the baseline", "Test book"); the harness delivery phases
in [harness-design.md](harness-design.md) §11.

1. **FCAF contribution.** Contact the FCAF maintainers about adding the Relying Party SUT before opening a pull
   request (decision 8); the other open points before that pull request are in the overlay README.
2. **Test book.** The `RP_TB_*` items are defined and reported as REVIEW in every run, but not rendered: the FCAF
   defines no test book format yet.
3. **Objectives not written**, each blocked outside the harness:
   - ISO/IEC 18013-5 proximity: `SM_SessionBinding_010`, `SM_DeviceBinding_012`, `SM_RpIntegrity_010`, `_011` (§5.5).
   - ISO/IEC 18013-7 Annex C: `MS_ProtocolMessages_006`.
   - Revocation by CRL (optional check): `SM_IssuerIntegrity_035`. The same holds for the certificates that sign
     Status List Tokens and identifier lists and for the document signer of an mdoc: no test case presents a revoked
     one. Decision kept on 2026-12-18 (§8.8); it needs an ICS item per certificate kind (ICS-16). The profile of the
     signing certificates (ISO/IEC 18013-5 Annex B, Table B.3; ETSI EN 319 412-2) carries a CRL distribution point, so
     the Test Trust Infrastructure serves an empty CRL of every CA (harness design section 4.7). Without it a Relying
     Party that checks the CRLs of the certificate path and fails closed refuses every credential, the valid ones
     included (EUDIPLO since EUDIPLO/eudiplo#1871).
   - Several RP Instances or services: `RP_Inf_SM_TrustMechanisms_007`, `SM_RpIntegrity_008`.
   - Intermediaries (`P-INT`, a second Relying Party behind the SUT): `SM_RpIntegrity_009`, `UC_Presentation_020`,
     `_021`.
   - No cryptographic binding scheme for combined presentations: `UC_Presentation_012_UF` (§8.2).
   - No channel for the registration certificate of an attestation provider: `SM_TrustMechanisms_017_UF`.
   - The cross-device QR code exists only in the RP's user interface: `IA_Engagement_002`.
   - Partly executable: the redirect to a plain-HTTP or internal target of `RP_PP_IA_Supportive_005_UF` and the
     absent request to the link-local address of `_006_UF`.

   `RP_Inf_SM_TrustMechanisms_010` and `_011` are not written because other test cases cover them.
4. **Polaris negative vectors** (issue 10): the vectors at the commit issue 10 links that had no counterpart row are
   rows now (`SM_SessionBinding_011_UF` to `_013_UF`, `SM_DeviceBinding_015_UF`, `_016_UF`,
   `SM_IssuerIntegrity_016_UF` to `_018_UF`, `_029_UF`, `_038_UF` to `_042_UF`, §8.4). The last one,
   `x5c-includes-anchor`, is `SM_IssuerIntegrity_049_UF` and `RP_PP_SM_Revocation_024_UF` since 2026-12-18, with the
   outcome recorded (`INFO`, §8.6). The status vectors keep `NOSTAT`.
5. **Coverage audit** (2026-12-17, §8.5). Open after the repairs:
   - `SM_Validity_020` (`POLICY`, RP.P.12) presented for a query of its own without a positive case; since
     2026-12-18 `SM_Validity_036` is that case and gates it (§8.7).
   - An SD-JWT VC without `exp`: no clause was found that requires a Relying Party to refuse it; `SM_Validity_025`
     records the outcome (`INFO`) until one is named.
   - `SM_IssuerIntegrity_036_UF` step (b) cannot show a key size check of an RP that accepts no RSA algorithm; an ICS
     item for the accepted signature algorithms would let the step apply only where it is meaningful.
   - `SM_RpIntegrity_001` verifies request objects signed with `ES256`, `ES384` or `ES512` only: a Relying Party that
     signs with RSASSA-PSS (`PS256` to `PS512`), also among the agreed mechanisms, still fails; the admitted set needs a
     decision and an RSA verifier. Of a multi-signed DC API request every signature that carries `x5c` is verified
     since 2026-12-18 (§8.10); one for another Client Identifier Prefix is recorded.
   - `RP_Inf_SM_TrustMechanisms_009_UF`: the `CA-X` signer of the Trusted List differs from the scheme operator
     certificate in more than its key (subject, no `id-tsl-kp-tslSigning`); since 2026-12-18 `_036_UF` to `_039_UF`
     present a signer that differs in its key only, for each list (§8.11).
   - Decision 4 (grace period after `NextUpdate`) against ETSI TS 119 602 clause 6.3.15 and TS 119 612 clause 5.3.15,
     which require a list whose `NextUpdate` has passed to be discarded: `RP_Inf_SM_TrustMechanisms_004`, `_016` and
     `_020` hold an RP to the grace period it declares and make it begin to use a version that has already expired.
     Whether the suite keeps a declared grace period at all needs the maintainers' decision (§8.12).
   - Controls are alternatives (one PASS suffices). `UC_Presentation_007_UF` is gated by `_006` only; a test case that
     needs two controls at once (there also the PuB-EAA baseline) relies on the ICS profile for the second.
6. **Certificate and signature variations** (2026-12-18, §8.6). Open after the new rows:
   - The certificate path variations of a Status List Token beyond `RP_PP_SM_Revocation_020_UF` (incomplete chain,
     path length, `keyCertSign`, an intermediate that is not yet valid): since 2026-12-18 `RP_PP_SM_Revocation_050`
     to `_052_UF`, and `_055`, `_056_UF` for the identifier list, with the status lists of `PP-I` (§8.11). The
     attestation categories have no entity with an intermediate CA, so these have no `RP_AP` variant. The trust list
     signers have the look-alike of §8.11 and none of the path variations (they are self-signed certificates the
     Relying Party is configured with, or that a pointer names); the credentials of QEAA, PuB-EAA and EAA have those
     of §8.8 and §8.11.
   - `SM_IssuerIntegrity_047_UF` (CA certificate as signer, no `digitalSignature`) and `SM_DeviceBinding_022_UF`
     (`d` in `cnf.jwk`) stay `INFO` until a clause that binds the Relying Party is named; ITU-T X.509 and ISO/IEC
     18013-5 Annex B were not read.
   - `KEY_FETCH` records the request to a key reference without a verdict. A profile statement that forbids
     following `jku`, `x5u` or a URL in `kid` would let it become one.
   - A credential whose `_sd_alg` is `sha-384` with an `sd_hash` computed with SHA-256 needs two changes in one step
     (the credential variant and the KB-JWT); `SM_DeviceBinding_024_UF` covers the rule with the default credential.
   - The positive test cases `SM_IssuerIntegrity_054`, `_062`, `_064` and `SM_DeviceBinding_025` are selected by
     ICS-22 and ICS-23; a Relying Party that declares neither is not tested for a clean rejection of SHA-384,
     SHA-512 or COSE -9.
7. **Time values** (2026-12-18, §8.7). Open after the new rows:
   - The boundary test cases depend on how soon the RP evaluates an artifact after the harness built it: a negative
     with a value in the future (`nbf`, `validFrom`, the `iat` of a KB-JWT or a Status List Token, a certificate's
     `notBefore`) within the boundary margin (at least one minute), a positive with a value in the past inside the
     tolerance (`exp`, `validUntil`, as `SM_Validity_002` before) within `T_skew`/2. A step that failed after that
     time ends INCONCLUSIVE (§8.7). An RP that declares a `T_skew` of a few seconds gets INCONCLUSIVE for the
     positive test cases inside the tolerance whenever a step takes longer than half of it; that is the limit of
     what a boundary of that size can show.
   - `SM_SessionBinding_014` (KB-JWT half of `T_kb` old), `SM_Validity_025` (no `exp`, no `iat`), `_026_UF` (`iat` string),
     `_033_UF` steps (d) and (e) (another CBOR time encoding), `_034_UF` (`signed` in the future, `validFrom` before
     `signed`), `_037_UF` (expiry date that is no date), `SM_IssuerIntegrity_068_UF` and
     `RP_PP_SM_Revocation_040_UF` (certificate inside the tolerance) stay `INFO` until a clause that binds the
     Relying Party is named; ISO/IEC 18013-5 was not read.
   - Not written: the trust anchor at the boundary (the signer of a Status List Token under an intermediate CA at the
     boundary is `RP_PP_SM_Revocation_052_UF` since, §8.11), an identifier list issued in the future, a `NextUpdate` before the issue date of a LoTE or Trusted List, and
     the boundary of the transaction lifetime `T_tx`. Since 2026-12-18 the issue date in the future and the missing
     `NextUpdate` of a list are `RP_Inf_SM_TrustMechanisms_027_UF` and `_028_UF`, and the identifier list without
     `iat` is `RP_PP_SM_Revocation_049_UF` (all `INFO`, §8.8).
   - The QEAA, PuB-EAA and EAA credentials have the expired credential of `SM_Validity_001_UF` and `_010_UF`
     (§8.8) and, since §8.11, the credential that is not yet valid and the two ends of the validity period just
     outside the tolerance; the positive rows inside the tolerance and the time variations of `SM_SessionBinding`
     stay PID only. Their Status List Tokens and identifier lists have the time variations through `RP_AP`.
8. **Revocation and trust** (2026-12-18, §8.8). Open after the new rows:
   - `RP_PP_SM_Revocation_049_UF` (type header, `sub` and `iat` of an identifier list) stays `INFO` until ISO/IEC
     18013-5 second edition is read; `RP_Inf_SM_TrustMechanisms_027_UF`, `_028_UF` and `_032_UF` stay `INFO` until a
     clause that binds the Relying Party is named.
   - The rollback rows (`RP_Inf_SM_TrustMechanisms_005_UF`, `_018_UF`, `_022_UF`, `_026_UF`) rest on a clause that
     binds the scheme operator; a decision whether they stay `REJ` or become `INFO` is open (§8.8).
   - RP.T.4 decides both a version whose seal fails and a list that cannot be retrieved or read. An RP that keeps the
     last valid version in one case and discards it in the other cannot declare that; a second ICS item would be
     needed.
   - `trusted-list.reference-partial` (`RP_Inf_SM_TrustMechanisms_019_UF`, fourth version) gives the
     `SchemeInformation` element an `Id` attribute so that the signature can reference it; the XML schema of ETSI TS
     119 612 was not checked for that attribute, so an RP that validates a list against the schema may refuse this
     version for that reason. A reference with an XPath filter would avoid the attribute; the signing library of the
     harness does not produce one.
   - The signer faults of a list (`trust-list.sealed-by-ca-x`, `trusted-list.signer-ca-x`,
     `trusted-list.lotl-signer-ca-x`) use an ordinary certificate of `CA-X`, which differs from the scheme operator
     certificate in subject and extended key usage too (item 5); `_036_UF` to `_039_UF` add the look-alike (§8.11).
   - Not written: the status of the RP's registration and access certificates, a list unreachable past its
     `NextUpdate`, a Status List Token rolled back to an older, still valid one (no rule, §8.11), the attack
     variations of `TL-WP`, `TL-AC` and `TL-RC` (lists the RP does not validate credentials against), and the
     credential-level rows whose stimulus names an attribute or the type of the PID. Written since (§8.11): a
     suspended and an application-specific status for the attestation categories (`RP_PP_SM_Revocation_053_UF`,
     `_054_UF`), the endpoint failures of `TL-PUB` and the LOTL, and 28 further credential-level rows per category.
   - Not run against EUDIPLO. Its trust handling (`RP.T.4: Discard`, a cache the adapter clears) decides the
     outcome of the endpoint rows.
9. **What the Relying Party receives beyond the credential** (2026-12-18, §8.9). Open after the new rows:
   - `SM_SessionEncryption_017_UF` (`kid`), `SM_IssuerIntegrity_072_UF` (`iss` not a string) and
     `UC_Presentation_013` (both options of a credential set) stay `INFO` until a clause that binds the Relying Party
     is named. `NO_SUCCESS` (`IA_ProtocolFlow_016_UF`, `_017_UF`, `_019_UF`) could become a rejection if a profile
     said how a Verifier answers an error response it cannot use.
   - The twelve new variants of `default_query_pid` have not been configured in EUDIPLO. Its adapter leaves out a
     variant that EUDIPLO refuses, with a warning, and the two that need ICS-24 or ICS-25, which its ICS does not
     declare; the test cases of a variant left out end INCONCLUSIVE.
   - A Relying Party reports the attributes of a claims path with an index under a name with that index
     (`nationalities.0`) and those of a path with `null` under the path before it; an adapter maps its product's
     result to that.
   - Not written: see the list at the end of §8.9.
10. **The requests the Relying Party sends** (2026-12-18, §8.10). Open after the new rows:
    - `SM_SessionBinding_021_UF` is `INFO`: OpenID4VP §8.4 and Appendix B.3.3.1 bind the Wallet, and §8.6 does not
      name the transaction data. It becomes `REJ` when a clause that binds the Verifier is named (§8.10).
    - `MS_CredentialFormats_003` fails an RP that uses `trusted_authorities` of type `etsi_tl`, which HAIP 1.0 does
      not forbid; whether the row admits that type is open (§8.10).
    - `MS_ProtocolMessages_005` now requires `response_type` through the DC API, and `MS_CredentialFormats_001` the
      whole DCQL syntax. Neither has been run against EUDIPLO, nor have the two new variants of `default_query_pid`
      with the optional attributes been configured there; its adapter leaves out a variant EUDIPLO refuses, with a
      warning. EUDIPLO declares neither ICS-26 nor ICS-27.
    - The rule for a request without holder binding and the rules for a multi-signed request are proven by their
      self-validation faults; no product has sent such a request to the harness.
    - Not written: see the list at the end of §8.10.
11. **Follow-up of the coverage audit** (2026-12-18, §8.11). Open after the new rows:
    - `RP_PP_SM_Revocation_053_UF` expects REJ for a suspended QEAA, PuB-EAA or EAA on the meaning Token Status List
      §7.1 gives the value; the draft has no "MUST reject" for any status value. If a profile lets a Relying Party
      accept a suspended attestation for some use, the `RP_AP` variants become `POLICY` with an ICS item.
    - The 116 new test cases have not been run against EUDIPLO. Its adapter must issue a PID of `PP-I` with a status
      list (`_050` to `_052_UF`, `_055`, `_056_UF`); the `RP_AP` variants apply as its ICS declares RP.G.3 to RP.G.5.
    - `[ETSI TS 119 412-6]`, which `SM_IssuerIntegrity_027_UF` cites, has its row on the references page of the
      issuer overlay only. The issuer page is appended to the Relying Party page, so the row has to move from
      `packages/fcaf-render/pages/references-issuer.md` to `references-rp.md` in one change of both tracks.
    - Not written: see the list at the end of §8.11.
