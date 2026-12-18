# AP_WS_IA_Batch_003_UF

## Objective

- `SD+PA+Q`: Record how the QEAA Provider answers a credential request with more `jwt` proofs than its `batch_size`.
- `SD+PA+PB`: Record how the PuB-EAA Provider answers a credential request with more `jwt` proofs than its `batch_size`.
- `SD+PA+E`: Record how the non-qualified EAA Provider answers a credential request with more `jwt` proofs than its `batch_size`.

## References

- [OpenID4VCI] section 12.2.4
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-04, CRED-REQ-PROC-4.6.2.1-05, CRED-REQ-PROC-4.6.2.1-06, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-02, CRED-REQ-PROC-4.6.2.2-03, CRED-REQ-PROC-4.6.2.2-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Batch issuance and `batch_size`; `credential_reuse_policy` methods

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_Batch_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_Batch_001`, except that its credential request carries `batch_size` + 1 key proofs, each signed by another key of one KA that attests `batch_size` + 1 keys (fault `batch.over-size`).

## Expected results

1. Whether the Provider rejects the request (`invalid_proof` or `invalid_credential_request`) or issues the credentials is recorded; HTTP 5xx fails. OpenID4VCI 1.0 section 12.2.4 defines `batch_size` as "the maximum array size for the proofs parameter in a Credential Request", which the request exceeds, but states no rejection the Credential Issuer MUST give.

## Comments

The positive control is `AP_WS_IA_Batch_001` in the same variant: it shows that the Provider answers `batch_size` valid proofs of one KA with that many credentials, so what this test case observes follows from the one changed property and not from batch issuance as such.

Informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): `batch_size` is defined in section 12.2.4, not section 8.2, and no MUST requires the Credential Issuer to reject a larger `proofs` array. Rejecting it is the hardened behaviour; EUDIPLO enforces it for `attestation` proofs (it counts `attested_keys`), not for `jwt` proofs.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-BATCH`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-BATCH`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-BATCH`).
