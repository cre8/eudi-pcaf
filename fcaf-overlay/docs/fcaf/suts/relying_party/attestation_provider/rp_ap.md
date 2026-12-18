# Relying Party - Attestation Provider interface

The `(rp_ap)` test class covers the interface between the Relying Party and Attestation Providers in presentation flows: retrieving and validating the status lists and identifier lists that QEAA Providers, PuB-EAA Providers and non-qualified EAA Providers publish. Its test cases are those of the `(rp_pp)` class with the same numbers, for `default_credential_A` issued in one of three categories: variant `Q` as a QEAA by `QP-A`, `PB` as a PuB-EAA by `PB-A`, and `E` as a non-qualified EAA by `EP-A`. Variant `a` uses a Status List Token in JWT format with a credential in SD-JWT VC format, variant `b` a Status List Token in CWT format with a credential in mdoc format.

What changes with the category is the root of trust of a status list, which `default_trust_configuration_rp` defines per category: the anchor of the granted qualified EAA service of `QP-A` in `TL-QEAA`, the PubEAA/Revocation anchor of `PB-A` in `TL-PUB`, or the anchor `CA-EP-A` that the rulebook of `default_credential_eaa` defines. When a status list cannot be used, the Relying Party applies the policy it declares in ICS item RP.R.2 instead of rejecting the presentation.

A test case of this class that expects no positive status statement for a Status List Token is gated by the positive test case of the token for the category (`RP_AP_SM_Revocation_001`, which expects the presentation to be accepted and the status list to be retrieved), and one for an identifier list by `RP_AP_SM_Revocation_032`. The positive baseline of the category alone would not do: a Relying Party that declares "accept and flag as status unknown" in RP.R.2 and never retrieves or validates a status list flags every attestation, and would pass each of these test cases.

The following `(rp_pp)` test cases have no counterpart in this class:

- `RP_PP_SM_Revocation_011a_UF`, `_011b_UF` and `_044_UF` present a status list or identifier list signed under the issuance anchor of an entity that publishes a separate revocation anchor, and no entity of the attestation categories does.
- `RP_PP_SM_Revocation_050a` to `_052b_UF`, `_055` and `_056_UF` present a status list or identifier list whose signer certificate is issued by an intermediate CA, and no entity of the attestation categories has one.

The class also holds, with the same area and number and the category variant, 41 test cases of the `(rp_ws)` class at credential level. The root of trust, the issuer certificate and the resolution of the signing key differ by category, so these checks are shown for a QEAA, a PuB-EAA and a non-qualified EAA as they are for a PID:

- the issuer signature and its algorithm and key: an invalid signature (`SM_IssuerIntegrity_001`, `_020`), `alg` `none` and a MAC keyed with the public key (`_002`, `_058`, of which only the step with a verdict is taken), an algorithm or a key outside the agreed cryptographic mechanisms (`_003`, `_059`, `_036a`, `_036b`), a signature by a key the chain does not certify (`_050`, `_056`) and an empty signature (`_051`, `_057`);
- the certificate chain: none (`_004`, `_060`), one that ends in a root it carries itself (`_005`, `_026`), a self-signed signing certificate (`_006`, `_061`), and a signing certificate that the anchor did not sign (`_043a`, `_043b`);
- the validity period of the signing certificate: expired (`_030a`, `_030b`), not yet valid (`_031a`, `_031b`), and just outside the clock tolerance (`_065a`, `_065b`, `_066`);
- the validity period of the credential: expired (`SM_Validity_001`, `_010`), not yet valid (`_003`, `_011`), and just outside the clock tolerance (`_021`, `_023`, `_029`, `_031`);
- the device binding and the session: a presentation bound to another key (`SM_DeviceBinding_002`, `_009`), with an invalid or missing proof of possession (`_001`, `_003`, `_010`), or with the nonce of another request (`SM_SessionBinding_001`).

Each is gated by the positive baseline of its category (`RP_WS_IA_MainInteraction_002` to `_004`), and the Relying Party rejects the presentation in every category.
