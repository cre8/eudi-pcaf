| [Attestation-Based Client Auth draft-12] | draft-12 | [OAuth 2.0 Attestation-Based Client Authentication](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/12/), draft-ietf-oauth-attestation-based-client-auth-12 of 13 October 2026, the latest draft at the time of writing. The PID Provider and Attestation Provider test cases cite this draft and its section numbers. This deviates from the version OpenID4VCI 1.0 names and the FCAF pins: [IETF draft-attestation-based-client-auth] in this table is draft 07, which the Wallet Solution test cases cite. The sections are numbered differently (the Client Attestation JWT is section 5.1 in draft 07 and 4 in draft 12, the Client Attestation PoP JWT section 5.2 and 5.1, the verification rules section 9 and sections 7.1 and 7.2, the errors section 6.2 and 7.4, replay detection section 10.6 and 10.7), and drafts 08 to 12 changed rules these test cases rely on: neither JWT has an `iss` claim since draft 08, and the `client_id` of a request is compared with the `sub` of the Client Attestation JWT only; `nbf` is no longer listed; `iat` of the Client Attestation JWT is REQUIRED since draft 12; the section on the pushed authorization request endpoint of draft 07 is gone; a request with a DPoP proof and no `OAuth-Client-Attestation-PoP` is read as the DPoP combined mode; the header fields are Structured Fields. |
| [ETSI EN 319 411-1] | - | ETSI EN 319 411-1: Electronic Signatures and Trust Infrastructures (ESI); Policy and security requirements for Trust Service Providers issuing certificates; Part 1: General requirements. |
| [Issuer catalogue] | draft 0.2 | [PID Provider and Attestation Provider functional conformance tests: test catalogue](https://github.com/cre8/eudi-pcaf/blob/main/issuer-test-catalogue.md) of the eudi-pcaf project, with its decisions. |
| [RP catalogue] | draft | [Relying Party functional conformance tests: test catalogue](https://github.com/cre8/eudi-pcaf/blob/main/rp-test-catalogue.md) of the eudi-pcaf project, with its decisions. |
| [RFC 5280] | - | Same as [RFC5280]. |
| [OWASP] | - | [OWASP Top 10](https://owasp.org/www-project-top-ten/): the most critical security risks to web applications. |
| [OWASP API Security Top 10] | 2023 | [OWASP API Security Top 10](https://owasp.org/API-Security/): the most critical security risks to APIs. |
| [RFC 6749] | - | Same as [RFC6749]: The OAuth 2.0 Authorization Framework. |
| [RFC 6750] | - | [RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750): The OAuth 2.0 Authorization Framework: Bearer Token Usage. |
| [RFC 7636] | - | Same as [RFC7636]: Proof Key for Code Exchange by OAuth Public Clients (PKCE). |
| [RFC 9126] | - | Same as [RFC9126]: OAuth 2.0 Pushed Authorization Requests. |
| [RFC 8725] | - | Same as [RFC8725]: JSON Web Token Best Current Practices. |
| [RFC 9207] | - | [RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207): OAuth 2.0 Authorization Server Issuer Identification. |
| [RFC 9449] | - | [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449): OAuth 2.0 Demonstrating Proof of Possession (DPoP). |
| [TokenStatusList] | - | Same as [Token Status List]. |
| [TS3] | - | EUDI Wallet Technical Specification 3: Wallet Unit Attestations, with the Wallet Instance Attestation and the key attestation, in the [EUDI Wallet standards and technical specifications](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications). |
| [ETSI TS 119 412-6] | - | ETSI TS 119 412-6: Electronic Signatures and Trust Infrastructures (ESI); Certificate profile requirements for PID, Wallet, EAA, QEAA and PSBEAA providers. |
| [RFC 9111] | - | [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111): HTTP Caching. |
| [FAPI 2.0 Security Profile] | 1.0 | [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html), which [HAIP] section 4 has the Authorization Server comply with: sender-constrained access tokens, PKCE with `S256`, pushed authorization requests, authorization codes that live at most 60 seconds. |
| [RFC 7516] | - | [RFC 7516](https://datatracker.ietf.org/doc/html/rfc7516): JSON Web Encryption (JWE). |
| [RFC 9110] | - | [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110): HTTP Semantics. |
| [RFC 7519] | - | Same as [RFC7519]: JSON Web Token (JWT). |
| [RFC 2397] | - | Same as [RFC2397]: The "data" URL scheme. |
