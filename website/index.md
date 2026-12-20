# Peer Conformance Assessment Framework (PCAF)

!!! warning "Unofficial draft"

    This site is not published or endorsed by the European Commission. It uses the method and the test case format of the Commission's Functional Conformance Assessment Framework (FCAF), as on its `submitted` branch at commit `@FCAF_SUBMITTED@`, for a proposed **Relying Party** System Under Test and draft **PID Provider** and **Attestation Provider** Systems Under Test. Wallet Solutions are tested with the official FCAF at [conformance.eudi.dev](https://conformance.eudi.dev).

The PCAF specifies functional conformance test cases for the **peers** of a Wallet Unit: the systems it talks to in the EUDI Wallet ecosystem. It is for

- **Relying Parties** and vendors of verifier software,
- **PID Providers**, **QEAA**, **PuB-EAA** and **non-qualified EAA Providers** and vendors of issuer software,
- the conformity assessment bodies, test laboratories, supervisory bodies and registrars that assess them.

It is not for testing a wallet: the FCAF does that.

## The gap

The FCAF names a System Under Test (SUT), splits it into test classes by interface, and specifies each test case step by step, with an Implementation Conformance Statement (ICS) in which the SUT declares what it supports. Today it has test cases for one SUT only: the Wallet Solution. Its `WS_RP` class covers the wallet's side of a presentation, and there the Relying Party is the test tool, not the thing being tested. The FCAF methodology names Relying Parties as a future SUT and reserves the classes `RP_WS`, `RP_PP`, `RP_AP` and `RP_Inf`, but none of them has test cases yet.

The OIDF verifier suite tests a Relying Party, but mostly on the happy flow: 16 of the 236 test objectives here correspond to one of its modules. The rest have no public test today: validity periods, status list tokens, trust anchor categories, trust lists, response encryption, session binding after the redirect and more.

A wallet that is certified gains little if the Relying Party accepts a revoked PID or trusts the wrong anchor. The PCAF fills the reserved classes with test cases in the FCAF format, so they can be contributed upstream, and comes with a harness that runs them. The focus is on what a Relying Party must reject: expired credentials, revoked or suspended credentials, unusable status lists, wrong trust anchors, stale trust lists, faulty response encryption.

It does the same, as a separate draft, for PID and Attestation Providers, for which the FCAF methodology reserves no test classes: the metadata and offers a Provider publishes when it issues credentials with OpenID4VCI, the Wallet Instance Attestations, key attestations and proofs it must reject, the PID or attestation it issues, checked against its rulebook, and the status lists it publishes.

## What is tested

Each System Under Test is tested on every interface it has to a peer of the EUDI Wallet ecosystem. The harness plays the peers, and every test class covers one interface. The adapter starts the flows and reads the SUT's own verification result.

**Relying Party (verifier)**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart LR
    W[Conformance Wallet<br/>redirects and DC API]
    S[Test Status Provider]
    T[Test Trust Infrastructure]

    WS["<b>RP_WS</b> Wallet Solution<br/>request, protocol flow, metadata<br/>credential formats, encoding, data model<br/>device and session binding<br/>response encryption, RP integrity<br/>issuer integrity, validity, revocation, trust"]
    AP["<b>RP_AP</b> Attestation Provider<br/>QEAA, PuB-EAA, EAA: issuer integrity, validity,<br/>revocation, device and session binding"]
    PP["<b>RP_PP</b> PID Provider<br/>Status List Tokens and identifier lists of the PID"]
    INF["<b>RP_Inf</b> Infrastructure<br/>LoTEs, Trusted Lists, trust anchors,<br/>stale and withdrawn entries"]

    RP[(Relying Party<br/>under test)]

    W --- WS --- RP
    W --- AP --- RP
    S --- AP
    S --- PP --- RP
    T --- INF --- RP
```

**PID Provider and Attestation Provider (issuer)**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart LR
    C[Issuance client<br/>Conformance Wallet for OpenID4VCI]
    P[Test Wallet Provider<br/>WIA and key attestations]
    S[Test Status Provider<br/>WIA and KA status lists]
    V[Reference validator]
    T[Test Trust Infrastructure]
    R[Test Registrar]

    WS["<b>PP_WS / AP_WS</b> Wallet Solution<br/>metadata, offer, credential endpoint<br/>pre-authorized and authorization code flow<br/>batch, deferred, notification, reissuance<br/>client attestation, key attestation<br/>proofs of possession, DPoP token binding<br/>issued credential: data model or rulebook,<br/>validity, issuer integrity, unlinkability, encryption"]
    RPC["<b>PP_RP / AP_RP</b> Relying Party<br/>status lists the Provider publishes, revocation"]
    INF["<b>PP_Inf / AP_Inf</b> Infrastructure<br/>TL-WP: trusted, withdrawn and new Wallet Providers"]

    I[(PID or Attestation<br/>Provider under test)]

    C --- WS
    P --- WS
    S --- WS
    V --- WS --- I
    V --- RPC --- I
    T --- INF --- I
    R -. certificates from CSRs .-> I
```

The test cases of each class are listed under [Relying Party (SUT)](pcaf/suts/relying_party/index.md), [PID Provider (SUT)](pcaf/suts/pid_provider/index.md) and [Attestation Provider (SUT)](pcaf/suts/attestation_provider/index.md). The harness designs of the [Relying Party suite](rp/index.md) and the [issuer suite](issuer/index.md) describe the components.

## Where to start

| Page | Content |
| --- | --- |
| [Using the framework](pcaf/using-pcaf.md) | How a Relying Party or a Provider is tested: the SUT, the test environment, the ICS, preparation, execution and outcomes |
| [Relying Party (SUT)](pcaf/suts/relying_party/index.md) | Overview, test classes, the decisions applied |
| [(rp_ws) Wallet Solution](pcaf/suts/relying_party/wallet_solution/rp_ws.md) | Test cases on what the Relying Party receives from a Wallet Unit: validity, revocation, trust, session encryption |
| [(rp_pp) PID Provider](pcaf/suts/relying_party/pid_provider/rp_pp.md) | Test cases on the Status List Tokens and identifier lists of a PID Provider |
| [Defaults: Relying Party testing](pcaf/defaults.md#relying-party-testing) | Test roles, verification result, default configuration, credentials and queries |
| [ICS (Relying Party)](pcaf/ics-rp.md) | Capabilities, policies, time values and surrogate technology items a Relying Party declares |
| [PID Provider (SUT)](pcaf/suts/pid_provider/index.md) | Overview, test classes, variants, the decisions applied |
| [(pp_ws) Wallet Solution](pcaf/suts/pid_provider/wallet_solution/pp_ws.md) | Test cases on what the PID Provider receives from and issues to a Wallet Unit: metadata, offer, credential endpoint, client and key attestation, proofs, validity, revocation, the PID data model |
| [(pp_rp) Relying Party](pcaf/suts/pid_provider/relying_party/pp_rp.md) | Test cases on the status lists a PID Provider publishes for Relying Parties |
| [Attestation Provider (SUT)](pcaf/suts/attestation_provider/index.md) | Overview, test classes, the category variants `Q`, `PB` and `E`, the decisions applied |
| [(ap_ws) Wallet Solution](pcaf/suts/attestation_provider/wallet_solution/ap_ws.md) | Test cases on what a QEAA, PuB-EAA or non-qualified EAA Provider receives from and issues to a Wallet Unit, including configurations that are not device-bound, revocation chaining by policy and the rulebook of the attestation |
| [Defaults: PID Provider testing](pcaf/defaults.md#pid-provider-testing) | Test roles, trust configuration, Wallet Units and subjects, `default_configuration_PP_1`, expected result codes |
| [ICS (PID and Attestation Provider)](pcaf/ics-issuer.md) | The Provider ICS items and the profiles they select |
| [Relying Party suite](rp/index.md) | The Relying Party suite, its catalogue and harness design, and EUDIPLO as reference verifier with its ICS and known findings |
| [Issuer suite](issuer/index.md) | The issuer suite, its catalogue and harness design, and EUDIPLO as reference issuer with its ICS and known findings |

The [framework pages](pcaf/introduction.md) (introduction, methodology, using the framework, defaults) are those of the FCAF, rewritten for these SUTs. The FCAF's Wallet Solution pages are not part of this site.

## Framework and harness

The PCAF is a framework, not a test service. It specifies test cases: what the test environment sends the SUT, what the SUT must do, and how the outcome is judged. Like the FCAF, it is tool-agnostic. Any laboratory or vendor can execute the test cases by hand or with tools of its own.

Next to the framework, this project provides an open-source reference implementation: the [harness](https://github.com/cre8/eudi-pcaf), which runs the test cases unattended. The test cases on this site are rendered from its executable definitions, so the specification and the harness do not drift apart. For a Relying Party, the harness provides a Conformance Wallet, status list and trust list servers, and an artifact forge that injects exactly one fault per test step, over redirects and over the W3C Digital Credentials API. For a PID Provider, it adds an issuance client with a Test Wallet Provider and a Test Registrar. It runs every night against EUDIPLO, the reference verifier and issuer.

The harness is not a hosted test platform like the [OIDF conformance suite](https://www.certification.openid.net). You run it yourself, in a test environment you control, and connect your SUT through an adapter. The adapter is needed because most negative test cases can only be judged from the Relying Party's own verification result, not from what it returns over the protocol. The harness produces a report with JUnit XML and the artifacts of every step, and a [viewer of the run](harness/viewer.md) that opens in a browser. There is no certification program behind it. Passing it is not a certification or a declaration of compliance.

| | OIDF conformance suite | PCAF |
| --- | --- | --- |
| What it is | A test tool | A framework (test case specification) with an open-source reference harness |
| How you use it | A hosted service you register your SUT with | A CLI you run in your own test environment |
| Connection to the SUT | Over the protocol | Through an adapter that also exposes the SUT's verification result |
| Focus | Mostly the happy flow | Mostly what the SUT must reject |
| Certification | OpenID Foundation certification | None; an unofficial draft meant for upstream contribution to the FCAF |

[Running the harness](harness/running.md) shows how to run the harness; the adapters for EUDIPLO show how a SUT is connected. Each suite has its test catalogue, which traces every test objective to the ARF, and its harness design: [Relying Party suite](rp/index.md), [issuer suite](issuer/index.md).

## Licence

[EUPL-1.2](https://github.com/cre8/eudi-pcaf/blob/main/LICENSE). The FCAF content is © European Union, under the same licence.
