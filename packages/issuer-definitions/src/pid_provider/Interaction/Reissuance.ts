// PP_WS_IA_Reissuance (`P-REISS`, issuer catalogue section 5.1.2): the refresh grant with the refresh token of the
// first issuance and the original DPoP key, then a credential request with the new access token.
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, type IssuerExpectation, type IssuerStepDefinition, relevancy, SESSION_FAULTS, type SessionFaultId } from '@eudi-pcaf/core';
import { iss, issuance, preconditions, rej, rejForState, technologyOf } from '../../wording';
import { both, conf, FORMAT, GRANT, INTEGRITY, ISOLATED, integrityFaults, MAIN, profileOf, recorded, rejInvalidDpopProof, TIMED_BY_IAT, UNSECURED_CODE, ufPreconditions } from '../session';

const FIRST = '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation; the token response carries a refresh token.';
const REFRESH =
  '`CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key; then a nonce request and a credential request with the new access token and a key proof of a fresh attested key.';
const first = (format: FormatVariant, grant: GrantVariant) => ({ text: FIRST, run: issuance(format, grant), expect: iss(format) });

const reissuance001 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_001',
    variants: [format, grant],
    objective: 'Verify that the PID Provider issues a refresh token, DPoP-bound to the key of the Wallet Unit, that gives a new access token and a new credential without User interaction.',
    references: ['[ARF] Annex 2, ISSU_42, ISSU_63, ISSU_65', '[OpenID4VCI] section 14.5', '[HAIP] section 4.4', '[RFC 9449] section 5'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [first(format, grant), { text: REFRESH, run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 }, expect: iss(format) }],
  });

const reissuance002 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_002_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects a refresh token presented by another Wallet Unit than the one it was issued to.',
    references: ['[ARF] Annex 2, ISSU_65', '[RFC 6749] sections 6 and 10.4', '[RFC 9449] section 5', '[Attestation-Based Client Auth draft-12] section 10.3'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      first(format, grant),
      {
        text: '`CW-2` sends a token request with `grant_type` `refresh_token` and the refresh token `CW-1` received in step 1, with its own client authentication: its `client_id`, its WIA and a fresh PoP, and a DPoP proof of a DPoP key of its own.',
        run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1, walletUnit: 'CW-2' },
        expect: rej(),
      },
    ],
    comments: [
      'The Wallet Unit authenticates with its WIA (a confidential client), so RFC 9449 section 5 does not bind its refresh token to the DPoP key: "Refresh tokens issued to confidential clients ... are not bound to the DPoP proof public key", they are bound to the client (RFC 6749 sections 6 and 10.4). The test therefore presents the refresh token as another client, `CW-2`, as the catalogue words the stimulus; a refresh with the same client and a new DPoP key is not a fault (spec review 2026-11-20, issuer catalogue section 8.3).',
      'draft-ietf-oauth-attestation-based-client-auth-12 section 10.3 binds the refresh token to the Client Instance: "Authorization Servers issuing a refresh token in response to a token request using the client attestation mechanism defined by this specification MUST bind the refresh token to the Client Instance", and "the refresh token MUST be bound to the Client Instance Key" unless a profile says otherwise. `CW-2` is another Client Instance with another key, so the expected rejection holds (draft 07 section 10.3 said the same; issuer catalogue section 8.12).',
    ],
  });

const reissuance003 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_003',
    variants: [format, grant],
    objective: 'Verify that a re-issued credential has the same attributes, new unique elements (salts, status index, key) and a new validity period.',
    references: ['[ARF] Annex 2, ISSU_35, ISSU_59, ISSU_63'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [
      first(format, grant),
      {
        text: REFRESH,
        run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 },
        expect: both(
          iss(format),
          conf(
            ['reissue-same-claims', 'reissue-new-salts', 'reissue-new-status-index', 'reissue-new-key', 'reissue-new-validity'],
            'Compared with the credential of step 1, the new credential states the same claims about `SUBJ-1`, shares no disclosure salt, has another status list index, is bound to the new key, and has a later `iat` and `exp`; equal ones pass only when both fall within the timestamp precision the Provider declares (ICS-16).',
          ),
        ),
      },
    ],
  });

const reissuance004 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_004_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Record whether, after the PID was revoked, the refresh token still gives a credential.',
    references: ['[ARF] Annex 2, VCR_04, ISSU_65'],
    profile: profileOf(format, grant, 'P-REISS', 'P-HOOK'),
    relevancy: relevancy.specificOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      first(format, grant),
      { text: 'The adapter revokes the credential of step 1 (`setStatus` revoked).', run: { kind: 'issuer-event', event: 'set-status', status: 'revoked', ofStep: 1 }, expect: { codes: ['INFO'], text: 'The adapter reports the revocation.' } },
      {
        text: REFRESH,
        run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 },
        expect: {
          codes: ['INFO'],
          text: 'Whether the Provider refuses the refresh or issues a new credential is recorded; HTTP 5xx fails. VCR_04 forbids reversing a revocation of the PID; whether a revoked PID may be replaced through its refresh token is not specified.',
        },
      },
    ],
    comments: [
      'Informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): VCR_04 ("SHALL NOT reverse the revocation") does not cover a new credential obtained with the refresh token, and ISSU_65 is about the Wallet Unit, not the revoked PID. Refusing the refresh after a revocation is a design choice of the Provider; a later catalogue may make it a `POLICY` with an ICS item.',
    ],
  });

const reissuance005 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_005_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that a WIA presented at re-issuance is validated as at first issuance: a revoked Wallet Instance gets no new credential.',
    references: ['[ARF] Annex 2, ISSU_21, WUA_25'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      first(format, grant),
      { text: 'The Test Wallet Provider revokes the Wallet Instance of `CW-1` in `SL-WP-A`.', run: { kind: 'wallet-event', event: 'revoke-instance', walletUnit: 'CW-1' }, expect: { codes: ['INFO'], text: 'The Test Status Provider serves the new version of `SL-WP-A`.' } },
      { text: REFRESH, run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 }, expect: rejForState() },
    ],
  });

// Catalogue section 8.6: the refresh token itself, the client authentication of the refresh request, and its DPoP proof.

/** The refresh request of `CW-1` with the refresh token of step `ofStep` and one fault. */
const faultyRefresh = (ofStep: number, fault: SessionFaultId, expect: IssuerExpectation): IssuerStepDefinition => ({
  text: `\`CW-1\` sends a token request with \`grant_type\` \`refresh_token\` and the refresh token of step ${ofStep}, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that ${SESSION_FAULTS[fault].text} (fault \`${fault}\`).`,
  run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep, faults: [fault] },
  expect,
});

/** A valid refresh after the faulty ones: the refresh token of step 1 was in force while they were sent. */
const stillValid = (format: FormatVariant): IssuerStepDefinition => ({
  text: `${REFRESH} The refresh token of step 1 is used for the first time with a valid request.`,
  run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 },
  expect: iss(format),
});

const STILL_VALID =
  'The last step is the control of the faulty refresh requests before it: they all carry the refresh token of step 1, and the valid refresh shows that this token was in force throughout, so each rejection is of the one changed property and not of a refresh token the Provider had withdrawn.';

const reissuance006 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_006_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects a refresh request with a refresh token it never issued, and one with a refresh token whose lifetime has passed, with `invalid_grant`.',
    references: ['[RFC 6749] sections 5.2 and 6', '[HAIP] section 4.4'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [first(format, grant), faultyRefresh(1, 'refresh.token-unknown', rej('invalid_grant')), stillValid(format), first(format, grant), faultyRefresh(4, 'refresh.token-expired', rej('invalid_grant'))],
    comments: [
      'RFC 6749 section 6: "The authorization server MUST: ... validate the refresh token"; section 5.2 defines `invalid_grant` for a refresh token that "is invalid, expired, revoked ... or was issued to another client".',
      'In step 2 every other part of the request is that of a valid refresh of `CW-1`: its client authentication and a DPoP proof of its key. Step 3 shows that the refresh token of step 1 was in force.',
      'Step 5 waits out the lifetime of a refresh token the Provider declares (ICS-14.refresh_token), plus the `T_skew` it declares, plus one minute, counted from the token response of step 4. It is NOT APPLICABLE where the ICS declares no lifetime, or where the wait exceeds what the run allows (`ISSUER_MAX_WAIT_SECONDS`, default 600): a refresh token usually lives for days. HAIP 1.0 section 4.4 leaves the lifetime to the Provider ("Issuers SHOULD consider how long a refresh token is allowed to be used").',
    ],
  });

const reissuance007 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_007_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Record whether a PID Provider that replaces the refresh token on a refresh still accepts the refresh token it replaced.',
    references: ['[RFC 6749] sections 6 and 10.4', '[FAPI 2.0 Security Profile] section 5.3.2.1', '[HAIP] section 4.4'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      first(format, grant),
      { text: REFRESH, run: { kind: 'token-reuse', artifact: 'refresh-token', ofStep: 1 }, expect: iss(format) },
      {
        text: '`CW-1` sends a second token request with `grant_type` `refresh_token` and the refresh token of step 1, which the refresh of step 2 redeemed and answered with another refresh token; its WIA, a fresh PoP and a DPoP proof of its original DPoP key.',
        run: { kind: 'token-reuse', artifact: 'refresh-token-rotated', ofStep: 1, controlStep: 2 },
        expect: recorded(
          'RFC 6749 section 6: the authorization server "MAY issue a new refresh token", and it "MAY revoke the old refresh token after issuing a new refresh token to the client"; no specification has it refuse the old one of a client that authenticates. Refusing it is the hardened behaviour.',
        ),
      },
    ],
    comments: [
      'Informational by the rule of issuer catalogue section 8.3. The Wallet Unit authenticates with its WIA (a confidential client), so the replay detection RFC 9700 asks for public clients (rotation or sender-constraining) does not apply, and the FAPI 2.0 Security Profile, which HAIP 1.0 section 4 refers to, says in section 5.3.2.1 that an authorization server "shall not use refresh token rotation except in extraordinary circumstances".',
      'Step 3 is NOT APPLICABLE where the refresh of step 2 returned no other refresh token: the Provider does not rotate, and the refresh token of step 1 is still the current one (RFC 6749 section 6).',
    ],
  });

const reissuance008 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_008_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects a refresh request without client authentication: one without the WIA and its PoP, and one with the WIA and no PoP.',
    references: ['[RFC 6749] sections 5.2 and 6', '[HAIP] section 4.4.1', '[Attestation-Based Client Auth draft-12] sections 7, 7.1, 7.2 and 10.3', '[ARF] Annex 2, ISSU_21, ISSU_65'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      first(format, grant),
      faultyRefresh(1, 'refresh.client-attestation-missing', rej('invalid_client')),
      faultyRefresh(1, 'refresh.wia-pop-missing', rej('invalid_client')),
      stillValid(format),
    ],
    comments: [
      'RFC 6749 section 6: "The authorization server MUST: require client authentication for confidential clients"; HAIP 1.0 section 4.4.1: "Wallets MUST use, and Issuers MUST require, an OAuth2 Client authentication mechanism at OAuth2 Endpoints that support client authentication". RFC 6749 section 5.2 defines `invalid_client` for "no client authentication included", the code the test cases of `PP_WS_SM_ClientAttestation` require at the token request of the grant.',
      'The refresh token and the DPoP proof are those of a valid refresh. `PP_WS_IA_Reissuance_005_UF` sends the WIA of a revoked Wallet Instance; `PP_WS_SM_ClientAttestation_002_UF` omits the headers at the first token request.',
      STILL_VALID,
    ],
  });

const reissuance009 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_009_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the PID Provider issues no access token for a refresh request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.',
    references: ['[RFC 9449] sections 4.3, 5 and 11.1', '[HAIP] section 4', '[FAPI 2.0 Security Profile] section 5.3.2.1'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.specificRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      first(format, grant),
      faultyRefresh(1, 'dpop.refresh-missing', rej()),
      faultyRefresh(1, 'dpop.refresh-htm-wrong', rej('invalid_dpop_proof')),
      faultyRefresh(1, 'dpop.refresh-htu-wrong', rej('invalid_dpop_proof')),
      stillValid(format),
      {
        ...faultyRefresh(
          5,
          'dpop.refresh-jti-replayed',
          recorded('RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give (issuer catalogue section 8.4).'),
        ),
        text: `\`CW-1\` sends a second token request with \`grant_type\` \`refresh_token\` and the refresh token in force after step 5, its WIA and a fresh PoP, in which ${SESSION_FAULTS['dpop.refresh-jti-replayed'].text.replace('the earlier step', 'step 5')} (fault \`dpop.refresh-jti-replayed\`).`,
      },
    ],
    comments: [
      'RFC 9449 section 5: a client that requests a DPoP-bound access token "MUST provide a valid DPoP proof JWT in a DPoP header when making an access token request", which "is applicable for all access token requests regardless of grant type (e.g., the common `authorization_code` and `refresh_token` grant types"; the FAPI 2.0 Security Profile (HAIP 1.0 section 4) lets the Authorization Server issue sender-constrained access tokens only, so a refresh request without a proof gets no access token (step 2; no specification names an error code for the absent proof). For an invalid proof RFC 9449 section 5 names `invalid_dpop_proof` (steps 3 and 4).',
      'The key of the proof is not changed: a refresh token of a client that authenticates is bound to the client, not to the DPoP key (RFC 9449 section 5; issuer catalogue section 8.3, `PP_WS_IA_Reissuance_002_UF`).',
      STILL_VALID,
      'Step 6 sends the DPoP proof of the refresh request of step 5 unchanged, within `T_proof` of it, with the refresh token that is in force after step 5; step 5 is its control, a refresh with a fresh proof.',
    ],
  });

// Issuer catalogue section 8.8: the DPoP proof itself at the refresh request.
const reissuance010 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Reissuance_010_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the PID Provider issues no access token for a refresh request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.',
    references: ['[RFC 9449] sections 4.2, 4.3, 5 and 11.1', '[RFC 6749] section 5.2', '[RFC 8725] section 2.1', '[HAIP] section 4'],
    profile: profileOf(format, grant, 'P-REISS'),
    relevancy: relevancy.genericRequired,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [first(format, grant), ...integrityFaults('refresh').map((fault) => faultyRefresh(1, fault, rejInvalidDpopProof(fault))), stillValid(format)],
    comments: [
      `${INTEGRITY} Section 5 applies the proof to "all access token requests regardless of grant type", and names the code the steps expect: "If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749] with \`invalid_dpop_proof\` as the value of the error parameter", as steps 3 and 4 of \`PP_WS_IA_Reissuance_009_UF\` do.`,
      UNSECURED_CODE,
      ISOLATED,
      TIMED_BY_IAT,
      'The refresh token and the client authentication (WIA and a fresh PoP) are those of a valid refresh. `PP_WS_IA_Reissuance_009_UF` sends the refresh request without a proof and with a wrong `htm` or `htu`; `PP_WS_SM_TokenBinding_014_UF` sends the faults of this test case with the first token request.',
      STILL_VALID,
    ],
  });

export const definitions = [reissuance001, reissuance002, reissuance003, reissuance004, reissuance005, reissuance006, reissuance007, reissuance008, reissuance009, reissuance010].map((d) => d(FORMAT, GRANT));
