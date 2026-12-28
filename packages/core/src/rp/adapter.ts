import type { KeyedCertificate, PublishedTrustList } from '../environment';
import type { Flow } from './definition';

/**
 * A default DCQL query of `default_configuration_rp_1`, see the FCAF defaults "Relying Party testing". Each default
 * query asks for its credential "in the credential format of the test case", so it has one variant per format: the
 * plain ID for SD-JWT VC and `…_mdoc` for mdoc. `…_trusted_authorities` is the variant of `default_query_pid`
 * restricted with a `trusted_authorities` entry of type `aki` naming the PID/Issuance anchor of `PP-A`
 * (TrustMechanisms_016). Test cases call each variant by its FCAF name, for example `default_query_pid`. The
 * `default_query_pid_…` variants of the data model test cases request other PID attributes: every mandatory one
 * (`_mandatory`), the age-over attribute for 18 without and with a `values` constraint `true` (`_age_over_18`,
 * `_age_over_18_true`), and three members of the structured address (`_address`, SD-JWT VC only). Those of the coverage
 * audit of 2026-12-18 (catalogue section 8.9) exercise the DCQL features a Relying Party evaluates on the response:
 * `claim_sets` (`_claim_sets`), a `values` constraint on a string and on an integer (`_family_name_value`,
 * `_age_in_years_value`), a claims path with an array index or `null` (`_nationality_first`, `_nationalities_all`, SD-JWT
 * VC only), a claim named by a URI and one whose value is a data URL (`_uri_claim`, `_picture`, SD-JWT VC only), and
 * `multiple` (`_multiple`). Those of catalogue section 8.10 request the optional attributes of the PID Rulebook
 * (`_optional`), and name the request that carries `transaction_data` besides the DCQL query of `default_query_pid`
 * (`_transaction_data`, SD-JWT VC only).
 */
export type DefaultQueryId =
  | 'default_query_pid'
  | 'default_query_pid_trusted_authorities'
  | 'default_query_pid_mdoc'
  | 'default_query_pid_mdoc_trusted_authorities'
  | 'default_query_pid_place_of_birth'
  | 'default_query_qeaa'
  | 'default_query_qeaa_mdoc'
  | 'default_query_pubeaa'
  | 'default_query_pubeaa_mdoc'
  | 'default_query_eaa'
  | 'default_query_eaa_mdoc'
  | 'default_query_pid_expiry_date'
  | 'default_query_pid_mdoc_expiry_date'
  | 'default_query_pid_mandatory'
  | 'default_query_pid_mandatory_mdoc'
  | 'default_query_pid_age_over_18'
  | 'default_query_pid_age_over_18_mdoc'
  | 'default_query_pid_age_over_18_true'
  | 'default_query_pid_age_over_18_true_mdoc'
  | 'default_query_pid_address'
  | 'default_query_pid_eaa'
  | 'default_query_pid_eaa_mdoc'
  | 'default_query_pid_or_eaa'
  | 'default_query_pid_or_eaa_mdoc'
  | 'default_query_pid_eaa_identifying'
  | 'default_query_pid_eaa_identifying_mdoc'
  | 'default_query_pid_claim_sets'
  | 'default_query_pid_claim_sets_mdoc'
  | 'default_query_pid_family_name_value'
  | 'default_query_pid_family_name_value_mdoc'
  | 'default_query_pid_age_in_years_value'
  | 'default_query_pid_age_in_years_value_mdoc'
  | 'default_query_pid_nationality_first'
  | 'default_query_pid_nationalities_all'
  | 'default_query_pid_uri_claim'
  | 'default_query_pid_picture'
  | 'default_query_pid_multiple'
  | 'default_query_pid_multiple_mdoc'
  | 'default_query_pid_optional'
  | 'default_query_pid_optional_mdoc'
  | 'default_query_pid_transaction_data';

/** Every default query, in the order the adapters configure them. */
export const DEFAULT_QUERY_IDS: DefaultQueryId[] = [
  'default_query_pid',
  'default_query_pid_trusted_authorities',
  'default_query_pid_mdoc',
  'default_query_pid_mdoc_trusted_authorities',
  'default_query_pid_place_of_birth',
  'default_query_qeaa',
  'default_query_qeaa_mdoc',
  'default_query_pubeaa',
  'default_query_pubeaa_mdoc',
  'default_query_eaa',
  'default_query_eaa_mdoc',
  'default_query_pid_expiry_date',
  'default_query_pid_mdoc_expiry_date',
  'default_query_pid_mandatory',
  'default_query_pid_mandatory_mdoc',
  'default_query_pid_age_over_18',
  'default_query_pid_age_over_18_mdoc',
  'default_query_pid_age_over_18_true',
  'default_query_pid_age_over_18_true_mdoc',
  'default_query_pid_address',
  'default_query_pid_eaa',
  'default_query_pid_eaa_mdoc',
  'default_query_pid_or_eaa',
  'default_query_pid_or_eaa_mdoc',
  'default_query_pid_eaa_identifying',
  'default_query_pid_eaa_identifying_mdoc',
  'default_query_pid_claim_sets',
  'default_query_pid_claim_sets_mdoc',
  'default_query_pid_family_name_value',
  'default_query_pid_family_name_value_mdoc',
  'default_query_pid_age_in_years_value',
  'default_query_pid_age_in_years_value_mdoc',
  'default_query_pid_nationality_first',
  'default_query_pid_nationalities_all',
  'default_query_pid_uri_claim',
  'default_query_pid_picture',
  'default_query_pid_multiple',
  'default_query_pid_multiple_mdoc',
  'default_query_pid_optional',
  'default_query_pid_optional_mdoc',
  'default_query_pid_transaction_data',
];

/** The default query whose request carries `transaction_data` (ICS RP.P.19): the DCQL query is that of `default_query_pid`. */
export const TRANSACTION_DATA_QUERY: DefaultQueryId = 'default_query_pid_transaction_data';

/**
 * The credential categories of the Relying Party SUT, each with its own root of trust in
 * `default_trust_configuration_rp`: PID (`TL-PID`), QEAA (`TL-QEAA`), PuB-EAA (`TL-PUB`) and non-qualified EAA (the
 * anchor its rulebook defines).
 */
export type CredentialCategory = 'pid' | 'qeaa' | 'pub-eaa' | 'eaa';

/** The category of the credential a default query asks for. */
export function categoryOfQuery(query: DefaultQueryId): CredentialCategory {
  if (query.startsWith('default_query_qeaa')) return 'qeaa';
  if (query.startsWith('default_query_pubeaa')) return 'pub-eaa';
  if (query.startsWith('default_query_eaa')) return 'eaa';
  return 'pid';
}

/**
 * The test list of trusted lists (ETSI TS 119 612, XML) that points to the test Trusted List `TL-QEAA`. The Relying
 * Party is configured with the LOTL's location and signing certificates only, the test counterpart of their publication
 * in the Official Journal, and takes `TL-QEAA` and the certificate that signs it from the LOTL's pointer.
 */
export interface PublishedListOfTrustedLists {
  url: string;
  /** PEM of the certificates that may sign the LOTL. */
  signingCertificatesPem: string[];
  /** The Trusted Lists the LOTL points to, for evidence; the Relying Party reads them from the LOTL. */
  pointers: { id: string; url: string; schemeTerritory: string }[];
}

/** A rulebook that defines its own trust anchor, as the rulebook of `default_credential_eaa` defines `CA-EP-A`. */
export interface RulebookTrust {
  /** The default credential the rulebook governs. */
  credential: 'default_credential_eaa';
  /** PEM of the anchors the rulebook defines, for signing the credential and its status lists. */
  anchorsPem: string[];
}

/**
 * Everything the Relying Party under test needs for `default_configuration_rp_1`: the scheme operator
 * certificates and URLs of the test lists, the test LOTL, the rulebook anchors, its access certificate and its
 * registration certificate.
 */
export interface TestEnvironment {
  runId: string;
  trustLists: PublishedTrustList[];
  /** The test LOTL that points to `TL-QEAA`. */
  listOfTrustedLists: PublishedListOfTrustedLists;
  /** The anchors the rulebook of `default_credential_eaa` defines. */
  rulebooks: RulebookTrust[];
  /** The Relying Party's access certificate issued by `AC-A`, with its key. */
  accessCertificate: KeyedCertificate;
  /** The Relying Party's registration certificate issued by `RC-A` (JWT, ETSI TS 119 475). */
  registrationCertificate: string;
  /** The DCQL queries of the default queries. */
  queries: Record<DefaultQueryId, DcqlQuery>;
  /**
   * The transaction data objects the reference Relying Party sends, base64url-encoded, in the `transaction_data` of a
   * request for `default_query_pid_transaction_data` (OpenID4VP 1.0 section 5.1). A Relying Party under test sends
   * transaction data of a type it supports instead (ICS RP.P.19); the Conformance Wallet takes any type.
   */
  transactionData?: Record<string, unknown>[];
  /** The default queries the selected test cases use; left out when not known, then any of `queries` may be started. */
  usedQueries?: DefaultQueryId[];
  /** ICS values the adapter may pass to the Relying Party, for example `T_skew`. */
  ics: Ics;
}

export interface DcqlQuery {
  credentials: {
    id: string;
    format: string;
    meta?: Record<string, unknown>;
    /** `values`: the values the claim may have (OpenID4VP section 6.3). */
    claims?: { id?: string; path: (string | number | null)[]; values?: (string | number | boolean)[] }[];
    /** OpenID4VP 1.0 section 6.4.1: the combinations of claims, by their `id`, of which the Wallet returns one; in the Verifier's order of preference. */
    claim_sets?: string[][];
    require_cryptographic_holder_binding?: boolean;
    trusted_authorities?: { type: string; values: string[] }[];
    /** OpenID4VP 1.0 section 6.1: whether more than one presentation may answer the query; default false. */
    multiple?: boolean;
  }[];
  /** OpenID4VP 1.0 section 6.2: sets of credential query ids, each satisfied by one of its options. */
  credential_sets?: { options: string[][]; required?: boolean }[];
}

export type Outcome = 'success' | 'failure' | 'pending';

export interface RelyingPartyResult {
  outcome: Outcome;
  /**
   * The attributes the Relying Party released to the relying service, by claim path joined with `.`. An array index of
   * a claims path is part of the key (`nationalities.0`); a `null`, which selects every element of an array, is not:
   * the array is released under the path before it (`nationalities`).
   * For a path with an index the array itself under the path before the index (`nationalities: ["DE"]`) is read
   * element by element, so it may hold only the requested elements.
   */
  releasedAttributes?: Record<string, unknown>;
  /** For example `status-unknown` or `trust-list-stale`. */
  flags?: string[];
  /** The Relying Party's own answer, kept as evidence. */
  raw: unknown;
}

export interface StartedPresentation {
  transactionId: string;
  invocation: { uri: string } | { dcApiPage: string };
}

/** Which step a presentation is started for, for an adapter that shows its progress. */
export interface TestCaseProgress {
  id: string;
  step: number;
  /** The position of the test case run among those the ICS makes applicable, from 1, and their number. */
  run: number;
  runs: number;
}

/** The only Relying Party specific code of the harness (harness design section 4.8). */
export interface RelyingPartyAdapter {
  name: string;
  /**
   * A person operates the Relying Party, so `startPresentation` and `readResult` take as long as the person does. The
   * runner then sets the time values of a step's artifacts after the presentation has started, and judges the boundary
   * test cases by the time the response was answered.
   */
  interactive?: boolean;
  /** The test cases the CLI runs without `--only`; default all of them. */
  defaultSelection?: string[];
  /** Host name under which the Relying Party reaches the harness services; default `127.0.0.1`. */
  harnessHost?: string;
  /** Configure the Relying Party: trust anchors, access and registration certificate, default queries. */
  setUp(env: TestEnvironment, namespace: string): Promise<void>;
  startPresentation(req: { query: DefaultQueryId; flow: Flow; namespace: string; testCase?: TestCaseProgress }): Promise<StartedPresentation>;
  readResult(transactionId: string, timeoutMs: number): Promise<RelyingPartyResult>;
  /** Optional: make the Relying Party fetch its trust lists now instead of waiting `T_refresh`. */
  refreshTrust?(namespace: string): Promise<void>;
  /** Optional: what the report records about the Relying Party under test after `setUp`, for example its version. */
  describe?(): Promise<Record<string, string>>;
  /** Optional: release resources the adapter started. */
  tearDown?(): Promise<void>;
  /**
   * Optional (ICS RP.P.9): the Relying Party's front end in a user agent. With `url`, the user agent that started the
   * transaction (`same`) or a fresh one (`fresh`) opens it, as a browser opens the `redirect_uri` the wallet hands back;
   * without `url`, the user agent that started the transaction asks the front end for the transaction's result. Reports
   * what the front end released to that user agent (RP_WS_IA_ProtocolFlow_006 to _009).
   */
  frontEnd?(req: { transactionId: string; url?: string; userAgent: 'same' | 'fresh' }): Promise<FrontEndResult>;
}

/** What the Relying Party's front end showed a user agent. */
export interface FrontEndResult {
  /** Whether the front end released verified attributes of the transaction to the user agent. */
  released: boolean;
  /** The released attributes, by claim path joined with `.`. */
  attributes?: Record<string, unknown>;
  /** HTTP status of the front end's answer, when there is one. */
  status?: number;
  /** The front end's own answer, kept as evidence. */
  raw: unknown;
}

/** Implementation Conformance Statement of a Relying Party, keyed by ICS item ID (see `ics-rp.md`). */
export interface Ics {
  /** For example `RP.G.1: Yes`, `RP.P.4: 60`. */
  items: Record<string, string | number | boolean>;
}

/**
 * The category of the credential a credential query of a default query asks for, by its `id`: `qeaa`, `pubeaa` and
 * `eaa` ask for `default_credential_A` of that category, every other id (`pid`) for a PID. A combined default query
 * (`default_query_pid_eaa`) holds credential queries of several categories, each with its own root of trust.
 */
export function categoryOfCredentialQuery(id: string): CredentialCategory {
  if (id === 'qeaa') return 'qeaa';
  if (id === 'pubeaa') return 'pub-eaa';
  if (id === 'eaa') return 'eaa';
  return 'pid';
}
