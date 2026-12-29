// The runner of the issuer suite (issuer harness design sections 4 and 6): a PID Provider or Attestation Provider as
// system under test. Same conventions as the RP runner: selection with the positive controls first, gating of every
// `_UF` test case on its control in the same variant, one record per test case and variant, `report.json`,
// `summary.md` and JUnit XML. Per run it starts the harness services, the Test Wallet Provider, enrols the Provider
// through the Test Registrar and the adapter, and sets the adapter up once; then it executes the steps.
import { randomBytes } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import {
  ATTESTATION_TEST_SUBJECTS,
  CATEGORY_ENTITIES,
  CATEGORY_PROFILES,
  categoryOf,
  type CheckResult,
  controlsOf,
  PROVIDER_CATEGORIES,
  type ProviderCategory,
  durationMs,
  faultRequests,
  grantFaultInfo,
  PID_TEST_SUBJECTS,
  type IssuanceAction,
  type IssuerAdapter,
  type IssuerIcs,
  ISSUER_FAULTS,
  type IssuerFaultInfo,
  type IssuerStepDefinition,
  type IssuerTestCaseDefinition,
  isCredentialRequestFault,
  isExecutable,
  isGrantFault,
  PAR_RESPONSE_CHECK,
  REUSED_ARTIFACT_REQUESTS,
  type TokenReuseAction,
  type Verdict,
  variantOf,
} from '@eudi-pcaf/core';
import { type HttpExchange, IssuanceClient, type IssuanceEvidence, type IssueOptions, MIN_SKEW_FOR_BOUNDARY, credentialIdentifierOf, bodyErrorOf, type HttpResponseRecord, walletUnitOf, wwwAuthenticateErrorOf } from '@eudi-pcaf/issuer-wallet';
import { writeReportHtml } from '@eudi-pcaf/report-viewer';
import { checkAuthorizationResponse, comparePidFormats, type IssuedOutputOptions, TYPE_METADATA_CHECKS, TYPE_METADATA_NOT_PUBLISHED, validateIssuedMdoc, validateIssuedSdJwtVc } from '@eudi-pcaf/validator';
import { worst } from '../evaluate';
import {
  type AttestationState,
  applyWalletEvent,
  isIssuerRequestFault,
  maintenancePeriodCheck,
  newAttestationState,
  fetchUnusedNonce,
  prepareIssuance,
  rememberIssuance,
  sentAttestations,
} from './attestations';
import { isOfferCapture, issueWithFault, runMetadata, runOfferCapture } from './artifacts';
import { harnessInfo } from '../info';
import { evaluateIssuance, type IssuanceObservation, notAnErrorCode, type RejectionContext } from './evaluate';
import { type IssuerHarness, startIssuerHarness } from './harness';
import { categoryIcs, issuerApplicability, issuerIcsValue, refusesScope, resolveConfigurations, usesTxCode } from './ics';
import { checkParResponse } from './responses';
import { describeIssuerFinding, type IssuerKnownFinding, issuerKnownFindingOf } from './known-findings';
import { writeIssuerJUnit, writeIssuerSummary } from './report';
// Lifecycle steps (issue 22): issuer-event, observe-status, present.
import {
  evaluateObservation,
  evaluatePresentation,
  type LifecycleState,
  newLifecycleState,
  observeStatus,
  type PresentationObservation,
  present,
  runIssuerEvent,
  type StatusObservation,
  waits,
} from './status';
import { handlesSessionStep, noteSessionStep, runSessionStep, sessionApplicability } from './session';
// Issue 26: trust-list and inspect steps, batch issuance, change of subject data.
import { batchBinding, bindBatchKeys } from './batch';
import { type InspectState, runInspection } from './inspect';
import { chainingPolicy, policyExpectation, restoreTrustList, runTrustListStep, type TrustListState } from './trust';

/** The validator's clock tolerance on the issuer side: the catalogue's cap of `T_skew` (section 3.5). */
export const ISSUER_SKEW_SECONDS = 300;
/** Upper bound of a decompressed status list the reference validator reads. */
const MAX_STATUS_LIST_BYTES = 10 << 20;

/** A credential the Provider issued (`OBS-CRED`), with what it is bound to and the reference validator's result. */
export interface IssuedCredentialRecord {
  configuration: string;
  format: string;
  /** As received. */
  credential: string;
  /** The proof key the Conformance Wallet sent, public part. */
  proofKey: JsonWebKey;
  /** The KA the proof carried. */
  keyAttestation: string;
  valid: boolean;
  /** The trusted entity the issuer matched, for example `PP-T`. */
  issuer?: string;
  /** Issuer-signed claims with the disclosed values; for an mdoc the elements by namespace. */
  claims?: Record<string, unknown>;
  /** For an mdoc: the PID attributes of namespace `eu.europa.ec.eudi.pid.1`, for `pid-formats`. */
  pidClaims?: Record<string, unknown>;
  checks: CheckResult[];
}

export interface IssuerStepRecord {
  step: number;
  /** The step action, for example `issuance`. */
  action: string;
  text: string;
  /** Expected-result codes, for example `ISS` or `REJ`. */
  expected: string;
  expectedResult: string;
  /** The named fault of the step, `null` for valid material. */
  fault: string | null;
  walletUnit?: string;
  subject?: string;
  /** The offer the adapter created (`OBS-ADM`). */
  offer?: { sessionId: string; offer: string; byReference: boolean; txCode: boolean; configurations: string[] };
  /** Every request to the Provider and its answer, with headers (`OBS-HTTP`). */
  exchanges: HttpExchange[];
  /** Whether the Provider issued an access token, and its type. */
  token?: { tokenType: string };
  credentials: IssuedCredentialRecord[];
  /** Checks over all credentials of the step, for example `pid-formats` (both formats of one issuance). */
  stepChecks?: CheckResult[];
  /** The named checks over the captured metadata or offer (`CONF`). */
  checks?: CheckResult[];
  /** The reference validator's credential request checks over the faulty request (point `credential-request`). */
  requestChecks?: CheckResult[];
  /** Why the flow stopped before a credential arrived. */
  error?: string;
  /** `issuer-event`: what the adapter reported done (`OBS-ADM`). */
  event?: { sessionId: string; at: string; status: string };
  /** `observe-status`: every poll of the published lists and the publication checks (`OBS-SL`). */
  statusObservation?: StatusObservation;
  /** `present`: the reference Relying Party's result. */
  presentation?: Omit<PresentationObservation, 'result'>;
  /** Issue 26, `inspect`: the named checks over what earlier steps captured. */
  inspection?: CheckResult[];
  artifacts: string[];
  verdict: Verdict;
  reason: string;
}

export interface IssuerTestCaseRecord {
  testCase: string;
  /** The variant, for example `SD+PA` (`variantOf`). */
  variant: string;
  verdict: Verdict;
  reason?: string;
  /** For a FAIL that is a known finding of the Provider: the finding and where it is tracked. */
  knownFinding?: string;
  durationMs?: number;
  control: { id: string; verdict: Verdict } | null;
  steps: IssuerStepRecord[];
}

export interface IssuerRunReport {
  run: {
    id: string;
    /** The kind of system under test. */
    sut: 'issuer';
    startedAt: string;
    finishedAt?: string;
    adapter: string;
    /** What the adapter reports about the Provider under test, for example its version. */
    provider?: Record<string, string>;
    ics: IssuerIcs;
    harness: ReturnType<typeof harnessInfo>;
    environment: {
      namespace: string;
      statusProvider: string;
      trustInfrastructure: string;
      trustLists: { id: string; url: string }[];
      /** How the Test Registrar enrolled the Provider (issuer harness design section 5.3). */
      enrolment?: { entity: string; method: 'csr' | 'generated'; credentialSigners: number; statusListSigner: boolean };
      walletProviderStatusLists: { id: string; uri: string }[];
      /**
       * Issue 27: the Provider instance of each category the run executed (the first one is also described above), with
       * its namespace, enrolment and what the adapter reports.
       */
      categories?: { category: ProviderCategory; namespace: string; entity: string; enrolment?: IssuerRunReport['run']['environment']['enrolment']; provider?: Record<string, string>; trustLists: { id: string; url: string }[] }[];
    };
    summary: Partial<Record<Verdict, number>>;
    /** Why the run could not execute its test cases, if it could not. */
    error?: string;
  };
  results: IssuerTestCaseRecord[];
}

export interface IssuerRunOptions {
  adapter: IssuerAdapter;
  ics: IssuerIcs;
  definitions: IssuerTestCaseDefinition[];
  /** Test case IDs or patterns with `*`. */
  only?: string[];
  reportDir: string;
  /** Host name under which the Provider reaches the harness services. */
  harnessHost: string;
  knownFindings?: IssuerKnownFinding[];
  log?: (line: string) => void;
  /**
   * Issue 27: a fresh adapter for the Provider instance of another category, which runs in parallel with the first one
   * (one adapter per instance, for example one EUDIPLO tenant each). Without it the categories run one after another
   * with `adapter`.
   */
  createAdapter?: () => IssuerAdapter;
  /**
   * The longest a step may wait for an artifact to expire (a lifetime, the declared `T_skew` and one minute, catalogue sections 3.5 and 8.6), seconds;
   * default 0. A step that would wait longer is NOT APPLICABLE in the run, and the test cases with such steps run last.
   */
  maxWaitSeconds?: number;
  /**
   * How a step waits out a lifetime (an expired code, `request_uri`, access token, refresh token or `c_nonce`); default
   * a timer. The tests of the runner pass a clock they control.
   */
  sleep?: (ms: number) => Promise<void>;
  /**
   * Up to this many test cases of a category that do not wait run at a time; default 1, one after another. The test
   * cases that change or read state every test case of the category shares (`sharesProviderState`) then run after them,
   * one at a time.
   */
  concurrency?: number;
}

const matches = (id: string, pattern: string) =>
  new RegExp(`^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`).test(id);

/**
 * Selects the executable issuer definitions `only` names (all without it) and adds the positive controls they depend
 * on, controls first, as on the RP side. A test case has one definition per variant; all of them are selected.
 */
export function selectIssuerTestCases(all: IssuerTestCaseDefinition[], only?: string[]): IssuerTestCaseDefinition[] {
  const definitions = all.filter(isExecutable);
  const selected = only?.length ? definitions.filter((d) => only.some((p) => matches(d.id, p))) : [...definitions];
  if (only?.length && selected.length === 0) {
    const textOnly = all.filter((d) => !isExecutable(d) && only.some((p) => matches(d.id, p)));
    throw new Error(`no executable issuer test case matches ${only.join(', ')}${textOnly.length ? ` (text only: ${textOnly.map((d) => d.id).join(', ')})` : ''}`);
  }
  for (const definition of [...selected]) {
    const ids = controlsOf(definition);
    const controls = definitions.filter((d) => ids.includes(d.id));
    if (ids.length && controls.length === 0) throw new Error(`${definition.id}: control ${ids.join(' or ')} has no definition`);
    for (const control of controls) if (!selected.includes(control)) selected.push(control);
  }
  return [...selected.filter((d) => !d.control), ...selected.filter((d) => d.control)];
}

export async function runIssuerConformance(options: IssuerRunOptions): Promise<{ report: IssuerRunReport; reportPath: string; htmlPath?: string }> {
  const log = options.log ?? (() => {});
  const runId = `i${new Date().toISOString().replace(/[-:]/g, '').slice(0, 15)}-${randomBytes(3).toString('hex')}`;
  const runDir = join(options.reportDir, runId);
  const selected = selectIssuerTestCases(options.definitions, options.only);
  const report: IssuerRunReport = {
    run: {
      id: runId,
      sut: 'issuer',
      startedAt: new Date().toISOString(),
      adapter: options.adapter.name,
      ics: options.ics,
      harness: harnessInfo(),
      environment: { namespace: runId, statusProvider: '', trustInfrastructure: '', trustLists: [], walletProviderStatusLists: [] },
      summary: {},
    },
    results: [],
  };
  // Issue 27: one Provider instance per category (catalogue section 2.1: the `AP_*` test cases run with the category
  // variant `Q`, `PB` or `E`), each with its own harness services, enrolment and adapter set-up. A category the ICS
  // declares no instance for is NOT APPLICABLE; the others run in parallel when the CLI can create adapters.
  const groups = PROVIDER_CATEGORIES.map((category) => ({ category, definitions: selected.filter((d) => categoryOf(d) === category), ics: categoryIcs(options.ics, category) })).filter((g) => g.definitions.length);
  for (const group of groups.filter((g) => !g.ics)) {
    const reason = `the ICS declares no ${CATEGORY_ENTITIES[group.category].name} (ICS-01 ${CATEGORY_PROFILES[group.category]})`;
    for (const definition of group.definitions) report.results.push({ testCase: definition.id, variant: variantOf(definition), verdict: 'NOT APPLICABLE', reason, control: null, steps: [] });
  }
  const running = groups.filter((g): g is typeof g & { ics: IssuerIcs } => g.ics !== undefined);
  const runGroup = (group: (typeof running)[number], index: number, adapter: IssuerAdapter) =>
    runCategory({ ...options, adapter, ics: group.ics }, { category: group.category, definitions: group.definitions, namespace: index === 0 ? runId : `${runId}-${group.category.toLowerCase()}`, first: index === 0, runId, runDir, report, log });
  if (options.createAdapter) {
    await Promise.all(running.map((group, index) => runGroup(group, index, index === 0 ? options.adapter : (options.createAdapter as () => IssuerAdapter)())));
  } else {
    for (const [index, group] of running.entries()) await runGroup(group, index, options.adapter);
  }
  return writeIssuerReport(report, runDir, options.log);
}

/**
 * The test cases of one category against the Provider instance of that category: its harness services, the Test
 * Wallet Provider, its enrolment by the Test Registrar as the category's entity, the adapter's set-up; then the steps.
 */
async function runCategory(
  options: IssuerRunOptions,
  group: { category: ProviderCategory; definitions: IssuerTestCaseDefinition[]; namespace: string; first: boolean; runId: string; runDir: string; report: IssuerRunReport; log: (line: string) => void },
): Promise<void> {
  const { category, definitions: selected, namespace, report, runDir, log } = group;
  // Issue 20: a grant fault that waits past a lifetime (`--max-wait`) puts its test case with the waiting ones.
  const grantWaits = (d: IssuerTestCaseDefinition) => d.steps.some((step) => step.run?.kind === 'issuance' && step.run.faults.some((f) => isGrantFault(f) && grantFaultInfo(f).waitsFor));
  const harness = await startIssuerHarness({ runId: group.runId, namespace, harnessHost: options.harnessHost, ics: options.ics, category });
  const entity = CATEGORY_ENTITIES[category].entity;
  const described: NonNullable<IssuerRunReport['run']['environment']['categories']>[number] = { category, namespace, entity, trustLists: [] };
  (report.run.environment.categories ??= []).push(described);
  if (group.first) {
    Object.assign(report.run.environment, {
      namespace,
      statusProvider: harness.status.baseUrl,
      trustInfrastructure: harness.trust.baseUrl,
      walletProviderStatusLists: Object.values(harness.twp.statusLists).map(({ id, uri }) => ({ id, uri })),
    });
  }
  const label = category === 'PID' ? '' : ` [${category}]`;
  try {
    log(`issuer run ${group.runId}${label}: harness services at ${harness.status.baseUrl} (status) and ${harness.trust.baseUrl} (trust), Provider enrolled as ${entity}`);
    try {
      const env = await harness.enrol(options.adapter);
      described.trustLists = env.trustLists.map(({ id, url }) => ({ id, url }));
      const enrolment = harness.enrolment;
      if (enrolment) {
        described.enrolment = {
          entity: enrolment.entity,
          method: enrolment.method,
          credentialSigners: enrolment.credentialSigners.length,
          statusListSigner: Boolean(enrolment.statusListSigner),
        };
      }
      if (group.first) {
        report.run.environment.trustLists = described.trustLists;
        if (described.enrolment) report.run.environment.enrolment = described.enrolment;
      }
      await options.adapter.setUp(env, namespace);
    } catch (error) {
      // Without an enrolled and configured Provider no test case can produce a verdict.
      const message = `${category === 'PID' ? '' : `${CATEGORY_ENTITIES[category].name}: `}enrolment or adapter set-up failed: ${(error as Error).message}`;
      report.run.error = report.run.error ? `${report.run.error}; ${message}` : message;
      for (const definition of selected) {
        report.results.push({ testCase: definition.id, variant: variantOf(definition), verdict: 'INCONCLUSIVE', reason: message, control: null, steps: [] });
      }
      log(message);
      return;
    }
    const provider = await options.adapter.describe?.().catch(() => undefined);
    if (provider) described.provider = provider;
    if (group.first && provider) report.run.provider = provider;
    log(`adapter ${options.adapter.name}${label} set up${provider ? ` (${Object.entries(provider).map(([k, v]) => `${k} ${v}`).join(', ')})` : ''}`);
    const execute = async (definition: IssuerTestCaseDefinition) => {
      const started = Date.now();
      const record = await runIssuerTestCase(definition, { ...options, harness, runDir, report });
      record.durationMs = Date.now() - started;
      const finding = record.verdict === 'FAIL' ? issuerKnownFindingOf(options.knownFindings ?? [], record.testCase, record.variant) : undefined;
      if (finding) record.knownFinding = describeIssuerFinding(finding);
      report.results.push(record);
      log(`${record.verdict.padEnd(14)} ${record.testCase} [${record.variant}]${record.knownFinding ? ' (known finding)' : ''}${record.reason ? ` ${record.reason}` : ''}`);
      for (const step of record.steps) log(`    step ${step.step} ${step.verdict}: ${step.reason}`);
    };
    // Test cases whose steps wait (`REVOKED(t)`, polling across `exp`) run in parallel (design section 6.3): one at a
    // time, after the others; with concurrency, from the start, next to the others, so that their waits overlap with
    // them. A test case gated on a control still runs after it.
    const waiting = selected.filter((d) => (waits(d.steps) || grantWaits(d)) && !d.control);
    // Issue 26: a test case that changes the subject's data (`changeSubject`) runs alone, after every other one.
    const exclusive = waiting.filter(changesSubject);
    const parallel = waiting.filter((d) => !exclusive.includes(d));
    const concurrency = options.concurrency ?? 1;
    const rest = selected.filter((d) => !waiting.includes(d));
    if (concurrency === 1) {
      await scheduleIssuer(rest, concurrency, execute);
      await Promise.all(parallel.map(execute));
    } else {
      // The test cases that share the category's state still run after the waiting ones have ended.
      await scheduleIssuer(rest, concurrency, execute, Promise.all(parallel.map(execute)));
    }
    for (const definition of exclusive) await execute(definition);
  } finally {
    await options.adapter.tearDown?.().catch(() => {});
    await harness.stop();
  }
}

async function writeIssuerReport(report: IssuerRunReport, runDir: string, log?: (line: string) => void): Promise<{ report: IssuerRunReport; reportPath: string; htmlPath?: string }> {
  report.run.finishedAt = new Date().toISOString();
  report.run.summary = {};
  for (const result of report.results) report.run.summary[result.verdict] = (report.run.summary[result.verdict] ?? 0) + 1;
  await mkdir(runDir, { recursive: true });
  const reportPath = join(runDir, 'report.json');
  await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`);
  await writeIssuerSummary(report, join(runDir, 'summary.md'));
  await writeIssuerJUnit(report, join(runDir, 'junit.xml'));
  // The viewer is a convenience: a failure to write it never changes a verdict or the outcome of the run.
  try {
    const { htmlPath } = await writeReportHtml(report, runDir);
    return { report, reportPath, htmlPath };
  } catch (error) {
    const line = `report.html not written: ${(error as Error).message}`;
    if (log) log(line);
    else process.stderr.write(`${line}\n`);
    return { report, reportPath };
  }
}

interface Context extends IssuerRunOptions {
  harness: IssuerHarness;
  runDir: string;
  report: IssuerRunReport;
}

/**
 * State shared by the steps of one test case: one issuance client (one DPoP key) per Wallet Unit (design section 5.1),
 * and what the lifecycle steps read of earlier steps.
 */
interface TestCaseState extends LifecycleState, InspectState, TrustListState {
  clients: Map<string, IssuanceClient>;
  /** Moved status references and replay values of the Wallet Units (issue 19). */
  attestations: AttestationState;
  /** Offers by value captured in the test case (`PP_WS_MS_Offer_002`). */
  offersByValue: Record<string, unknown>[];
  /** The evidence of each issuance step (1-based), for `token-reuse` (issue 20). */
  evidence: Map<number, IssuanceEvidence>;
}

/** The plain client of a Wallet Unit (one DPoP key per unit), as `token-reuse` sends with it. */
async function clientOf(unit: string, ctx: Context, state: TestCaseState): Promise<IssuanceClient> {
  let client = state.clients.get(unit);
  if (!client) {
    client = await IssuanceClient.create(walletUnitOf(ctx.harness.twp, unit as Parameters<typeof walletUnitOf>[1]), { allowInsecureUrls: true });
    state.clients.set(unit, client);
  }
  return client;
}

async function runIssuerTestCase(definition: IssuerTestCaseDefinition, ctx: Context): Promise<IssuerTestCaseRecord> {
  const variant = variantOf(definition);
  const base = { testCase: definition.id, variant };
  const outcomes = controlsOf(definition).map((id) => ({
    id,
    verdict: ctx.report.results.find((r) => r.testCase === id && r.variant === variant)?.verdict ?? ('INCONCLUSIVE' as Verdict),
  }));
  const control = outcomes.find((o) => o.verdict === 'PASS') ?? outcomes[0] ?? null;
  const end = (verdict: Verdict, reason: string): IssuerTestCaseRecord => ({ ...base, verdict, reason, control, steps: [] });
  const unmet = [...issuerApplicability(definition, ctx.ics), ...sessionApplicability(definition, ctx.ics)];
  if (unmet.length) return end('NOT APPLICABLE', `profile not met: ${unmet.join('; ')}`);
  if (control && control.verdict !== 'PASS') return end('INCONCLUSIVE', `positive control ${outcomes.map((o) => o.id).join(' or ')} did not pass in ${variant}`);
  // Issue 26: a test case that needs an adapter hook the adapter lacks does not apply (issuer harness design section 5.4).
  if (changesSubject(definition) && !ctx.adapter.changeSubject) return end('NOT APPLICABLE', 'the adapter offers no changeSubject (ICS-06.change_subject)');
  const state: TestCaseState = { clients: new Map(), attestations: newAttestationState(), offersByValue: [], evidence: new Map(), ...newLifecycleState(), captured: new Map(), startedAt: new Date() };
  const steps: IssuerStepRecord[] = [];
  try {
    for (const [index, step] of definition.steps.entries()) steps.push(noteSessionStep(state, await runIssuerStep(definition, variant, index + 1, step, ctx, state)));
  } finally {
    // Issue 26: the default TL-WP again after a test case that published another version.
    await restoreTrustList(state, trustContext(ctx)).catch((error) => ctx.log?.(`    could not restore TL-WP: ${(error as Error).message}`));
  }
  // A step that does not apply to the Provider (NOT APPLICABLE) does not count, unless no step applies.
  const applicable = steps.filter((s) => s.verdict !== 'NOT APPLICABLE');
  const skipped = steps.filter((s) => s.verdict === 'NOT APPLICABLE').map((s) => `step ${s.step} not applicable: ${s.reason}`);
  return { ...base, verdict: applicable.length ? worst(applicable.map((s) => s.verdict)) : 'NOT APPLICABLE', ...(skipped.length && applicable.length ? { reason: skipped.join('; ') } : {}), control, steps };
}

async function runIssuerStep(
  definition: IssuerTestCaseDefinition,
  variant: string,
  index: number,
  step: IssuerStepDefinition,
  ctx: Context,
  state: TestCaseState,
): Promise<IssuerStepRecord> {
  const faults = step.run?.kind === 'issuance' ? step.run.faults : [];
  const record: IssuerStepRecord = {
    step: index,
    action: step.run?.kind ?? 'none',
    text: step.text,
    expected: step.expect.codes.join(' + '),
    expectedResult: step.expect.text,
    fault: faults.length ? faults.join(', ') : null,
    exchanges: [],
    credentials: [],
    artifacts: [],
    verdict: 'INCONCLUSIVE',
    reason: '',
  };
  const dir = join(ctx.runDir, 'artifacts', definition.id, variant, `step-${index}`);
  const save = async (name: string, content: string) => {
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, name), content);
    record.artifacts.push(relative(ctx.runDir, join(dir, name)));
  };
  try {
    // Issue 25: DPoP, batch, re-issuance, deferred, notification and robustness steps run on the session client.
    if (handlesSessionStep(definition, step)) await runSessionStep(step, index, record, save, ctx, state);
    else if (step.run?.kind === 'metadata') await runMetadata(step.expect, record, save, ctx);
    // Issue 26: issuances of test cases that run in parallel go one at a time; only their waits overlap.
    else if (step.run?.kind === 'issuance') {
      const action = step.run;
      await oneAtATime(ctx.harness, () => runIssuance(step, action, record, save, ctx, state));
    }
    else if (step.run?.kind === 'token-reuse') await runTokenReuse(step, step.run, record, save, ctx, state);
    else if (step.run?.kind === 'wallet-event' && step.expect.codes.every((code) => code === 'INFO')) {
      record.walletUnit = step.run.walletUnit ?? 'CW-1';
      const served = await applyWalletEvent(step.run, {
        twp: ctx.harness.twp,
        statusProvider: ctx.harness.status,
        namespace: ctx.harness.namespace,
        state: state.attestations,
        skewSeconds: ISSUER_SKEW_SECONDS,
      });
      record.verdict = 'PASS';
      record.reason = `recorded: ${served}`;
      // Issue 26: a revocation by the Test Wallet Provider is the event `REVOKED(T_chain)` counts from.
      if (step.run.event !== 'status-list') state.events.set(index, { at: new Date(), status: step.run.event });
    }
    // Issue 26: trust-list and inspect steps.
    else if (step.run?.kind === 'trust-list') Object.assign(record, await runTrustListStep(step.run, state, trustContext(ctx)));
    else if (step.run?.kind === 'inspect') {
      const { checks, ...evaluation } = await runInspection(step.run, step.expect, state, { harness: ctx.harness, ics: ctx.ics, harnessHost: ctx.harnessHost });
      record.inspection = checks;
      await save('inspection.json', `${JSON.stringify(checks, null, 2)}\n`);
      Object.assign(record, evaluation);
    }
    else if (step.run?.kind === 'issuer-event' || step.run?.kind === 'observe-status' || step.run?.kind === 'present') {
      await runLifecycleStep(step, step.run, record, save, ctx, state);
    } else record.reason = step.run ? `the step action ${step.run.kind} is not implemented yet` : 'the step is text only';
  } catch (error) {
    record.verdict = 'INCONCLUSIVE';
    record.reason = `the harness could not execute the step: ${(error as Error).message}`;
  }
  return record;
}

/** What the issuance client and the issuance action support so far; anything else leaves the step INCONCLUSIVE. */
function unsupported(action: IssuanceAction, adapter: IssuerRunOptions['adapter']): string | undefined {
  if (action.grant === 'authorization_code' && !adapter.authenticateSubject) return 'the adapter cannot authenticate the subject (no authenticateSubject)';
  const notImplemented = action.faults.filter((fault) => !isCredentialRequestFault(fault) && !isIssuerRequestFault(fault) && !isGrantFault(fault));
  if (notImplemented.length) return `issuer faults are not implemented yet (${notImplemented.join(', ')})`;
  const options: string[] = (['stopAfterToken', 'deferred', 'encryption'] as const).filter((option) => action[option]);
  // Issue 26: a valid batch (batch.ts); a batch with a fault is issue 25's.
  if ((action.batchSize ?? 1) > 1 && action.faults.length) options.push('batchSize with a fault');
  return options.length ? `the issuance option(s) ${options.join(', ')} are not implemented yet` : undefined;
}

/** `SCN-I` (issuer catalogue section 3.7): offer from the adapter, the grant by the issuance client, `OBS-CRED`. */
async function runIssuance(
  step: IssuerStepDefinition,
  action: IssuanceAction,
  record: IssuerStepRecord,
  save: (name: string, content: string) => Promise<void>,
  ctx: Context,
  state: TestCaseState,
): Promise<void> {
  if (action.portraitOptOut && issuerIcsValue(ctx.ics, 'ICS-17.portrait_opt_out') !== 'Yes') {
    record.verdict = 'NOT APPLICABLE';
    record.reason = 'the ICS declares no portrait opt-out (ICS-17.portrait_opt_out)';
    return;
  }
  if (isOfferCapture(step.expect)) return runOfferCapture(step.expect, action, record, save, ctx, state);
  // Issue 27 (AP_WS_SM_KeyAttestation_101_UF): a KA level the Provider accepts (ICS-04) is not below what it requires.
  const level = action.faults.map((f) => /^ka\.(key-storage|user-authentication)-(moderate|basic)$/.exec(f)).find(Boolean);
  if (level) {
    const item = level[1] === 'key-storage' ? 'ICS-04.key_storage' : 'ICS-04.user_authentication';
    const accepted = (issuerIcsValue(ctx.ics, item) ?? 'iso_18045_high').split(',').map((v) => v.trim());
    if (accepted.includes(`iso_18045_${level[2]}`)) {
      record.verdict = 'NOT APPLICABLE';
      record.reason = `the Provider accepts iso_18045_${level[2]} (${item}: ${accepted.join(', ')}), so it is not below what the configuration requires`;
      return;
    }
  }
  const missing = unsupported(action, ctx.adapter);
  if (missing) {
    record.reason = missing;
    return;
  }
  // The clock tolerance the Provider declares (ICS-14.T_skew), capped at the catalogue's 5 minutes (section 3.5): the
  // time faults are placed relative to it. A value half of it inside the tolerance needs a tolerance to be inside of.
  const declaredSkew = durationMs(issuerIcsValue(ctx.ics, 'ICS-14.T_skew'));
  const skewSeconds = declaredSkew === undefined ? ISSUER_SKEW_SECONDS : Math.min(declaredSkew / 1000, ISSUER_SKEW_SECONDS);
  const boundary = action.faults.filter(isIssuerRequestFault).find((fault) => (ISSUER_FAULTS[fault] as IssuerFaultInfo).skew === 'within');
  if (boundary && skewSeconds < MIN_SKEW_FOR_BOUNDARY) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = `the Provider declares a clock tolerance of ${skewSeconds} s (ICS-14.T_skew), which leaves no value inside it to send (at least ${MIN_SKEW_FOR_BOUNDARY} s are needed)`;
    return;
  }
  const unit = action.walletUnit ?? 'CW-1';
  const subject = action.subject ?? 'SUBJ-1';
  // Issue 26: POLICY (ICS-15) becomes the expectation the declaration gives; issue 27: also POLICY (ICS-18).
  const policy = policyExpectation(step.expect, state, ctx.ics);
  if (policy) step = { ...step, expect: policy.expect };
  record.walletUnit = unit;
  record.subject = subject;
  const configurations = resolveConfigurations(action.configurations, ctx.ics);
  const txCode = usesTxCode(ctx.ics);
  const grantFault = action.faults.find(isGrantFault);
  if (grantFault && grantFaultInfo(grantFault).target === 'tx-code' && !txCode) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = 'the Provider declares offers without tx_code only (ICS-03.tx_code)';
    return;
  }
  // Catalogue section 8.6 (`PP_WS_IA_AuthorizationCode_010`): a request by `scope` alone does not apply to a Provider that
  // declares it does not serve one (ICS-03.scope No).
  if (action.authorizationBy === 'scope' && refusesScope(ctx.ics)) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = 'the Provider declares that it does not authorize a request by scope alone (ICS-03.scope No)';
    return;
  }
  const byReference = action.offerByReference ?? false;
  const offer = await ctx.adapter.createOffer({ subject, configurations, grant: action.grant, byReference, txCode, ...(action.portraitOptOut ? { portraitOptOut: true } : {}) });
  record.offer = { sessionId: offer.sessionId, offer: offer.offer, byReference, txCode: offer.txCode !== undefined, configurations };

  // A plain issuance reuses the unit's client (one DPoP key per Wallet Unit); a step with a fault, a moved status
  // reference or another proof type gets a client with its own binding and hooks (issue 19).
  const batch = (action.batchSize ?? 1) > 1 ? action.batchSize! : undefined;
  const plain = !batch && !action.faults.some(isIssuerRequestFault) && !action.proofType && !action.keyAttestationNonce && !state.attestations.status.has(unit);
  // `ka.nonce-other-session`: a `c_nonce` fetched outside the issuance of the step, which no request has presented, so
  // that the nonce differs from the valid one in its session only and not also in having been used.
  const needsOtherNonce = action.faults.some((fault) => isIssuerRequestFault(fault) && (ISSUER_FAULTS[fault] as IssuerFaultInfo).replay === 'other-session-c_nonce');
  const nonceEndpoint = needsOtherNonce ? [...state.evidence.values()].map((e) => e.metadata?.result.credentialIssuer.nonce_endpoint).find((endpoint) => typeof endpoint === 'string') : undefined;
  const otherNonce = nonceEndpoint ? await fetchUnusedNonce(nonceEndpoint) : undefined;
  const prepared = plain ? undefined : await prepareIssuance(action, ctx.harness.twp, state.attestations, { skewSeconds, ...(otherNonce?.cNonce ? { otherSessionCNonce: otherNonce.cNonce } : {}) });
  // Issue 26: a valid batch over the keys of one KA.
  const batched = batch ? batchBinding(ctx.harness.twp, unit, batch, prepared?.unit) : undefined;
  let client = plain ? state.clients.get(unit) : undefined;
  if (!client) {
    client = await IssuanceClient.create(batched?.unit ?? prepared?.unit ?? walletUnitOf(ctx.harness.twp, unit), {
      allowInsecureUrls: true,
      ...(batched ? { hooks: batched.hooks } : prepared ? { hooks: prepared.hooks } : {}),
    });
    if (plain) state.clients.set(unit, client);
  }
  const requestFault = action.faults.find(isCredentialRequestFault);
  let evidence: IssuanceEvidence;
  if (requestFault) {
    const grant = await grantOptions(action, subject, txCode, ctx);
    // `identifier-foreign` (issue 20 makes it executable, AC only): a `credential_identifier` of another session's token.
    const foreignIdentifier = requestFault === 'credential-request.identifier-foreign' ? await foreignCredentialIdentifier(action, subject, configurations, txCode, ctx, state) : undefined;
    const faulty = await issueWithFault(requestFault, offer, configurations[0] as string, unit, ctx, {
      ...(grant.grant ? { grant: grant.grant } : {}),
      ...(grant.authenticate ? { authenticate: grant.authenticate } : {}),
      ...(grant.authorizationBy ? { authorizationBy: grant.authorizationBy } : {}),
      ...(foreignIdentifier !== undefined ? { foreignIdentifier } : {}),
    });
    evidence = faulty.evidence;
    if (faulty.requestChecks) record.requestChecks = faulty.requestChecks;
    if (faulty.notApplicable) {
      record.exchanges = evidence.exchanges;
      // The fault cannot be built against this Provider (nothing faulty was sent): NOT APPLICABLE, with the reason.
      record.verdict = 'NOT APPLICABLE';
      record.reason = `the fault ${requestFault} cannot be applied: ${faulty.notApplicable}`;
      return;
    }
  } else {
    evidence = await client.issue({ offer: offer.offer, ...(offer.txCode !== undefined ? { txCode: offer.txCode } : {}), credentialConfigurationIds: configurations, ...(action.credentialIdentifier ? { credentialIdentifier: true } : {}), ...(action.proof ? { proof: action.proof } : {}), ...(await grantOptions(action, subject, txCode, ctx)) });
  }
  // The nonce request for the other session was sent before the issuance of the step: it stands first in its evidence.
  if (otherNonce) evidence.exchanges.unshift(...otherNonce.exchanges);
  // `REJ:invalid_nonce, then ISS`: the same request again, without the fault, with a fresh `c_nonce`.
  const firstAttempt = { exchanges: evidence.exchanges.length, credentials: evidence.credentials.length };
  if (action.retryWithFreshNonce && prepared && evidence.error && evidence.token && evidence.metadata) {
    prepared.withoutFault();
    try {
      const cNonce = await client.requestNonce(evidence.metadata.result, evidence);
      await client.requestCredential(evidence.metadata.result, evidence.token, configurations[0], cNonce, evidence);
      delete evidence.error;
    } catch (error) {
      evidence.error = `retry with a fresh c_nonce: ${(error as Error).message}`;
    }
  }
  if (batched) bindBatchKeys(evidence.credentials, batched.keys());
  state.evidence.set(record.step, evidence);
  rememberIssuance(state.attestations, unit, evidence);
  state.issued.set(record.step, { sessionId: offer.sessionId, credentials: evidence.credentials });
  record.exchanges = evidence.exchanges;
  if (evidence.waitExceeded) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = `${evidence.error}; run with a larger --max-wait to execute it`;
    await save('issuance.json', `${JSON.stringify({ offer: record.offer, grant: evidence.grant, exchanges: evidence.exchanges }, null, 2)}\n`);
    return;
  }
  // A request by `scope` needs a `scope` in the metadata of the configuration (HAIP 1.0 section 4.1, which
  // `PP_WS_MS_Metadata_014` checks); without one there is no request to send.
  if (evidence.scopeNotAdvertised) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = `${evidence.error} (the check metadata-scope of PP_WS_MS_Metadata_014 fails for it)`;
    return;
  }
  if (evidence.token) record.token = { tokenType: evidence.token.tokenType };
  if (evidence.error) record.error = evidence.error;
  // Issue 26: after `changeSubject` the subject's data are those of the subject it was changed to.
  const output = outputOptions(step, action, state.subjects?.get(subject) ?? subject, ctx);
  // Issue 27: a configuration the ICS declares not device-bound (`ICS-04.NDB.*`) issues credentials bound to no key.
  record.credentials = await validateCredentials(evidence, ctx, output, action.configurations.some((c) => c.startsWith('ICS-04.NDB.')));
  state.captured?.set(record.step, { evidence, checks: record.credentials.map((c) => c.checks), receivedAt: new Date() });
  if (output.checks.includes('pid-formats')) {
    const sdJwt = record.credentials.find((c) => c.format === 'dc+sd-jwt');
    const mdoc = record.credentials.find((c) => c.format === 'mso_mdoc');
    record.stepChecks = [comparePidFormats(sdJwt?.claims, mdoc?.pidClaims)];
  }
  if (step.expect.checks?.includes('maintenance-period')) {
    const sent = sentAttestations(evidence.exchanges);
    for (const credential of record.credentials) credential.checks.push(maintenancePeriodCheck(credential.credential, sent));
  }
  for (const [i, credential] of record.credentials.entries()) await save(`credential-${i + 1}.txt`, credential.credential);
  await save('issuance.json', `${JSON.stringify({ offer: record.offer, offerObject: evidence.offer, metadata: evidence.metadata, grant: evidence.grant, exchanges: evidence.exchanges }, null, 2)}\n`);

  // `proof.p521` applies only where the configuration does not advertise ES512 for `jwt` proofs (catalogue
  // PP_WS_SM_ProofOfPossession_009_UF: "P-521 if not advertised").
  const proofAlgorithms = (evidence.metadata?.result.credentialIssuer.credential_configurations_supported[configurations[0]] as
    | { proof_types_supported?: { jwt?: { proof_signing_alg_values_supported?: string[] } } }
    | undefined)?.proof_types_supported?.jwt?.proof_signing_alg_values_supported;
  if (action.faults.includes('proof.p521') && proofAlgorithms?.includes('ES512')) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = `the configuration advertises ES512 for jwt proofs (${proofAlgorithms.join(', ')}); ${record.credentials.length ? `issued ${record.credentials.length} credential(s)` : 'no credential issued'}`;
    return;
  }
  // A fault that names a proof type (`proof.type-unadvertised`: `di_vp`) applies only where the configuration does not list it.
  const proofTypes = Object.keys(
    (evidence.metadata?.result.credentialIssuer.credential_configurations_supported[configurations[0]] as { proof_types_supported?: Record<string, unknown> } | undefined)?.proof_types_supported ?? {},
  );
  const named = action.faults.filter(isIssuerRequestFault).map((fault) => (ISSUER_FAULTS[fault] as IssuerFaultInfo).proofType).find((type) => type !== undefined);
  if (named && proofTypes.includes(named)) {
    record.verdict = 'NOT APPLICABLE';
    record.reason = `the configuration lists the proof type ${named} (${proofTypes.join(', ')}), so a proof of that type is not one it does not advertise; ${record.credentials.length ? `issued ${record.credentials.length} credential(s)` : 'no credential issued'}`;
    return;
  }
  // `REJ` is judged at the request that carried the fault (a step applies at most one).
  const at = action.faults.map((fault) => faultRequests(fault, action.grant)).find(Boolean);
  const rejection: RejectionContext = at ? { at } : {};
  // Catalogue section 8.7: a Type Metadata check that does not apply is not judged; the issuance and the other checks are.
  const unpublished = typeMetadataNotApplicable(step.expect.checks ?? [], record.credentials);
  const expectation = unpublished.length ? { ...step.expect, checks: (step.expect.checks ?? []).filter((check) => !unpublished.some((u) => u.check === check)) } : step.expect;
  const evaluation = action.retryWithFreshNonce
    ? evaluateRetry(step, evidence, record.credentials, firstAttempt, rejection)
    : evaluateIssuance(expectation, { ...observationOf(evidence, record.credentials, record.stepChecks), ...conformanceOf(evidence) }, rejection);
  if (unpublished.length && evaluation.verdict === 'PASS') {
    record.verdict = 'NOT APPLICABLE';
    record.reason = `${unpublished.map((u) => `${u.check}: ${u.reason}`).join('; ')}; the issuance itself: ${evaluation.reason}`;
    return;
  }
  record.verdict = evaluation.verdict;
  record.reason = policy ? `${policy.reason}: ${evaluation.reason}` : evaluation.reason;
}

/**
 * What the output checks the step's expectation names (`checks`) compare with: the subject's data, and the validity
 * period the ICS declares for the step's configuration (`ICS-05.validity_period`, `ICS-05.short.validity_period` for a
 * short-lived one) within the declared timestamp precision (`ICS-16.timestamp_precision`).
 */
function outputOptions(step: IssuerStepDefinition, action: IssuanceAction, subject: string, ctx: Context): IssuedOutputOptions {
  const seconds = (key: string) => {
    const ms = durationMs(issuerIcsValue(ctx.ics, key));
    return ms === undefined ? undefined : ms / 1000;
  };
  const short = action.configurations.some((c) => c.startsWith('ICS-05.short.'));
  const declared = seconds(short ? 'ICS-05.short.validity_period' : 'ICS-05.validity_period');
  const precision = seconds('ICS-16.timestamp_precision');
  const sdConfiguration = action.configurations.find((c) => /\.SD$/.test(c));
  const declaredTypeMetadata = sdConfiguration ? issuerIcsValue(ctx.ics, 'ICS-02.type_metadata.SD') : undefined;
  return {
    checks: (step.expect.checks ?? []) as IssuedOutputOptions['checks'],
    subject: PID_TEST_SUBJECTS[subject as keyof typeof PID_TEST_SUBJECTS],
    // Issue 27: an Attestation Provider issues `default_credential_A` with the subject's attestation data.
    attestationSubject: ATTESTATION_TEST_SUBJECTS[subject as keyof typeof ATTESTATION_TEST_SUBJECTS],
    ...(declared !== undefined ? { declaredValiditySeconds: declared } : {}),
    ...(precision !== undefined ? { precisionSeconds: precision } : {}),
    fetchTypeMetadata: async (url) => {
      const response = await ctx.harness.fetch(url);
      const contentType = response.headers.get('content-type');
      return { status: response.status, body: new Uint8Array(await response.arrayBuffer()), ...(contentType !== null ? { contentType } : {}) };
    },
    // Catalogue section 8.7: where the Provider publishes the Type Metadata of a type that is no https URL.
    ...(typeof declaredTypeMetadata === 'string' && declaredTypeMetadata ? { typeMetadataUrl: declaredTypeMetadata } : {}),
  };
}

/**
 * The Type Metadata checks of the step that do not apply to the credentials issued (catalogue section 8.7): the type's
 * Type Metadata is not published, or it has nothing the check is about. A check applies as soon as it ran on one
 * credential; the reason is the validator's.
 */
export function typeMetadataNotApplicable(named: readonly string[], credentials: { checks: CheckResult[] }[]): { check: string; reason: string }[] {
  if (credentials.length === 0) return [];
  return named.flatMap((check) => {
    if (!(TYPE_METADATA_CHECKS as readonly string[]).includes(check)) return [];
    const results = credentials.map((credential) => credential.checks.find((c) => c.check === check));
    const skipped = results.every((r) => r?.status === 'skip' && r.detail?.startsWith(TYPE_METADATA_NOT_PUBLISHED));
    return skipped ? [{ check, reason: (results[0]?.detail ?? '').slice(TYPE_METADATA_NOT_PUBLISHED.length) }] : [];
  });
}

/** The lifecycle steps (status.ts): `issuer-event`, `observe-status` and `present`, with their evidence. */
async function runLifecycleStep(
  step: IssuerStepDefinition,
  action: Extract<IssuerStepDefinition['run'], { kind: 'issuer-event' | 'observe-status' | 'present' }>,
  record: IssuerStepRecord,
  save: (name: string, content: string) => Promise<void>,
  ctx: Context,
  state: TestCaseState,
): Promise<void> {
  const lifecycle = { harness: ctx.harness, ics: ctx.ics, harnessHost: ctx.harnessHost, ...(ctx.log ? { log: ctx.log } : {}) };
  if (action.kind === 'issuer-event') {
    const { event, ...evaluation } = await runIssuerEvent(action, record.step, state, { ...lifecycle, adapter: ctx.adapter });
    if (event) record.event = event;
    Object.assign(record, evaluation);
    return;
  }
  if (action.kind === 'observe-status') {
    const observation = await observeStatus(action, record.step, state, lifecycle);
    record.statusObservation = observation;
    await save('status-observation.json', `${JSON.stringify(observation, null, 2)}\n`);
    // Issue 27: POLICY (ICS-07) becomes REVOKED(T_chain) when the Provider declares it chains, UNCHANGED otherwise.
    const policy = chainingPolicy(step.expect, ctx.ics);
    const evaluation = evaluateObservation(policy?.expect ?? step.expect, observation, ctx.ics);
    Object.assign(record, policy ? { ...evaluation, reason: `${policy.reason}: ${evaluation.reason}` } : evaluation);
    return;
  }
  const { result, ...presentation } = await present(action, state, lifecycle);
  record.presentation = presentation;
  await save('presentation.json', `${JSON.stringify({ ...presentation, result }, null, 2)}\n`);
  Object.assign(record, evaluatePresentation(step.expect, { ...presentation, ...(result ? { result } : {}) }));
}

/**
 * A step with `retryWithFreshNonce`: its first code (`REJ:invalid_nonce`) is judged on the faulty attempt, the others
 * (`ISS`) on the retry; the step's verdict is the worse of both.
 */
function evaluateRetry(step: IssuerStepDefinition, evidence: IssuanceEvidence, credentials: IssuedCredentialRecord[], first: { exchanges: number; credentials: number }, rejection: RejectionContext = {}) {
  const [rejected, ...retried] = step.expect.codes;
  // The access token of the step was issued for its valid token request, before the faulty attempt.
  const attempt = observationOf({ exchanges: evidence.exchanges.slice(0, first.exchanges), ...(evidence.token ? { token: evidence.token } : {}), ...(evidence.error && evidence.exchanges.length === first.exchanges ? { error: evidence.error } : {}) }, credentials.slice(0, first.credentials));
  const one = evaluateIssuance({ ...step.expect, codes: [rejected] }, attempt, rejection);
  if (evidence.exchanges.length === first.exchanges) {
    return { verdict: worst([one.verdict, 'FAIL']), reason: `${one.reason}; no retry was sent${evidence.error ? ` (${evidence.error})` : ''}` };
  }
  const retry = { exchanges: evidence.exchanges.slice(first.exchanges), ...(evidence.error ? { error: evidence.error } : {}) };
  const two = evaluateIssuance({ ...step.expect, codes: retried }, observationOf(retry, credentials.slice(first.credentials)));
  return { verdict: worst([one.verdict, two.verdict]), reason: `first request: ${one.reason}; retry with a fresh c_nonce: ${two.reason}` };
}

/**
 * The issuance options of the grant (issue 20): the adapter's `authenticateSubject` for the authorization code flow,
 * the grant fault, the second offer `token-request.pre-authorized-code-other-offer` needs (for `ICS-02.second`), the
 * declared lifetime of a pre-authorized code, and the run's wait limit.
 */
async function grantOptions(action: IssuanceAction, subject: IssuanceAction['subject'] & string, txCode: boolean, ctx: Context): Promise<Partial<IssueOptions>> {
  const fault = action.faults.find(isGrantFault);
  const lifetime = durationMs(issuerIcsValue(ctx.ics, 'ICS-14.pre_authorized_code'));
  const skew = durationMs(issuerIcsValue(ctx.ics, 'ICS-14.T_skew'));
  const codeLifetime = durationMs(issuerIcsValue(ctx.ics, 'ICS-03.authorization_code_lifetime'));
  const options: Partial<IssueOptions> = {
    grant: action.grant,
    ...(action.stopAfterAuthorization ? { stopAfterAuthorization: true } : {}),
    ...(fault ? { grantFault: fault } : {}),
    ...(lifetime !== undefined ? { preAuthorizedCodeLifetimeSeconds: lifetime / 1000 } : {}),
    maxWaitSeconds: ctx.maxWaitSeconds ?? 0,
    // Catalogue section 8.6: what a fault that waits out a lifetime adds to it, and the lifetime of an authorization code.
    skewSeconds: skew === undefined ? ISSUER_SKEW_SECONDS : Math.min(skew / 1000, ISSUER_SKEW_SECONDS),
    ...(codeLifetime !== undefined ? { authorizationCodeLifetimeSeconds: codeLifetime / 1000 } : {}),
    ...(fault === 'authorization.client-id-other' ? { otherClientId: walletUnitOf(ctx.harness.twp, 'CW-2').clientId } : {}),
    // By default the wallet requests by `scope` (HAIP 1.0 section 4.3), unless the Provider declares that it serves no such
    // request. The `credential_identifiers` of a token response come with its `authorization_details` (OpenID4VCI 1.0
    // section 6.2), so a step that uses one asks by them.
    ...(action.authorizationBy ? { authorizationBy: action.authorizationBy } : action.credentialIdentifier || refusesScope(ctx.ics) ? { authorizationBy: 'authorization_details' as const } : {}),
    ...(action.dpopJkt ? { dpopJkt: true } : {}),
    ...(ctx.sleep ? { sleep: ctx.sleep } : {}),
  };
  const authenticate = ctx.adapter.authenticateSubject?.bind(ctx.adapter);
  if (action.grant === 'authorization_code' && authenticate) options.authenticate = (url) => authenticate(url, subject);
  if (fault && grantFaultInfo(fault).otherOffer) {
    const [second] = resolveConfigurations(['ICS-02.second'], ctx.ics);
    const other = await ctx.adapter.createOffer({ subject, configurations: [second], grant: 'pre-authorized_code', byReference: false, txCode });
    options.otherOffer = { offer: other.offer, ...(other.txCode !== undefined ? { txCode: other.txCode } : {}) };
  }
  return options;
}

/**
 * A `credential_identifier` another session's token response issued for the step's configuration: a valid issuance of a
 * second offer for the same subject and grant with `CW-2`, whose token response is read (`identifier-foreign`).
 */
async function foreignCredentialIdentifier(action: IssuanceAction, subject: IssuanceAction['subject'] & string, configurations: string[], txCode: boolean, ctx: Context, state: TestCaseState): Promise<string | undefined> {
  const other = await ctx.adapter.createOffer({ subject, configurations, grant: action.grant, byReference: false, txCode });
  const client = await clientOf('CW-2', ctx, state);
  const evidence = await client.issue({
    offer: other.offer,
    ...(other.txCode !== undefined ? { txCode: other.txCode } : {}),
    credentialConfigurationIds: configurations,
    ...(await grantOptions({ ...action, faults: [] }, subject, txCode, ctx)),
  });
  if (!evidence.token) return undefined;
  try {
    return credentialIdentifierOf(evidence.token, configurations[0] as string);
  } catch {
    return undefined;
  }
}

/**
 * `token-reuse` (issuer harness design section 6.1): sends the request of an earlier issuance step again with one of its
 * artifacts, as the Wallet Unit the action names (default that of the step): its pre-authorized or authorization code
 * at the token endpoint, or its PAR `request_uri` at the authorization endpoint through the adapter.
 */
async function runTokenReuse(
  step: IssuerStepDefinition,
  action: TokenReuseAction,
  record: IssuerStepRecord,
  save: (name: string, content: string) => Promise<void>,
  ctx: Context,
  state: TestCaseState,
): Promise<void> {
  const earlier = state.evidence.get(action.ofStep);
  if (!earlier?.grant || !earlier.metadata) {
    record.reason = `step ${action.ofStep} obtained no ${action.artifact} to reuse${earlier?.error ? ` (${earlier.error})` : ''}`;
    return;
  }
  const unit = action.walletUnit ?? earlier.walletUnit;
  record.walletUnit = unit;
  const client = await clientOf(unit, ctx, state);
  let evidence: IssuanceEvidence;
  if (action.artifact === 'par-request-uri') {
    const authenticate = ctx.adapter.authenticateSubject?.bind(ctx.adapter);
    if (!authenticate) {
      record.reason = 'the adapter cannot authenticate the subject (no authenticateSubject)';
      return;
    }
    evidence = await client.reuseRequestUri(earlier.metadata, earlier.grant, (url) => authenticate(url, 'SUBJ-1'));
  } else if (action.artifact === 'authorization-code' || action.artifact === 'pre-authorized-code') {
    const expected = action.artifact === 'authorization-code' ? 'authorization_code' : 'pre-authorized_code';
    if (earlier.grant.grant !== expected) {
      record.reason = `step ${action.ofStep} ran the ${earlier.grant.grant} grant, not ${expected}`;
      return;
    }
    evidence = await client.redeemAgain(earlier.metadata, earlier.grant);
  } else {
    record.reason = `token-reuse of ${action.artifact} is not implemented yet`;
    return;
  }
  record.exchanges = evidence.exchanges;
  if (evidence.token) record.token = { tokenType: evidence.token.tokenType };
  if (evidence.error) record.error = evidence.error;
  await save('token-reuse.json', `${JSON.stringify({ artifact: action.artifact, ofStep: action.ofStep, walletUnit: unit, grant: evidence.grant, exchanges: evidence.exchanges }, null, 2)}\n`);
  // The reused artifact is carried by the one request the step repeats.
  const evaluation = evaluateIssuance(step.expect, { ...observationOf(evidence, []), ...conformanceOf(evidence) }, { at: [REUSED_ARTIFACT_REQUESTS[action.artifact]] });
  record.verdict = evaluation.verdict;
  record.reason = evaluation.reason;
}

/** The `CONF` checks of an issuance step: the authorization response, when the flow had one (`IA_AuthorizationCode_007`). */
function conformanceOf(evidence: IssuanceEvidence): Pick<IssuanceObservation, 'conformance'> {
  const authorization = evidence.grant?.authorization;
  if (!authorization) return {};
  // The redirect to the wallet, as the client recorded it (HTTP 302 with its `Location`).
  const redirect = evidence.exchanges.filter((e) => e.step === 'authorization').at(-1)?.response?.headers.location;
  const conformance: CheckResult[] = checkAuthorizationResponse(authorization.response, { state: authorization.state, issuer: authorization.authorizationServer }, redirect);
  // The response to the pushed authorization request, where the flow pushed one (`IA_AuthorizationCode_011`).
  if (authorization.pushed) {
    const { ok, detail } = checkParResponse(evidence.exchanges.filter((e) => e.step === 'par').at(-1));
    conformance.push({ check: PAR_RESPONSE_CHECK, status: ok ? 'pass' : 'fail', detail });
  }
  return { conformance };
}

/** `OBS-CRED`: every credential the step received through the reference validator, with the suite's trust configuration. */
async function validateCredentials(evidence: IssuanceEvidence, ctx: Context, output?: IssuedOutputOptions, notDeviceBound = false): Promise<IssuedCredentialRecord[]> {
  const trust = ctx.harness.trustStore;
  if (!trust) throw new Error('the reference validator has no trust configuration (no enrolment)');
  const records: IssuedCredentialRecord[] = [];
  for (const issued of evidence.credentials) {
    const configuration = evidence.metadata?.result.credentialIssuer.credential_configurations_supported[issued.credentialConfigurationId] as
      | { vct?: string; doctype?: string; cryptographic_binding_methods_supported?: unknown[] }
      | undefined;
    const base = {
      configuration: issued.credentialConfigurationId,
      format: issued.format,
      credential: issued.credential,
      proofKey: issued.proofKey.publicJwk,
      keyAttestation: issued.keyAttestation,
    };
    const common = {
      trust,
      trustRule: ctx.harness.trustRule,
      issuerEntity: ctx.harness.issuerName,
      proofKeys: [issued.proofKey.publicJwk],
      keyAttestations: [issued.keyAttestation],
      skewSeconds: ISSUER_SKEW_SECONDS,
      requireStatus: true,
      maxStatusListBytes: MAX_STATUS_LIST_BYTES,
      // Issue 27: a configuration the ICS declares not device-bound, or one without cryptographic binding in its
      // metadata, issues credentials bound to no key.
      ...(notDeviceBound || (configuration && !configuration.cryptographic_binding_methods_supported?.length) ? { deviceBound: false } : {}),
      ...(output ? { output } : {}),
    };
    if (issued.format === 'mso_mdoc') {
      // The MSO references the Status List Token in CWT format (ISO/IEC 18013-5 second edition, Token Status List).
      const validation = await validateIssuedMdoc(issued.credential, {
        ...common,
        expectedDocType: configuration?.doctype ?? '',
        fetchStatusList: async (uri) => {
          const response = await ctx.harness.fetch(uri, { headers: { accept: 'application/statuslist+cwt' } });
          return { status: response.status, body: new Uint8Array(await response.arrayBuffer()), contentType: response.headers.get('content-type') };
        },
      });
      records.push({
        ...base,
        valid: validation.valid,
        ...(validation.issuer ? { issuer: validation.issuer } : {}),
        ...(validation.claims ? { claims: validation.claims } : {}),
        ...(validation.pidClaims ? { pidClaims: validation.pidClaims } : {}),
        checks: validation.checks,
      });
      continue;
    }
    if (issued.format !== 'dc+sd-jwt') {
      records.push({ ...base, valid: false, checks: [{ check: 'format', status: 'fail', detail: `the reference validator checks dc+sd-jwt and mso_mdoc only, not ${issued.format}` }] });
      continue;
    }
    const validation = await validateIssuedSdJwtVc(issued.credential, {
      ...common,
      expectedVct: configuration?.vct ? [configuration.vct] : [],
      fetchStatusList: async (uri) => {
        const response = await ctx.harness.fetch(uri, { headers: { accept: 'application/statuslist+jwt' } });
        return { status: response.status, body: await response.text(), contentType: response.headers.get('content-type') };
      },
    });
    records.push({
      ...base,
      valid: validation.valid,
      ...(validation.issuer ? { issuer: validation.issuer } : {}),
      ...(validation.claims ? { claims: validation.claims } : {}),
      checks: validation.checks,
    });
  }
  return records;
}

/**
 * The `error` of an error response: the error code of the JSON body, else the one of the `WWW-Authenticate` challenge.
 * A resource server reports an authorization error in the challenge (RFC 6750 section 3, which OpenID4VCI 1.0 section
 * 8.3.1.1 names; RFC 9449 section 7.1) and no specification says what its body holds, so a body whose `error` is no
 * error code (the reason phrase a web framework writes, `notAnErrorCode`) does not hide the code of the challenge.
 * Where neither is an error code, the value of the body is kept, so the verdict can say what was found.
 */
function errorCodeOf(response: HttpResponseRecord): string | undefined {
  const fromBody = bodyErrorOf(response);
  if (fromBody !== undefined && !notAnErrorCode(fromBody)) return fromBody;
  const fromChallenge = wwwAuthenticateErrorOf(response);
  if (fromChallenge !== undefined && !notAnErrorCode(fromChallenge)) return fromChallenge;
  return fromBody ?? fromChallenge;
}

/** What the evaluators need of the evidence: every exchange with its status and OAuth error, and the checks. */
export function observationOf(evidence: Pick<IssuanceEvidence, 'exchanges' | 'token' | 'error'>, credentials: { checks: CheckResult[] }[], stepChecks?: CheckResult[]): IssuanceObservation {
  return {
    exchanges: evidence.exchanges.map((exchange) => {
      // The authorization endpoint answers with a redirect to the wallet; an error travels in its query (RFC 6749 section 4.1.2.1).
      const redirect = exchange.step === 'authorization' && exchange.response?.headers.location;
      const redirectError = redirect ? (new URL(redirect).searchParams.get('error') ?? undefined) : undefined;
      const error = redirectError ?? (exchange.response && exchange.response.status >= 400 ? errorCodeOf(exchange.response) : undefined);
      return {
        step: exchange.step,
        ...(exchange.response ? { status: exchange.response.status } : {}),
        ...(error ? { error } : {}),
        ...(exchange.error ? { transportError: exchange.error } : {}),
      };
    }),
    tokenIssued: evidence.token !== undefined,
    credentials: credentials.map((c) => ({ checks: c.checks })),
    ...(stepChecks?.length ? { stepChecks } : {}),
    ...(evidence.error ? { error: evidence.error } : {}),
  };
}

// Issue 26: helpers of the trust-list and change-subject test cases.
/** A test case with an `issuer-event` that changes the subject's data. */
/**
 * A test case that changes or reads what every test case of the category shares, so that it cannot overlap with
 * another one: it publishes a version of `TL-WP`, changes the subject's data or the disclosure policy of the Provider,
 * inspects the requests the Provider sent to the harness services since it started (`inspect`, `outbound-privacy`), or
 * expects that the Provider fetched no URL of a kind (`NOFETCH`) in the Test Status Provider's log. Wallet events and
 * `set-status` change status lists of the test case's own.
 */
export function sharesProviderState(definition: IssuerTestCaseDefinition): boolean {
  return definition.steps.some(
    (step) =>
      step.run?.kind === 'trust-list' ||
      step.run?.kind === 'inspect' ||
      (step.run?.kind === 'issuer-event' && step.run.event !== 'set-status') ||
      step.expect.codes.includes('NOFETCH'),
  );
}

/**
 * Executes the test cases, at most `concurrency` at a time, in their order (the positive controls first). A test case
 * waits for its positive controls in the same variant, whose verdicts gate it. With `concurrency` above 1 the test
 * cases that share the Provider's state, and those gated on one of them, run after the others and after `alongside`,
 * work that runs next to the others (the waiting test cases), one at a time; with 1 every test case runs in order.
 */
export async function scheduleIssuer(
  definitions: IssuerTestCaseDefinition[],
  concurrency: number,
  execute: (definition: IssuerTestCaseDefinition) => Promise<void>,
  alongside?: Promise<unknown>,
): Promise<void> {
  if (!Number.isInteger(concurrency) || concurrency < 1) throw new Error(`concurrency must be a positive integer, not ${concurrency}`);
  if (concurrency === 1) {
    try {
      for (const definition of definitions) await execute(definition);
    } finally {
      await alongside?.catch(() => {});
    }
    await alongside;
    return;
  }
  const key = (id: string, variant: string) => `${id} ${variant}`;
  const controlKeys = (d: IssuerTestCaseDefinition) => controlsOf(d).map((id) => key(id, variantOf(d)));
  const exclusive = new Set(definitions.filter(sharesProviderState).map((d) => key(d.id, variantOf(d))));
  // A test case gated on one that runs at the end runs at the end too, so that no worker waits for it.
  for (let grown = true; grown; ) {
    grown = false;
    for (const d of definitions) {
      const k = key(d.id, variantOf(d));
      if (!exclusive.has(k) && controlKeys(d).some((c) => exclusive.has(c))) {
        exclusive.add(k);
        grown = true;
      }
    }
  }
  const pending = new Map<string, Promise<unknown>>();
  const run = async (d: IssuerTestCaseDefinition) => {
    await Promise.all(controlKeys(d).map((c) => pending.get(c)));
    await execute(d);
  };
  const shared = definitions.filter((d) => !exclusive.has(key(d.id, variantOf(d))));
  // Workers take the test cases in order; a test case's controls were taken before it, so waiting cannot deadlock.
  let next = 0;
  let failure: { error: unknown } | undefined;
  const worker = async () => {
    while (next < shared.length && !failure) {
      const d = shared[next++];
      const done = run(d);
      pending.set(key(d.id, variantOf(d)), done.catch(() => {}));
      try {
        await done;
      } catch (error) {
        failure ??= { error };
      }
    }
  };
  const [workers, beside] = await Promise.allSettled([Promise.all(Array.from({ length: Math.min(concurrency, shared.length) }, worker)), alongside]);
  if (failure) throw failure.error;
  if (workers.status === 'rejected') throw workers.reason;
  if (beside.status === 'rejected') throw beside.reason;
  for (const d of definitions.filter((d) => exclusive.has(key(d.id, variantOf(d))))) await execute(d);
}

function changesSubject(definition: IssuerTestCaseDefinition): boolean {
  return definition.steps.some((step) => step.run?.kind === 'issuer-event' && step.run.event === 'change-subject');
}

const trustContext = (ctx: Context) => ({ harness: ctx.harness, adapter: ctx.adapter, ics: ctx.ics, namespace: ctx.harness.namespace, ...(ctx.log ? { log: ctx.log } : {}) });

/**
 * Issue 26: runs issuance steps one after another, also when the test cases they belong to run in parallel. The waiting
 * test cases overlap in their waits, not in their issuances: concurrent credential requests are not what they test, and
 * the reference image refuses some of them (`credential_request_denied` "Could not allocate status entry after maximum
 * retries", seen with a dozen issuances in the same second).
 */
// Issue 27: one queue per Provider instance (harness); the instances of the categories issue in parallel.
const issuing = new WeakMap<object, Promise<unknown>>();
function oneAtATime<T>(key: object, task: () => Promise<T>): Promise<T> {
  const run = (issuing.get(key) ?? Promise.resolve()).then(task, task);
  issuing.set(key, run.catch(() => undefined));
  return run;
}
