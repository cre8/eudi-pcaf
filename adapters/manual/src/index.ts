import {
  categoryOfCredentialQuery,
  type CredentialCategory,
  type DcqlQuery,
  type DefaultQueryId,
  type Flow,
  type Outcome,
  type RelyingPartyAdapter,
  type RelyingPartyResult,
  type RunningServer,
  sendJson,
  sendText,
  type StartedPresentation,
  startServer,
  type TestCaseProgress,
  type TestEnvironment,
} from '@eudi-pcaf/core';
import { attributeRows, type EnteredAttribute, releasedAttributesOf } from './attributes';
import { page } from './page';

/** A value the operator copies into the Relying Party's configuration. */
export interface SetUpField {
  label: string;
  value: string;
  /** Offer the value as a file of this name. */
  file?: string;
}

/** What the page asks the operator to do. */
export type Prompt =
  | { kind: 'set-up'; sections: { title: string; text: string; fields: SetUpField[] }[] }
  | { kind: 'start'; query: DefaultQueryId; dcql: DcqlQuery; testCase?: TestCaseProgress }
  | { kind: 'result'; transactionId: string; again: boolean; query: DefaultQueryId; attributes: ReturnType<typeof attributeRows>; testCase?: TestCaseProgress }
  | { kind: 'refresh-trust' };

type Answer = Record<string, unknown>;

interface PendingPrompt {
  id: number;
  prompt: Prompt;
  /** Checks an answer and settles the prompt; throws `InvalidAnswer` when the operator has to correct it. */
  accept(answer: Answer): void;
  reject(error: Error): void;
}

/** An answer the operator has to correct; the page shows the message and the prompt stays open. */
class InvalidAnswer extends Error {}

export interface ManualAdapterOptions {
  /** Port of the operator's page on 127.0.0.1; default `MANUAL_PORT`, or a free port. */
  port?: number;
  log?: (line: string) => void;
}

/**
 * The positive control in each format and the main reasons to reject a PID, one or two presentations each: what a run executes
 * without `--only`. All executable test cases by hand would take days.
 */
export const MANUAL_SELECTION = [
  'RP_WS_IA_MainInteraction_001a',
  'RP_WS_IA_MainInteraction_001b',
  'RP_WS_SM_Validity_001_UF',
  'RP_WS_SM_Validity_010_UF',
  'RP_WS_SM_Validity_006a_UF',
  'RP_WS_SM_Validity_006b_UF',
  'RP_WS_SM_Revocation_002a_UF',
  'RP_WS_SM_Revocation_002b_UF',
  'RP_WS_SM_TrustMechanisms_002a_UF',
  'RP_WS_SM_TrustMechanisms_002b_UF',
  'RP_WS_SM_SessionBinding_001_UF',
  'RP_WS_SM_SessionBinding_003_UF',
  'RP_WS_SM_DeviceBinding_001_UF',
];

const OUTCOMES: Outcome[] = ['success', 'failure', 'pending'];
const FLAGS = ['status-unknown', 'trust-list-stale', 'attribute-invalid'];

/**
 * Drives a Relying Party through a person: a page on 127.0.0.1 says what to configure, takes the link of each
 * presentation the operator starts, and asks what the Relying Party decided. For a Relying Party without an API, or
 * before an adapter for it exists. Presentations via redirects only.
 */
export class ManualAdapter implements RelyingPartyAdapter {
  readonly name = 'manual';
  readonly interactive = true;
  readonly defaultSelection = MANUAL_SELECTION;
  private server?: RunningServer;
  private env?: TestEnvironment;
  private about: Record<string, string> = {};
  private readonly prompts: PendingPrompt[] = [];
  private promptCount = 0;
  private stopped = false;
  private finished = false;
  private pageSawFinish?: () => void;
  private readonly links = new Set<string>();
  private readonly transactions = new Map<string, { query: DefaultQueryId; testCase?: TestCaseProgress; read: boolean }>();

  constructor(private readonly options: ManualAdapterOptions = {}) {}

  /** The operator's page, once `setUp` has started it. */
  get url(): string | undefined {
    return this.server?.localUrl;
  }

  async setUp(env: TestEnvironment): Promise<void> {
    this.env = env;
    const port = this.options.port ?? Number(process.env.MANUAL_PORT || 0);
    this.server = await startServer({ port, host: '127.0.0.1' }, (req, res, body) => {
      // Only the page itself may talk to this server: no other origin, and no other host name that resolves to it.
      const hosts = [`127.0.0.1:${this.server?.port}`, `localhost:${this.server?.port}`];
      const { host = '', origin } = req.headers;
      if (!hosts.includes(host) || (origin && !hosts.some((h) => origin === `http://${h}`))) return sendJson(res, 403, { error: 'forbidden' });
      const route = `${req.method} ${(req.url ?? '/').split('?')[0]}`;
      if (route === 'GET /') {
        res.setHeader('content-security-policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'");
        return sendText(res, 200, page, 'text/html; charset=utf-8');
      }
      if (route === 'GET /api/state') {
        sendJson(res, 200, this.state());
        if (this.finished) this.pageSawFinish?.();
        return;
      }
      if (req.method === 'POST' && !req.headers['content-type']?.startsWith('application/json')) return sendJson(res, 415, { error: 'JSON expected' });
      if (route === 'POST /api/answer') {
        try {
          this.answer(JSON.parse(body.toString()) as Answer);
          return sendJson(res, 200, this.state());
        } catch (error) {
          if (error instanceof InvalidAnswer || error instanceof SyntaxError) return sendJson(res, 400, { error: error.message });
          throw error;
        }
      }
      if (route === 'POST /api/stop') {
        this.stop();
        return sendJson(res, 200, this.state());
      }
      return sendJson(res, 404, { error: 'not found' });
    });
    (this.options.log ?? ((line) => process.stdout.write(`${line}\n`)))(`manual adapter: open ${this.url} in a browser and follow its steps`);
    await this.ask({ kind: 'set-up', sections: setUpSections(env) }, (answer) => {
      const product = text(answer.product);
      if (!product) throw new InvalidAnswer('Name the Relying Party; the report shows it.');
      this.about = { product, ...(text(answer.version) ? { version: text(answer.version) } : {}) };
    });
  }

  async startPresentation(req: { query: DefaultQueryId; flow: Flow; testCase?: TestCaseProgress }): Promise<StartedPresentation> {
    if (req.flow !== 'redirect') throw new Error('the manual adapter runs presentations via redirects only: declare RP.P.2 No, or run with --flows redirect');
    const env = this.environment();
    const uri = await this.ask({ kind: 'start', query: req.query, dcql: env.queries[req.query], testCase: req.testCase }, (answer) => {
      const link = text(answer.uri);
      const problem = linkProblem(link);
      if (problem) throw new InvalidAnswer(problem);
      if (this.links.has(link)) throw new InvalidAnswer('This link was used before. Start a new presentation and paste its link.');
      this.links.add(link);
      return link;
    });
    const transactionId = `manual-${this.transactions.size + 1}`;
    this.transactions.set(transactionId, { query: req.query, testCase: req.testCase, read: false });
    return { transactionId, invocation: { uri } };
  }

  /** Waits for the operator however long that takes: `timeoutMs` is meant for a Relying Party that answers by itself. */
  async readResult(transactionId: string): Promise<RelyingPartyResult> {
    const transaction = this.transactions.get(transactionId);
    if (!transaction) throw new Error(`unknown transaction ${transactionId}`);
    const { query, testCase, read: again } = transaction;
    transaction.read = true;
    const attributes = attributeRows(this.environment().queries[query]);
    return this.ask({ kind: 'result', transactionId, again, query, attributes, testCase }, (answer) => {
      const outcome = answer.outcome as Outcome;
      if (!OUTCOMES.includes(outcome)) throw new InvalidAnswer('Choose what the Relying Party decided.');
      let releasedAttributes: Record<string, unknown>;
      try {
        releasedAttributes = releasedAttributesOf((answer.attributes ?? []) as EnteredAttribute[]);
      } catch (error) {
        throw new InvalidAnswer((error as Error).message);
      }
      const flags = ((answer.flags ?? []) as string[]).filter((flag) => FLAGS.includes(flag));
      const note = text(answer.note);
      const result = {
        outcome,
        ...(Object.keys(releasedAttributes).length ? { releasedAttributes } : {}),
        ...(flags.length ? { flags } : {}),
      };
      return { ...result, raw: { source: 'entered by the operator', answeredAt: new Date().toISOString(), ...result, ...(note ? { note } : {}) } };
    });
  }

  async refreshTrust(): Promise<void> {
    await this.ask({ kind: 'refresh-trust' }, () => undefined);
  }

  async describe(): Promise<Record<string, string>> {
    return { ...this.about, operation: 'manual, results entered by a person' };
  }

  async tearDown(): Promise<void> {
    this.finished = true;
    if (!this.server) return;
    // Let an open page learn that the run is over before the server goes away.
    await new Promise<void>((resolve) => {
      this.pageSawFinish = () => setTimeout(resolve, 50);
      setTimeout(resolve, 2000);
    });
    await this.server.close();
  }

  private environment(): TestEnvironment {
    if (!this.env) throw new Error('manual adapter not set up');
    return this.env;
  }

  private state() {
    const current = this.prompts[0];
    return {
      runId: this.env?.runId,
      status: this.finished ? 'finished' : this.stopped ? 'stopped' : current ? 'prompt' : 'working',
      ...(current ? { promptId: current.id, prompt: current.prompt } : {}),
    };
  }

  private ask<T>(prompt: Prompt, check: (answer: Answer) => T): Promise<T> {
    if (this.stopped) return Promise.reject(new Error(STOPPED));
    return new Promise<T>((resolve, reject) => {
      this.prompts.push({ id: ++this.promptCount, prompt, accept: (answer) => resolve(check(answer)), reject });
    });
  }

  private answer(answer: Answer) {
    const current = this.prompts[0];
    // A second click, or a second tab: the prompt it answers is gone.
    if (!current || answer?.promptId !== current.id) throw new InvalidAnswer('This step was already answered.');
    if (answer.skip === true) current.reject(new Error(`the operator skipped the step${text(answer.note) ? `: ${text(answer.note)}` : ''}`));
    else current.accept(answer);
    this.prompts.shift();
  }

  /** Ends every open and later prompt, so the run finishes with a report: what was not answered is INCONCLUSIVE. */
  private stop() {
    this.stopped = true;
    for (const prompt of this.prompts.splice(0)) prompt.reject(new Error(STOPPED));
  }
}

const STOPPED = 'the operator stopped the run';

const text = (value: unknown) => (typeof value === 'string' ? value.trim() : '');

/** Why a pasted link cannot invoke a wallet, or undefined when it can. */
function linkProblem(link: string): string | undefined {
  if (!link) return 'Paste the link the Relying Party would open the wallet with.';
  let params: URLSearchParams;
  try {
    params = new URL(link).searchParams;
  } catch {
    return 'This is not a link. It looks like openid4vp://?client_id=…&request_uri=…';
  }
  if (!params.get('request_uri') && !params.get('request')) return 'The link carries no request_uri. Paste the link that opens the wallet (often behind a QR code), not the address of the page.';
  return undefined;
}

/** What the operator configures (adapter-guide.md, "What setUp configures"), limited to what the ICS and the run need. */
function setUpSections(env: TestEnvironment) {
  const declared = (item: string) => String(env.ics.items[item]) === 'Yes';
  const requested: Record<CredentialCategory, boolean> = { pid: true, qeaa: declared('RP.G.3'), 'pub-eaa': declared('RP.G.4'), eaa: declared('RP.G.5') };
  const sections: { title: string; text: string; fields: SetUpField[] }[] = [];
  for (const list of env.trustLists.filter((l) => l.id === 'TL-PID' || (l.id === 'TL-PUB' && requested['pub-eaa']))) {
    sections.push({
      title: `Trust list ${list.id}`,
      text: `Trust the ${list.id === 'TL-PID' ? 'PID Providers' : 'PuB-EAA Providers'} on this list (ETSI TS 119 602). Verify its seal with the scheme operator certificate, and with no other.`,
      fields: [
        { label: 'URL', value: list.url },
        { label: 'Scheme operator certificate', value: list.schemeOperatorCertificatePem, file: `${list.id}-scheme-operator.pem` },
      ],
    });
  }
  if (requested.qeaa) {
    sections.push({
      title: 'List of trusted lists',
      text: 'Trust the granted QEAA services of the Trusted List this list points to (ETSI TS 119 612).',
      fields: [
        { label: 'URL', value: env.listOfTrustedLists.url },
        { label: 'Signing certificates', value: env.listOfTrustedLists.signingCertificatesPem.join('\n'), file: 'lotl-signers.pem' },
      ],
    });
  }
  if (requested.eaa) {
    sections.push({
      title: 'Rulebook anchor',
      text: 'Trust this anchor directly for the non-qualified EAA; no list publishes it.',
      fields: env.rulebooks.map((r) => ({ label: r.credential, value: r.anchorsPem.join('\n'), file: 'rulebook-anchors.pem' })),
    });
  }
  sections.push(
    {
      title: 'Access certificate',
      text: 'Sign the presentation requests with this key and certificate (client ID prefix x509_hash). It is a test key, new for this run.',
      fields: [
        { label: 'Certificate chain', value: env.accessCertificate.chainPem.join('\n'), file: 'access-certificate.pem' },
        { label: 'Private key', value: env.accessCertificate.privateKeyPem, file: 'access-certificate.key.pem' },
      ],
    },
    { title: 'Registration certificate', text: 'Send this JWT in verifier_info.', fields: [{ label: 'JWT', value: env.registrationCertificate, file: 'registration-certificate.jwt' }] },
  );
  const queries = (env.usedQueries ?? (Object.keys(env.queries) as DefaultQueryId[])).filter((id) =>
    env.queries[id].credentials.every((credential) => requested[categoryOfCredentialQuery(credential.id)]),
  );
  sections.push({
    title: 'Queries',
    text: 'Prepare a presentation for each of these DCQL queries. Every step names the one to start.',
    fields: queries.map((id) => ({ label: id, value: JSON.stringify(env.queries[id], null, 2), file: `${id}.json` })),
  });
  return sections;
}

/** The harness calls this to get the adapter. */
export function createAdapter(): RelyingPartyAdapter {
  return new ManualAdapter();
}
