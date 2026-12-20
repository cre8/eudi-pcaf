// The report shapes the viewer reads. Declared structurally, so `RunReport` and `IssuerRunReport` of
// @eudi-pcaf/controller satisfy them without this package depending on the controller (which depends on it).

export interface ViewerStep {
  step: number;
  action: string;
  /** Expected-result codes, for example `REJ + NOFETCH`. */
  expected: string;
  /** The named fault ids of the step, joined by `, `; `null` for valid material. */
  fault: string | null;
  verdict: string;
  reason: string;
  /** Paths relative to the run directory, below `artifacts/`. */
  artifacts: string[];
}

export interface ViewerResult {
  testCase: string;
  verdict: string;
  /** RP suite: the flow of the record. */
  flow?: string;
  /** Issuer suite: the variant of the record. */
  variant?: string;
  reason?: string;
  knownFinding?: string;
  durationMs?: number;
  control: { id: string; verdict: string } | null;
  steps: ViewerStep[];
}

export interface ViewerRunReport {
  run: { id: string; sut?: string } & Record<string, unknown>;
  results: ViewerResult[];
  testBook?: unknown[];
}

/** An artifact of a step as the index lists it. */
export interface ArtifactMeta {
  path: string;
  size: number;
  /** The file's content is in the shard; otherwise it is omitted (too large) or missing. */
  inline: boolean;
  missing?: true;
}

/** An artifact in a shard: its content, or why it is not there. */
export type ShardFile =
  | { enc: 'utf8' | 'base64'; data: string }
  | { size: number; omitted: true; head?: string }
  | { missing: true };

export interface FaultSummary {
  point: string;
  format?: string;
  target: string | null;
  text: string;
}

export interface IndexStep {
  step: number;
  action: string;
  expected: string;
  fault: string | null;
  verdict: string;
  reason: string;
  failingChecks: string[];
  artifacts: ArtifactMeta[];
}

export interface IndexResult {
  i: number;
  testCase: string;
  /** The flow (RP) or variant (issuer). */
  group: string;
  verdict: string;
  reason?: string;
  knownFinding?: string;
  knownFindingUrl?: string;
  control: { id: string; verdict: string } | null;
  durationMs?: number;
  url?: string;
  steps: IndexStep[];
}

export interface ViewerIndex {
  format: 1;
  gen: string;
  shardDir: string;
  suite: 'rp' | 'issuer';
  generatedAt: string;
  site: string;
  run: ViewerRunReport['run'];
  testBook: unknown[];
  ci: { url: string } | null;
  faults: Record<string, FaultSummary>;
  results: IndexResult[];
}
