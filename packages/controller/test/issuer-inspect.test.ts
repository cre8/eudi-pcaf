// The `inspect` step with `outbound-privacy` over the Test Status Provider's real log (`PP_Inf_SM_TrustMechanisms_008`).
import type { InspectAction, IssuerExpectation, IssuerIcs } from '@eudi-pcaf/core';
import { StatusProvider } from '@eudi-pcaf/status-provider';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { IssuerHarness } from '../src/issuer/harness';
import { runInspection } from '../src/issuer/inspect';

describe('outbound-privacy of an inspect step', () => {
  let status: StatusProvider;

  beforeEach(async () => {
    status = await new StatusProvider().start();
  });
  afterEach(() => status.stop());

  const inspect = async () => {
    const harness = { status, trust: { log: [] } } as unknown as IssuerHarness;
    const expectation = { checks: ['outbound-privacy'] } as unknown as IssuerExpectation;
    // The Provider reaches the harness on the loopback interface here, so its requests count.
    const { checks } = await runInspection({ ofSteps: [] } as unknown as InspectAction, expectation, { startedAt: new Date(0) }, { harness, ics: {} as IssuerIcs, harnessHost: '127.0.0.1' });
    return checks.find((c) => c.check === 'outbound-privacy');
  };

  it('passes for a published status list that answers', async () => {
    const url = status.allocate('run');
    status.register(url, 'token');
    await fetch(url);
    expect(await inspect()).toMatchObject({ status: 'pass' });
  });

  it('passes for a published status list whose outage an earlier test case simulates', async () => {
    const url = status.allocate('run');
    status.register(url, 'token');
    status.register(url, undefined, { status: 503 });
    expect((await fetch(url)).status).toBe(503);
    expect(await inspect()).toMatchObject({ status: 'pass' });
  });

  it('fails for a URL the harness did not publish', async () => {
    await fetch(status.allocate('run'));
    expect(await inspect()).toMatchObject({ status: 'fail', detail: expect.stringContaining('a URL the harness did not publish') });
  });

  it('fails for a query on a status list in an outage', async () => {
    const url = status.allocate('run');
    status.register(url, undefined, { status: 503 });
    await fetch(`${url}?user=1`);
    const result = await inspect();
    expect(result).toMatchObject({ status: 'fail', detail: expect.stringContaining('a query or fragment') });
    expect(result?.detail).not.toContain('did not publish');
  });
});
