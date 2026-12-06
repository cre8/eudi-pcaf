# Security policy

## What this policy covers

Vulnerabilities in this project itself: the harness packages, the CLI, the Docker image `ghcr.io/cre8/eudi-pcaf`, the
GitHub Action ([action.yml](action.yml)), the adapters in `adapters/` and the workflows in `.github/workflows`. For
example, a way for a system under test or a crafted response to run code in the harness or on the runner, to read
files or secrets outside the run, or to tamper with a report.

Not covered:

- **The keys and certificates the harness generates.** The test PKI, the trust lists and the credentials are test
  material, created for each run and trusted by nothing outside it. That they are weak, or known, is not a
  vulnerability.
- **Findings in the products the suites test.** A FAIL against a Relying Party, PID Provider or Attestation Provider
  that may be a security problem goes to that product's security contact, privately, not to this project and not to a
  public issue ([CONTRIBUTING.md](CONTRIBUTING.md#findings-against-a-product)).
- **Vulnerabilities in dependencies** that the project does not reach, or that the upstream project has not fixed:
  report them upstream. If the harness uses a vulnerable dependency in a way that is exploitable, report that here.

## Supported versions

There are no releases yet. Only `main`, and the image and action built from it, receive fixes.

## Reporting a vulnerability

Do not open a public issue. Report it privately, either:

- through GitHub: [Report a vulnerability](https://github.com/cre8/eudi-pcaf/security/advisories/new) on the
  repository's Security tab, or
- by email to mirkomollik@gmail.com, with `eudi-pcaf security` in the subject.

Include the affected component and commit or image tag, how to reproduce it, and what an attacker gains.

You will get an answer within 7 days. Once the vulnerability is confirmed, it is fixed on `main`, and a GitHub
security advisory is published after the fix, naming you unless you prefer otherwise. Please give the project 90 days,
or until the fix is out if that is sooner, before disclosing it publicly.
