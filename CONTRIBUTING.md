# Contributing

Contributions are welcome: from implementers who run the suites against their own Relying Party, PID Provider or
Attestation Provider, from people who know the specifications and find a test case that reads them wrong, and from
anyone who wants to extend the harness. This page says how to get started, what a pull request needs, and how the
generated parts of the repository (the FCAF overlays and the site) are kept in step with the code. Everyone taking
part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

| You want to | Start with |
| --- | --- |
| Report a test case that is wrong: it expects something the specification does not require, or misses something it does | An issue naming the test case ID, the requirement (specification, section, the MUST) and what you observed |
| Report a harness bug: a crash, an INCONCLUSIVE that should not be one, a report that is wrong | An issue with the command, the adapter, the harness version or commit, and `report.json` or the relevant part of it |
| Propose a new test objective | An issue first: the objective, the ARF high-level requirement or specification clause it traces to, and the test class (`RP_WS`, `RP_PP`, `RP_AP`, `RP_Inf`, or the issuer classes). The catalogue decides what is tested; the code follows |
| Implement a test case or a fault | A pull request, after the objective is agreed in an issue or is already in a catalogue ([rp-test-catalogue.md](rp-test-catalogue.md), [issuer-test-catalogue.md](issuer-test-catalogue.md)) |
| Test your own product | [adapter-guide.md](adapter-guide.md). The adapter can stay in your own repository; contributing it here is welcome when the product is publicly available and the adapter runs in CI without credentials |
| Improve the documents or the site | A pull request; see [The site](#the-site) for where the pages come from |

The first three have an issue form of their own ([new issue](https://github.com/cre8/eudi-pcaf/issues/new/choose)),
which asks for exactly that. For anything beyond a small fix, open an issue before writing the code, so the approach
is agreed before the work is done. Issues and pull requests are in English.

## Setting up

Requires Node.js 22.12 or later, pnpm (the version in `package.json` via `corepack enable`), and Docker for the runs
against EUDIPLO.

```bash
pnpm install
```

```bash
pnpm playwright:install
```

```bash
pnpm test
```

`pnpm test` runs the unit tests, the self-validation of every fault and the reference run of every executable test
case in both flows (redirects and the DC API). It should pass on a fresh checkout; if it does not, that is an issue
worth opening. [running.md](running.md) explains the CLI and the other runs.

## How the repository fits together

- The **catalogues** ([rp-test-catalogue.md](rp-test-catalogue.md), [issuer-test-catalogue.md](issuer-test-catalogue.md))
  list the test objectives and trace them to the ARF and the specifications.
- The **definitions** (`packages/definitions`, `packages/issuer-definitions`) are the executable test cases and the
  source of truth: the FCAF test case pages are rendered from them.
- The **forge** (`packages/forge`) builds every artifact valid and applies exactly one named fault; the
  **validator** (`packages/validator`) proves that the valid artifact passes every check and the faulty one fails
  exactly the targeted check. A fault that the validator does not prove is not used against a system under test.
- The **controller** (`packages/controller`) runs the definitions through an **adapter** (`adapters/`) and writes the
  report; the **report viewer** (`packages/report-viewer`) writes `report.html` from it, a page with inline scripts
  that renders through DOM calls only (`test/no-html-sinks.test.ts` keeps it so) and is tested in Chromium.

[harness-design.md](harness-design.md) and [issuer-harness-design.md](issuer-harness-design.md) explain the design in
full; read the relevant section before changing a package.

## Changing a test case

1. Change the definition, not the rendered page. Where writing it shows that an objective cannot be executed as
   written, change its row in the catalogue in the same commit, with the reason.
2. A new fault goes into the forge with its self-validation in the validator. A negative test case needs a positive
   control that runs first in the same flow.
3. Every expected result rests on a requirement: name the specification and section in the references. A requirement
   of the EUDI profile only, not of the base specification, is said to be one.
4. Render the overlays and commit them with the change ([Rendering the test cases](#rendering-the-test-cases)).
5. Run the suite against the reference RP (`pnpm test`) and, where the change affects it, against EUDIPLO
   ([running.md](running.md#against-eudiplo)). A test case that newly fails against EUDIPLO needs either a correction
   or an entry in the adapter's `known-findings.yaml`.

## Findings against a product

When a test case fails against a real product, check first that the test is right: the requirement, the product's
version and source, and the evidence in the report. Report the finding to the product's maintainers with that
evidence before it is listed as a known finding here, and name their issue in the `reference` of the entry
([adapters/eudiplo/known-findings.yaml](adapters/eudiplo/known-findings.yaml) shows the format). A finding that could
be a security vulnerability goes to the product's security contact, not to a public issue, here or there. A
vulnerability in this project itself is reported as [SECURITY.md](SECURITY.md) says.

## Pull requests

- Branch from `main`; from a fork if you have no write access. One topic per pull request.
- Before opening it, run:

  ```bash
  pnpm types:check
  ```

  ```bash
  pnpm test
  ```

  ```bash
  pnpm fcaf:render --check
  ```

  CI runs these and the FCAF lint; a pull request is merged once CI passes and a maintainer has reviewed it. The
  [pull request template](.github/pull_request_template.md) has the checklist.
- Commit messages: a short subject in the imperative (`Give the EUDIPLO tenants keys:manage`), and a body that says
  why, with the issue, the specification clause or the upstream change it rests on. Every commit is signed off
  ([Licence](#licence)).
- Update the documents the change affects in the same pull request: the catalogue, the design documents, the README's
  counts, an adapter's README.
- Documents are written in plain, precise English: say what is tested and why, name the requirement, and avoid
  marketing words.

## Licence

The project is licensed under the [EUPL-1.2](LICENSE), and contributions are accepted under the same licence.

Every commit in a pull request carries a sign-off under the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO) 1.1: with it you certify that you wrote the
change, or otherwise have the right to submit it under the project's licence. The sign-off is a line at the end of the
commit message, with your real name and the email address of the commit:

```text
Signed-off-by: Jane Doe <jane@example.org>
```

`git commit -s` adds it. To sign off the commits of a branch you have already made:

```bash
git rebase --signoff main
```

Then push the branch again with `git push --force-with-lease`. The DCO check of CI
([.github/workflows/dco.yml](.github/workflows/dco.yml)) fails a pull request with a commit whose sign-off is missing
or names an email address other than the commit author's; merge commits and commits by GitHub bots are skipped.
`scripts/dco-check.sh` runs the same check locally against `origin/main`. A pull request is not merged until it
passes.

## Rendering the test cases

The test cases in `fcaf-overlay/docs/fcaf` are rendered from the definitions in `packages/definitions`, those in
`fcaf-overlay-issuer/docs/fcaf` from `packages/issuer-definitions`; the shared pages come from
`packages/fcaf-render/pages` and, for the four modified FCAF pages, from the base pages in
`packages/fcaf-render/upstream`. Edit those, never the overlays, then:

```bash
pnpm fcaf:render
```

```bash
pnpm fcaf:render --check
```

```bash
scripts/fcaf-lint.sh
```

`--check` fails when a committed overlay differs from what the definitions render; `pnpm test` checks the same.
`scripts/fcaf-lint.sh` fetches the FCAF repository at the pinned commits and runs its lint with
[fcaf-overlay/fcaf_lint-rp.patch](fcaf-overlay/fcaf_lint-rp.patch) and
[fcaf-overlay-issuer/fcaf_lint-issuer.patch](fcaf-overlay-issuer/fcaf_lint-issuer.patch) applied; any finding fails it,
except those of `FC100` for the issuer test cases, which it reports as warnings: 73 of them have no item of an
Implementing Regulation or of ETSI that states the interface or the object they check
([fcaf-overlay-issuer/README.md](fcaf-overlay-issuer/README.md#lint)). `FC105` to `FC108`, the checks on the regulation
behind a test case that the FCAF added in December 2026, are enforced for both suites. CI runs all three. A new test
case cites the Implementing Regulation with the article of its main part and the point of its annex, and an ETSI TS
119 472 item with its requirement identifier, repeated on the line of the regulation: take the item from
`packages/core/src/regulation.ts`, or add it there and to the table in section 0 of the catalogue, from the text of the
regulation.

The pinned FCAF commits are in `scripts/fcaf-upstream.sh`;
[packages/fcaf-render/upstream/README.md](packages/fcaf-render/upstream/README.md) says how to move to newer ones.

## The site

`scripts/site-build.sh` builds [eudi-pcaf.eudi-wallet.dev](https://eudi-pcaf.eudi-wallet.dev/) from both
overlays, the site-only pages in `website/` and the project documents that `scripts/site-project-pages.py` copies;
`SITE_SERVE=1` serves it locally. A new project document needs an entry there, in the navigation of
`website/mkdocs.yml` and in the path filter of `.github/workflows/pages.yml`. The overlays in `fcaf-overlay` and
`fcaf-overlay-issuer` stay a diff against the FCAF; the site-only pages are in `website/pcaf`.
