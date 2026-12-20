# Reading a run: the report viewer

Every run of the harness, of the Relying Party suite or of the issuer suite, writes `report.html` next to its `report.json`. The page is a viewer of the run for triage. It lists the results, shows for each one the step that failed with the fault it injected, and decodes the artifacts of every step.

It needs no server and no installation: open the file in a browser. The CLI prints its path after the report's:

```text
report: reports/r20261220T022836-989f4d/report.json
viewer: reports/r20261220T022836-989f4d/report.html
```

The data of each result is in the folder `report-data-<gen>` next to the page. Keep the two together. A `report.html` copied on its own shows the list of results, but no result. In CI, download the run's artifact, unpack it and open the page from there; the [GitHub Action](running.md#github-action) names it in its output `report-html`.

## The results

![The list of results of an issuer run against EUDIPLO: eight FAILs listed as known findings, then the test cases that passed](images/viewer-results.png)

The header names the run, the adapter, the version of the system under test as its adapter reports it, and when the run started and ended; in CI it links the CI run. **Run** shows the ICS the run used, the test environment and the versions of the harness's libraries.

The list shows one row per test case, with a chip for each presentation flow (Relying Party suite) or variant (issuer suite) it ran in. The new FAILs come first, then the known findings, INCONCLUSIVE and REVIEW. A problem row shows its failing step, the expected result, the fault and the reason; a known finding shows the finding it is listed as.

| Control | What it does |
| --- | --- |
| Verdict chips (new FAIL, known finding, INCONCLUSIVE, REVIEW, PASS, NOT APPLICABLE) | Show only the verdicts that are pressed. The numbers count the results of each verdict |
| Problems, All | Show the results that need attention (new FAILs, known findings, INCONCLUSIVE and REVIEW), or every result |
| Filter | Words that must all occur in the test case, flow or variant, reason, fault, check or known finding. <kbd>/</kbd> jumps to it |
| flow or variant | One flow or variant only |
| known | New and known findings, new only, or known findings only |

<kbd>j</kbd> and <kbd>k</kbd> move through the rows and <kbd>Enter</kbd> opens one. The filters are part of the page's address, so a link to a filtered list can be shared with someone who has the same run.

For the Relying Party suite, **Test book** lists the test book items (`RP_TB_*`): inspections a person carries out, with their method. They are reported as REVIEW and never fail a run.

## A result

![A FAIL of the issuer suite: the failing step with its expected and observed result, the fault, the steps and the artifacts of the step](images/viewer-result.png)

A result opens with its verdict, the flow or variant, how long it took, and the known finding it is listed as, if any. It links:

- the test case on this site (the current text, which may be newer than the run),
- its positive control and that control's verdict,
- its other flows or variants.

The box below names the **failing step**:

- its expected result, as code and text,
- what the harness observed,
- the fault the step injected, with the FCAF text that describes it.

The **Steps** list shows every step with its verdict, expected result and fault. A step opens to show its scenario text, the reason for its verdict, the checks of the reference validator, and, in the issuer suite, every HTTP exchange with the Provider (method, URL, status, headers and bodies).

**Copy link** copies the address of the result. **Copy for issue** puts the essentials on the clipboard in Markdown, ready for a bug report: the test case with its flow or variant and verdict, the failing step's expected and observed result, the fault, the failing checks, the known finding, the link to the test case and the version of the system under test.

## Artifacts

![A credential the Provider issued, decoded as SD-JWT VC: header, validity relative to the run, status reference and the claims with the disclosures in place](images/viewer-artifact.png)

**Artifacts of step** lists the files the step produced:

- Relying Party suite: the credential and the Status List Token as served (and before their fault), the request, the presentation, the response form or DC API `data`, the network log of the page, and the Relying Party's verification result.
- Issuer suite: the credentials the Provider issued, the offer, and the exchanges of the issuance.

A file opens decoded where the viewer knows its format: JWT, SD-JWT with its disclosures, CBOR and mdoc, Status List Tokens. Times are shown relative to the run. **Raw** shows the file as stored. **Copy decoded JSON** and **Download** take it elsewhere.

Where the positive control has the same file, **Compare with** puts the two side by side. The difference is usually the fault.

Files larger than 64 KiB are not embedded in the page; it shows their first 16 KiB. **Read whole file** reads the rest, from the file you pick in the run folder. Nothing is uploaded: the browser reads the file locally. When the run folder is served over HTTP (for example `npx serve reports/<run>`), the page loads such files directly.

## Good to know

- The page holds the artifacts of the run, test keys among them, so it is as sensitive as the run folder. Share it as you would share the folder.
- For a run made before the viewer existed, or to write the page again:

  ```bash
  pnpm eudi-pcaf viewer reports/<run>
  ```

  It reads `report.json` and writes `report.html` and its folder; it takes several run folders.
- The verdicts are explained in [Testing your own RP or issuer](adapter-guide.md#reading-the-report); [Running the harness](running.md#the-report) has the files of a run.
