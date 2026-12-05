<!-- See CONTRIBUTING.md. One topic per pull request. -->

## What and why

<!-- What changes, and the issue, specification clause or upstream change it rests on. -->

Closes #

## Checklist

- [ ] Every commit is signed off under the DCO (`git commit -s`, see CONTRIBUTING.md)
- [ ] `pnpm types:check` and `pnpm test` pass
- [ ] Changed definitions are rendered and committed (`pnpm fcaf:render --check` passes)
- [ ] Every new or changed expected result names the requirement it rests on
- [ ] A new fault has its self-validation in the validator; a new negative test case has a positive control
- [ ] Where an objective changed, its catalogue row changed too, with the reason
- [ ] Run against EUDIPLO where the change affects it; new FAILs are corrected or listed in `known-findings.yaml`
- [ ] The documents the change affects are updated (catalogue, design documents, README counts, adapter README)
