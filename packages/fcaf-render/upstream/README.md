# FCAF base pages

The pages of the FCAF content that the overlay modifies, unchanged, so the renderer can produce the modified copies
without a checkout of the FCAF repository:

| File | Source |
| --- | --- |
| `defaults.md`, `references.md`, `.nav.yml`, `suts/index.md` | `docs/fcaf/` of [eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment](https://github.com/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment), branch `submitted`, commit `570dcf93bf4d3d8b26d7f9216ca18550aa29c8d4` (2026-12-17) |

They are FCAF content, licensed under EUPL-1.2. CI checks that they equal the files at that commit
(`scripts/fcaf-lint.sh`).

To move the overlays to a newer FCAF commit:

1. Set `SUBMITTED` in `scripts/fcaf-upstream.sh` to the new commit of `submitted`, and `SITE` to the commit of the
   `site` branch whose lint tool and MkDocs shell go with it. CI and the site build read both from there.
2. Replace the four files here with those of the new commit, and update the commit in the table above and where the
   documents name it (`fcaf-overlay/README.md`, `fcaf-overlay-issuer/README.md`, `harness-design.md`, the sources of
   `rp-test-catalogue.md`).
3. Remove from `pages/references-rp.md` and `pages/references-issuer.md` every key the FCAF `references.md` now
   defines itself, and from `pages/defaults-*.md` every `default_*` item it now defines in `defaults.md`: the overlay
   appends its rows to the FCAF pages, and a key defined twice renders twice. The renderer fails on a reference key
   that is defined twice.
4. Render both overlays (`pnpm fcaf:render`) and run `scripts/fcaf-lint.sh`. If the lint patches
   (`fcaf-overlay/fcaf_lint-rp.patch`, `fcaf-overlay-issuer/fcaf_lint-issuer.patch`) no longer apply to the lint tool
   of the new `site` commit, rebase them. A check the lint tool has added is enforced unless it is named in `LINT_WARN`
   or `ISSUER_LINT_WARN` of `scripts/fcaf-lint.sh`.
5. Build the site once (`scripts/site-build.sh`): the site-only layer removes and rewrites FCAF pages by name.
