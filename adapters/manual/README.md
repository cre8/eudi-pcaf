# Manual adapter

`RelyingPartyAdapter` for a Relying Party that a person operates. It needs no code and no API of the Relying Party: a
page on `127.0.0.1` says what to configure, takes the wallet link of each presentation you start, and asks what the
Relying Party decided. Use it for a first run, a demonstration, or a product without an API. For full runs and CI, write
an adapter ([adapter-guide.md](../../adapter-guide.md)).

## Run

```bash
pnpm eudi-pcaf run --adapter manual
```

Open the address it prints (`manual adapter: open http://127.0.0.1:… in a browser`). `MANUAL_PORT` sets a fixed port.

1. **Configure your Relying Party** with the trust list, the access certificate, the registration certificate and the
   DCQL queries the page shows. They are new for every run.
2. **Start a presentation** for the query the page names and paste the link that would open the wallet
   (`openid4vp://?client_id=…&request_uri=…`; behind a QR code, its content). Every step needs a new presentation. Paste
   the link soon: the transaction lifetime of your Relying Party (ICS RP.P.7) is running.
3. **Report the result**: accepted, rejected or undecided, and the attributes shown. The page does not say what is
   expected. Each attribute has a type, since the harness also compares the type of a value.

**Skip this step** makes the step INCONCLUSIVE. **Stop run** ends the run and still writes the report; test cases that
were not completed are INCONCLUSIVE. Ctrl+C ends it without a report.

If the Relying Party runs elsewhere, for example in a container, name the host under which it reaches the harness with
`--harness-host`. It must be able to fetch the trust and status lists from this machine.

## What it runs

Without `--only` it runs 13 test cases: the positive control for a PID in each format, and one or two presentations each
for an expired credential, an invalid issuer signature, a revoked PID, an issuer that is not a PID Provider, a wrong
nonce, a stale KB-JWT and an invalid KB-JWT signature. `--only` selects others, and `--only '*'` all of them, which is
not practical by hand.

[`ics.yaml`](ics.yaml) is a cautious start: PIDs in both formats, checked for revocation. Copy it, declare what your
Relying Party does, and pass the copy with `--ics`.

## Limits

- Presentations via redirects only: keep RP.P.2 (DC API) and RP.P.9 (front end that redeems the response code) at No.
- The results are what the person entered. The report records this (`operation: manual, results entered by a person`),
  and each `rp-result.json` holds the entry with its time and note.
- One step at a time: `--concurrency` must be 1.
- The page shows the private key of the test access certificate. The page is served on `127.0.0.1` only.
- The issuer suite has no manual adapter.
