// The operator's page: one self-contained document that polls the adapter for the current step. Everything it shows is
// set as text, never as HTML. String.raw, so the script's own escapes reach the browser.
export const page = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Manual run</title>
<style>
:root { color-scheme: light dark; --line: light-dark(#d5d9e0, #3a4150); --soft: light-dark(#f4f6f9, #1d222c); --bg: light-dark(#fff, #14181f); --text: light-dark(#1a2130, #e6e9ef); --dim: light-dark(#566075, #a0a9ba); --accent: light-dark(#0b4fb3, #8ab8ff); --on-accent: light-dark(#fff, #0d1420); --bad: light-dark(#b3201f, #ff9a94); }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, sans-serif; }
header { display: flex; gap: 1rem; align-items: center; justify-content: space-between; padding: .75rem 1.25rem; border-bottom: 1px solid var(--line); }
header span { color: var(--dim); }
main { max-width: 52rem; margin: 0 auto; padding: 1.5rem 1.25rem 4rem; }
h1 { font-size: 1.5rem; line-height: 1.25; margin: 0 0 .5rem; }
h2 { font-size: 1.05rem; margin: 1.75rem 0 .25rem; }
p { margin: 0 0 .75rem; }
.dim { color: var(--dim); }
label, legend { font-weight: 600; }
fieldset { border: 0; padding: 0; margin: 1.25rem 0; min-width: 0; }
input[type=text], textarea, select { width: 100%; font: inherit; color: inherit; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: .5rem .6rem; }
textarea { min-height: 5rem; overflow-wrap: anywhere; }
button { font: inherit; font-weight: 600; border: 1px solid var(--line); border-radius: 6px; padding: .45rem .9rem; background: var(--soft); color: inherit; cursor: pointer; }
button.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
button:disabled { opacity: .5; cursor: default; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.actions { display: flex; flex-wrap: wrap; gap: .6rem; margin-top: 1.5rem; }
.choice { display: flex; gap: .6rem; align-items: baseline; font-weight: 400; padding: .3rem 0; }
.field { margin: .6rem 0 1rem; }
.field > div { display: flex; gap: .5rem; align-items: center; justify-content: space-between; margin-bottom: .3rem; }
.field span.buttons { display: flex; gap: .4rem; }
.field button { padding: .15rem .6rem; font-size: .875rem; }
pre { margin: 0; padding: .6rem .75rem; background: var(--soft); border: 1px solid var(--line); border-radius: 6px; font: .8125rem/1.45 ui-monospace, monospace; max-height: 11rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.row { display: grid; grid-template-columns: minmax(0, 5fr) minmax(0, 5fr) 7rem; gap: .5rem; margin: .4rem 0; align-items: center; }
.row .name { overflow-wrap: anywhere; font-weight: 400; }
.error { color: var(--bad); font-weight: 600; }
.error:empty { display: none; }
[hidden] { display: none !important; }
@media (max-width: 36rem) { .row { grid-template-columns: 1fr 7rem; } .row > :first-child { grid-column: 1 / -1; } }
</style>
</head>
<body>
<header><span id="run">Manual run</span><button id="stop" type="button">Stop run</button></header>
<main id="main" aria-live="polite"><p class="dim">Loading…</p></main>
<script>
const main = document.getElementById('main');
const stopButton = document.getElementById('stop');
let shown;
let ended = false;

function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props || {});
  node.append(...children.filter((c) => c !== undefined && c !== null));
  return node;
}

async function call(path, body) {
  const response = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

function copyField(field) {
  const copy = el('button', { type: 'button', textContent: 'Copy' });
  copy.setAttribute('aria-label', 'Copy ' + field.label);
  const pre = el('pre', { textContent: field.value, tabIndex: 0 });
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(field.value);
      copy.textContent = 'Copied';
      setTimeout(() => { copy.textContent = 'Copy'; }, 1500);
    } catch {
      getSelection().selectAllChildren(pre);
    }
  };
  let save;
  if (field.file) {
    save = el('button', { type: 'button', textContent: 'Save' });
    save.setAttribute('aria-label', 'Save ' + field.label);
    save.onclick = () => {
      const url = URL.createObjectURL(new Blob([field.value]));
      el('a', { href: url, download: field.file }).click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
  }
  return el('div', { className: 'field' }, el('div', {}, el('strong', { textContent: field.label }), el('span', { className: 'buttons' }, copy, save)), pre);
}

function input(id, label, props) {
  return el('div', { className: 'field' }, el('label', { htmlFor: id, textContent: label }), el('input', { type: 'text', id, autocomplete: 'off', ...props }));
}

const value = (id) => document.getElementById(id).value;

function where(testCase) {
  return testCase ? el('p', { className: 'dim', textContent: 'Test case ' + testCase.run + ' of ' + testCase.runs + ' · ' + testCase.id + ' · step ' + testCase.step }) : undefined;
}

// Each view returns its content and what "answer" collects.
const views = {
  'set-up': (prompt) => ({
    title: 'Configure your Relying Party',
    body: [
      el('p', { textContent: 'Enter these test values in the Relying Party. They are new for every run, so replace the ones of an earlier run.' }),
      ...prompt.sections.flatMap((s) => [el('h2', { textContent: s.title }), el('p', { textContent: s.text }), ...s.fields.map(copyField)]),
      el('h2', { textContent: 'For the report' }),
      input('product', 'Relying Party'),
      input('version', 'Version (optional)'),
    ],
    button: 'The Relying Party is configured',
    collect: () => ({ product: value('product'), version: value('version') }),
  }),
  start: (prompt) => ({
    title: 'Start a new presentation',
    body: [
      where(prompt.testCase),
      el('p', { textContent: 'In the Relying Party, start a presentation for this query. Paste the link that would open the wallet, soon after you start: it expires.' }),
      copyField({ label: prompt.query, value: JSON.stringify(prompt.dcql, null, 2) }),
      input('uri', 'Wallet link', { placeholder: 'openid4vp://?client_id=…&request_uri=…', spellcheck: false }),
    ],
    button: 'Present the credential',
    focus: 'uri',
    skip: true,
    collect: () => ({ uri: value('uri') }),
  }),
  result: (prompt) => {
    const rows = el('div');
    const addRow = (name, type) => {
      const label = name || 'additional attribute';
      const nameNode = name ? el('span', { className: 'name', textContent: name }) : el('input', { type: 'text', placeholder: 'Attribute name', ariaLabel: 'Attribute name' });
      const select = el('select', { ariaLabel: 'Type of ' + label }, ...['text', 'number', 'yes/no', 'json'].map((t) => el('option', { value: t, textContent: t })));
      select.value = type;
      rows.append(el('div', { className: 'row' }, nameNode, el('input', { type: 'text', ariaLabel: 'Value of ' + label, autocomplete: 'off', placeholder: 'Not shown' }), select));
    };
    prompt.attributes.forEach((a) => addRow(a.name, a.type));
    const add = el('button', { type: 'button', textContent: 'Add an attribute' });
    add.onclick = () => { addRow('', 'text'); rows.lastChild.firstChild.focus(); };
    const shownAnyway = el('input', { type: 'checkbox', id: 'shown-anyway' });
    const anyway = el('label', { className: 'choice', hidden: true }, shownAnyway, 'It showed attributes of the person anyway');
    const attributes = el('fieldset', { hidden: true }, el('legend', { textContent: 'Attributes it shows' }),
      el('p', { className: 'dim', textContent: 'Enter exactly what the Relying Party shows, and leave a row empty if it shows nothing. Write dates as 1990-12-31. A wrong value or type fails the test case.' }), rows, add);
    const flag = (id, label) => el('label', { className: 'choice' }, el('input', { type: 'checkbox', name: 'flag', value: id }), label);
    const flags = el('fieldset', { hidden: true }, el('legend', { textContent: 'Warnings it shows (if any)' }),
      flag('status-unknown', 'The revocation status could not be checked'), flag('trust-list-stale', 'The trust list is out of date'), flag('attribute-invalid', 'An attribute is invalid'));
    const outcome = () => document.querySelector('input[name=outcome]:checked')?.value;
    const update = () => {
      anyway.hidden = !outcome() || outcome() === 'success';
      attributes.hidden = !(outcome() === 'success' || (outcome() && shownAnyway.checked));
      flags.hidden = outcome() !== 'success';
    };
    shownAnyway.onchange = update;
    const choice = (id, label) => el('label', { className: 'choice' }, el('input', { type: 'radio', name: 'outcome', value: id, onchange: update }), label);
    return {
      title: prompt.again ? 'Check the same presentation again' : 'What did the Relying Party decide?',
      body: [
        where(prompt.testCase),
        el('p', { textContent: prompt.again
          ? 'The harness sent something more for the presentation you last answered for. Reload its result in the Relying Party and report what it shows now.'
          : 'The harness answered the request. Look at the result in the Relying Party and report what it shows, whether or not you expected it.' }),
        el('fieldset', {}, el('legend', { textContent: 'Result' }), choice('success', 'Accepted'), choice('failure', 'Rejected, or an error'), choice('pending', 'No decision: it is still waiting')),
        anyway, attributes, flags,
        input('note', 'Note for the report (optional)'),
      ],
      button: 'Save the result',
      skip: true,
      collect: () => ({
        outcome: outcome(),
        attributes: attributes.hidden ? [] : [...rows.children].map((r) => ({ name: r.children[0].value ?? r.children[0].textContent, value: r.children[1].value, type: r.children[2].value })),
        flags: flags.hidden ? [] : [...flags.querySelectorAll('input:checked')].map((i) => i.value),
        note: value('note'),
      }),
    };
  },
  'refresh-trust': () => ({
    title: 'Refresh the trust lists',
    body: [el('p', { textContent: 'The harness published a new version of a trust list. Make the Relying Party fetch its trust lists now, or wait until it has done so by itself, then continue.' })],
    button: 'The trust lists are refreshed',
    skip: true,
    collect: () => ({}),
  }),
};

function message(title, text) {
  main.replaceChildren(el('h1', { textContent: title }), el('p', { textContent: text }));
}

function render(state) {
  if (state.runId) document.getElementById('run').textContent = 'Manual run ' + state.runId;
  stopButton.hidden = state.status === 'finished' || state.status === 'stopped';
  const key = state.status + ':' + (state.promptId ?? '');
  if (key === shown) return;
  shown = key;
  if (state.status === 'finished') {
    ended = true;
    return message('The run is finished', 'The terminal shows the summary and where the report is. You can close this page.');
  }
  if (state.status === 'stopped') return message('Stopping the run', 'Test cases without an answer are reported as INCONCLUSIVE.');
  if (state.status === 'working') return message('One moment', 'The harness is working. The next step appears here.');
  const view = views[state.prompt.kind](state.prompt);
  const error = el('p', { className: 'error', role: 'alert' });
  const send = async (answer) => {
    buttons.forEach((b) => { b.disabled = true; });
    error.textContent = '';
    try {
      render(await call('/api/answer', { promptId: state.promptId, ...answer }));
    } catch (e) {
      error.textContent = e.message;
    }
    buttons.forEach((b) => { b.disabled = false; });
  };
  const buttons = [el('button', { type: 'submit', className: 'primary', textContent: view.button })];
  if (view.skip) buttons.push(el('button', { type: 'button', textContent: 'Skip this step', onclick: () => send({ skip: true }) }));
  const form = el('form', { noValidate: true }, el('h1', { textContent: view.title }), ...view.body.filter(Boolean), error, el('div', { className: 'actions' }, ...buttons));
  form.onsubmit = (event) => { event.preventDefault(); send(view.collect()); };
  main.replaceChildren(form);
  scrollTo(0, 0);
  if (view.focus) document.getElementById(view.focus).focus();
}

stopButton.onclick = async () => {
  if (confirm('Stop the run? The report is written with the answers so far.')) render(await call('/api/stop', {}));
};

async function poll() {
  try {
    render(await call('/api/state'));
  } catch {
    ended = true;
    stopButton.hidden = true;
    if (!shown?.startsWith('finished')) message('The run is no longer active', 'The terminal shows how it ended. You can close this page.');
  }
  if (!ended) setTimeout(poll, 500);
}
poll();
</script>
</body>
</html>
`;
