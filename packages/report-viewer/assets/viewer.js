// report.html viewer. Classic script, one IIFE. Reads the inline index (#pcaf-index), loads one shard per result
// on demand (report-data-<gen>/<i>.js, which calls window.pcafShard) and renders with DOM calls only: no HTML
// strings are ever parsed. Values from the SUT are shown as text; the only hrefs are the ones isAllowedHref accepts.
(() => {
  'use strict';

  const D = globalThis.PcafDecode;
  const INDEX = readIndex();
  const RUN = INDEX.run || {};
  const SUITE = INDEX.suite === 'issuer' ? 'issuer' : 'rp';
  const GROUP_LABEL = SUITE === 'issuer' ? 'variant' : 'flow';
  const ARTIFACT_RE = /^artifacts\/[A-Za-z0-9._+\-/]+$/;
  const SHARD_CACHE_SIZE = 16;
  const VERDICT_ORDER = ['FAIL', 'KNOWN', 'INCONCLUSIVE', 'REVIEW', 'PASS', 'NOT APPLICABLE'];
  const PROBLEMS = ['FAIL', 'INCONCLUSIVE', 'REVIEW'];
  const CATEGORY_LABEL = {
    FAIL: 'new FAIL',
    KNOWN: 'known finding',
    INCONCLUSIVE: 'INCONCLUSIVE',
    REVIEW: 'REVIEW',
    PASS: 'PASS',
    'NOT APPLICABLE': 'NOT APPLICABLE',
  };
  // Step fields shown first (in this order) in the step's field list; the step header covers the rest of the
  // well-known ones, and artifacts are shown in the artifact panel.
  const HEADER_FIELDS = new Set(['step', 'action', 'verdict', 'expected', 'fault', 'reason', 'text', 'artifacts']);
  const KNOWN_FIELDS = [
    'expectedResult', 'rpResponse', 'rpResult', 'requestChecks', 'statusLog', 'trustLog', 'wallet', 'dcApi',
    'transactionId', 'error', 'token', 'credentials', 'exchanges', 'offer', 'subject', 'walletUnit',
  ];

  const results = Array.isArray(INDEX.results) ? INDEX.results : [];
  const app = document.getElementById('app');

  // ---------------------------------------------------------------------------------------------------------
  // Index and small helpers

  function readIndex() {
    const el = document.getElementById('pcaf-index');
    try {
      const value = JSON.parse(el ? el.textContent : '{}');
      return value && typeof value === 'object' ? value : {};
    } catch (e) {
      return { error: 'the embedded index is not valid JSON: ' + e.message };
    }
  }

  // Creates an element. attrs: class, text, title, href (checked), any other attribute via setAttribute, and
  // on<event> functions. Children: nodes, strings (as text), arrays, null/undefined/false (skipped).
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [name, value] of Object.entries(attrs)) {
        if (value === undefined || value === null || value === false) continue;
        if (name === 'class') el.className = value;
        else if (name === 'text') el.textContent = String(value);
        else if (name === 'href') {
          if (isAllowedHref(value)) el.setAttribute('href', value);
        } else if (name.startsWith('on') && typeof value === 'function') el.addEventListener(name.slice(2), value);
        else el.setAttribute(name, value === true ? '' : String(value));
      }
    }
    append(el, children);
    return el;
  }

  // Appends children (same forms as for h) to el.
  function append(el, ...children) {
    for (const child of children) {
      if (child === undefined || child === null || child === false) continue;
      if (Array.isArray(child)) append(el, ...child);
      else if (child instanceof Node) el.appendChild(child);
      else el.appendChild(document.createTextNode(String(child)));
    }
    return el;
  }

  function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
    return el;
  }

  function isArtifactPath(path) {
    return typeof path === 'string' && ARTIFACT_RE.test(path) && !path.split('/').includes('..');
  }

  // The only hrefs this page ever sets.
  function isAllowedHref(href) {
    if (typeof href !== 'string') return false;
    if (href.startsWith('#')) return true;
    if (href.startsWith('blob:')) return true;
    if (typeof INDEX.site === 'string' && INDEX.site.startsWith('https://') && href.startsWith(INDEX.site)) return true;
    if (href.startsWith('https://github.com/')) return true;
    if (INDEX.ci && typeof INDEX.ci.url === 'string' && INDEX.ci.url.startsWith('https://') && href === INDEX.ci.url) {
      return true;
    }
    return isArtifactPath(href);
  }

  // A link when the href is allowed, plain text otherwise.
  function link(href, text, attrs) {
    if (!isAllowedHref(href)) return h('span', attrs, text);
    return h('a', Object.assign({}, attrs, { href }), text);
  }

  function category(r) {
    if (r.verdict === 'FAIL') return r.knownFinding ? 'KNOWN' : 'FAIL';
    return r.verdict;
  }

  function verdictClass(cat) {
    switch (cat) {
      case 'PASS': return 'v-pass';
      case 'FAIL': return 'v-fail';
      case 'KNOWN': return 'v-known';
      case 'INCONCLUSIVE': return 'v-inconclusive';
      case 'REVIEW': return 'v-review';
      default: return 'v-na';
    }
  }

  function chip(cat, text, href, title) {
    const attrs = { class: 'chip ' + verdictClass(cat), title };
    return href ? link(href, text, attrs) : h('span', attrs, text);
  }

  function verdictChip(verdict, knownFinding) {
    const cat = verdict === 'FAIL' && knownFinding ? 'KNOWN' : verdict;
    return chip(cat, cat === 'KNOWN' ? 'FAIL (known finding)' : String(verdict));
  }

  // Row class for ordering the landing list (lower is more urgent).
  function rank(r) {
    switch (r.verdict) {
      case 'FAIL': return r.knownFinding ? 5 : 1;
      case 'INCONCLUSIVE': return !r.control || r.control.verdict === 'PASS' ? 2 : 3;
      case 'REVIEW': return 4;
      case 'PASS': return 6;
      case 'NOT APPLICABLE': return 7;
      default: return 2;
    }
  }

  function tcHash(testCase, group, step, file) {
    let hash = '#/tc/' + encodeURIComponent(testCase) + '/' + encodeURIComponent(group || '');
    if (step !== undefined && step !== null) {
      hash += '/' + encodeURIComponent(String(step));
      if (file) hash += '/' + encodeURIComponent(file);
    }
    return hash;
  }

  function findRecord(testCase, group) {
    return results.find((r) => r.testCase === testCase && (r.group || '') === (group || ''));
  }

  function fileName(path) {
    const i = path.lastIndexOf('/');
    return i < 0 ? path : path.slice(i + 1);
  }

  // File name without the `<n>-` and `alongside-<n>.` prefixes, used to match files by role.
  function baseName(name) {
    return name.replace(/^\d+-/, '').replace(/^alongside-\d+\./, '');
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || !isFinite(n)) return '';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KiB';
    return (n / 1024 / 1024).toFixed(1) + ' MiB';
  }

  function formatDuration(ms) {
    if (typeof ms !== 'number' || !isFinite(ms)) return '';
    if (ms < 1000) return ms + ' ms';
    const s = ms / 1000;
    if (s < 60) return s.toFixed(1) + ' s';
    const m = Math.floor(s / 60);
    if (m < 60) return m + ' min ' + Math.round(s - m * 60) + ' s';
    return Math.floor(m / 60) + ' h ' + (m % 60) + ' min';
  }

  function faultIds(fault) {
    return typeof fault === 'string' && fault ? fault.split(', ').filter(Boolean) : [];
  }

  // The first step that is a problem: FAIL, INCONCLUSIVE or REVIEW. A NOT APPLICABLE step (skipped) is not one.
  function firstProblemStep(steps) {
    return (steps || []).find((s) => s && (s.verdict === 'FAIL' || s.verdict === 'INCONCLUSIVE' || s.verdict === 'REVIEW')) || null;
  }

  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  function scalarText(v) {
    if (v === null || v === undefined) return '';
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }

  let toastTimer = 0;
  function toast(text) {
    let el = document.querySelector('.toast');
    if (!el) {
      el = h('div', { class: 'toast', role: 'status' });
      document.body.appendChild(el);
    }
    el.textContent = text;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.remove(), 2000);
  }

  async function copyText(text, what) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        toast(what + ' copied');
        return;
      }
    } catch (e) {
      // Fall back to a selected textarea below.
    }
    const area = h('textarea', { 'aria-hidden': 'true', style: 'position:fixed;left:-9999px;top:0' });
    area.value = text;
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (e) {
      ok = false;
    }
    area.remove();
    toast(ok ? what + ' copied' : 'copying is blocked in this browser');
  }

  function bytesFromText(text) {
    return new TextEncoder().encode(text);
  }

  function checkBytes(value, what) {
    if (!(value instanceof Uint8Array)) {
      const message = value && value.error ? value.error : 'not decodable';
      throw new Error(what + ': ' + message);
    }
    return value;
  }

  // ---------------------------------------------------------------------------------------------------------
  // Shards

  const shardCache = new Map(); // i -> Promise<shard>, in LRU order (oldest first)
  const shardPending = new Map(); // i -> { resolve, reject }

  // Called by each shard script: pcafShard(<i>, "<gen>", "<base64 of gzip(JSON)>").
  window.pcafShard = (i, gen, b64) => {
    const waiting = shardPending.get(i);
    if (!waiting) return;
    shardPending.delete(i);
    decodeShard(i, gen, b64).then(waiting.resolve, waiting.reject);
  };

  async function decodeShard(i, gen, b64) {
    if (gen !== INDEX.gen) throw new Error('shard ' + i + ' belongs to another generation of this report (' + gen + ')');
    const zipped = checkBytes(D.base64ToBytes(String(b64)), 'shard ' + i);
    const bytes = checkBytes(await D.gunzip(zipped), 'shard ' + i);
    const text = D.utf8(bytes);
    if (text === null) throw new Error('shard ' + i + ' is not valid UTF-8');
    const shard = JSON.parse(text);
    if (!shard || shard.gen !== INDEX.gen || shard.i !== i) throw new Error('shard ' + i + ' does not match the index');
    return shard;
  }

  function loadShard(i) {
    const cached = shardCache.get(i);
    if (cached) {
      shardCache.delete(i);
      shardCache.set(i, cached);
      return cached;
    }
    const src = INDEX.shardDir + '/' + i + '.js';
    const promise = new Promise((resolve, reject) => {
      shardPending.set(i, { resolve, reject });
      const script = document.createElement('script');
      script.async = true;
      script.addEventListener('load', () => {
        script.remove();
        if (shardPending.get(i)) {
          shardPending.delete(i);
          reject(new Error(src + ' did not contain the expected data'));
        }
      });
      script.addEventListener('error', () => {
        script.remove();
        shardPending.delete(i);
        reject(new Error(src + ' could not be loaded: keep the ' + INDEX.shardDir + ' folder next to report.html'));
      });
      script.src = src;
      document.head.appendChild(script);
    });
    promise.catch(() => shardCache.delete(i));
    shardCache.set(i, promise);
    while (shardCache.size > SHARD_CACHE_SIZE) shardCache.delete(shardCache.keys().next().value);
    return promise;
  }

  // ---------------------------------------------------------------------------------------------------------
  // Tree rendering (JSON values plus the $type markers of PcafDecode and the shard writer)

  const LAZY_OPEN_DEPTH = 1;

  function renderTree(value, options) {
    const opts = Object.assign({ openDepth: LAZY_OPEN_DEPTH }, options);
    return h('div', { class: 'tree' }, treeNode(null, value, 0, opts));
  }

  // The entries of a plain object or array as top-level tree nodes (the field summary already names the value).
  function treeChildren(value) {
    const opts = { openDepth: 0 };
    if (Array.isArray(value)) return h('div', { class: 'tree' }, value.map((v, i) => treeNode(i, v, 0, opts)));
    if (isPlainObject(value) && typeof value.$type !== 'string') {
      return h('div', { class: 'tree' }, Object.keys(value).map((k) => treeNode(k, value[k], 0, opts)));
    }
    return renderTree(value);
  }

  function keyNode(key) {
    if (key === null) return null;
    return [h('span', { class: 'key', text: typeof key === 'string' ? key : scalarText(key) }), ': '];
  }

  function scalarNode(v) {
    if (v === null) return h('span', { class: 'lit', text: 'null' });
    if (typeof v === 'boolean') return h('span', { class: 'lit', text: String(v) });
    if (typeof v === 'number') return h('span', { class: 'num', text: String(v) });
    if (typeof v === 'string') return h('span', { class: 'str', text: JSON.stringify(v) });
    return h('span', { class: 'mark', text: String(v) });
  }

  // A collapsible node whose children are built on first open, so large trees stay cheap.
  function lazyNode(key, label, build, open) {
    const kids = h('div', { class: 'kids' });
    let built = false;
    const fill = () => {
      if (built) return;
      built = true;
      append(kids, build());
    };
    const details = h('details', { class: 'ent' }, h('summary', null, keyNode(key), label), kids);
    details.addEventListener('toggle', () => {
      if (details.open) fill();
    });
    if (open) {
      details.open = true;
      fill();
    }
    return details;
  }

  function leaf(key, ...content) {
    return h('div', { class: 'ent' }, keyNode(key), content);
  }

  function treeNode(key, v, depth, opts) {
    if (v === null || typeof v !== 'object') {
      if (typeof v === 'string') return stringLeaf(key, v, opts);
      return leaf(key, scalarNode(v));
    }
    if (Array.isArray(v)) {
      if (v.length === 0) return leaf(key, h('span', { class: 'mark', text: '[]' }));
      if (isCheckList(v)) {
        return lazyNode(key, h('span', { class: 'mark', text: 'checks (' + v.length + ')' }),
          () => [checkTable(v)], depth < opts.openDepth || v.some((c) => c.status === 'fail'));
      }
      return lazyNode(key, h('span', { class: 'mark', text: '[' + v.length + ']' }),
        () => v.map((item, i) => treeNode(i, item, depth + 1, opts)), depth < opts.openDepth);
    }
    if (typeof v.$type === 'string') {
      const marker = markerNode(key, v, depth, opts);
      if (marker) return marker;
    }
    const keys = Object.keys(v);
    if (keys.length === 0) return leaf(key, h('span', { class: 'mark', text: '{}' }));
    return lazyNode(key, h('span', { class: 'mark', text: '{' + keys.length + '}' }),
      () => keys.map((k) => treeNode(k, v[k], depth + 1, opts)), depth < opts.openDepth);
  }

  function stringLeaf(key, s, opts) {
    const node = leaf(key, scalarNode(s));
    if (opts.noJwt) return node;
    if (D.looksLikeSdJwt(s) || D.looksLikeJws(s)) {
      let shown = null;
      const button = h('button', { class: 'jwt-toggle', type: 'button', 'aria-pressed': 'false' }, 'decode');
      button.addEventListener('click', () => {
        if (shown) {
          shown.remove();
          shown = null;
          button.setAttribute('aria-pressed', 'false');
          return;
        }
        shown = h('div', { class: 'kids' }, h('span', { class: 'mark', text: 'decoding…' }));
        node.appendChild(shown);
        button.setAttribute('aria-pressed', 'true');
        const target = shown;
        decodeTokenString(s).then((decoded) => {
          clear(target);
          append(target, treeNode(null, decoded, 0, { openDepth: 2, noJwt: true }));
        });
      });
      node.appendChild(button);
    }
    return node;
  }

  async function decodeTokenString(s) {
    try {
      if (D.looksLikeSdJwt(s)) return await D.decodeSdJwt(s);
      return D.decodeJws(s);
    } catch (e) {
      return { $type: 'error', message: String(e && e.message ? e.message : e), offset: 0 };
    }
  }

  function markerNode(key, v, depth, opts) {
    switch (v.$type) {
      case 'bytes':
        return leaf(key, h('span', { class: 'mark', text: 'bytes(' + v.length + ') ' }),
          h('span', { class: 'num', text: String(v.hex || '') + (v.length * 2 > String(v.hex || '').length ? '…' : '') }));
      case 'tag':
        return lazyNode(key, h('span', { class: 'mark', text: 'tag ' + v.tag }),
          () => [treeNode(null, v.value, depth + 1, opts)], true);
      case 'embedded':
        return lazyNode(key, h('span', { class: 'mark', text: 'embedded CBOR (tag 24)' }),
          () => [treeNode(null, v.value, depth + 1, opts)], depth < opts.openDepth + 1);
      case 'map': {
        const entries = Array.isArray(v.entries) ? v.entries : [];
        const dups = new Set(Array.isArray(v.duplicates) ? v.duplicates : []);
        const label = 'map {' + entries.length + '}' + (dups.size ? ', duplicate keys' : '');
        return lazyNode(key, h('span', { class: dups.size ? 'mark err' : 'mark', text: label }), () => entries.map((entry, i) => {
          const [k, value] = Array.isArray(entry) ? entry : [entry, undefined];
          const keyLabel = k !== null && typeof k === 'object' ? keyText(k) : k;
          const node = treeNode(keyLabel, value, depth + 1, opts);
          if (dups.has(i)) node.classList.add('dup');
          return node;
        }), depth < opts.openDepth || dups.size > 0);
      }
      case 'simple':
        return leaf(key, h('span', { class: 'lit', text: 'simple(' + v.value + ')' }));
      case 'undefined':
        return leaf(key, h('span', { class: 'lit', text: 'undefined' }));
      case 'bigint':
        return leaf(key, h('span', { class: 'num', text: String(v.value) + 'n' }));
      case 'float':
        return leaf(key, h('span', { class: 'num', text: String(v.value) }));
      case 'error':
        return leaf(key, h('span', { class: 'err', text: 'error: ' + v.message + (v.offset !== undefined ? ' (byte ' + v.offset + ')' : '') }),
          v.partial !== undefined ? treeNode('partial', v.partial, depth + 1, opts) : null);
      case 'truncated':
        return lazyNode(key, h('span', { class: 'mark', text: 'string of ' + v.length + ' characters, cut in the report; first ' + String(v.head || '').length + ':' }),
          () => [h('pre', { class: 'str', text: String(v.head || '') })], false);
      default:
        return null;
    }
  }

  function keyText(k) {
    if (k && k.$type === 'bytes') return 'bytes(' + k.length + ') ' + k.hex;
    if (k && k.$type === 'tag') return 'tag ' + k.tag;
    return JSON.stringify(k);
  }

  function isCheckList(v) {
    return v.length > 0 && v.every((c) => isPlainObject(c) && typeof c.check === 'string' && typeof c.status === 'string');
  }

  function checkTable(list) {
    const rows = list.slice().sort((a, b) => (a.status === 'fail' ? 0 : 1) - (b.status === 'fail' ? 0 : 1));
    return h('table', { class: 'kv full' },
      h('thead', null, h('tr', null, h('th', null, 'check'), h('th', null, 'status'), h('th', null, 'detail'))),
      h('tbody', null, rows.map((c) => h('tr', { class: c.status === 'fail' ? 'fail' : null },
        h('td', { class: 'mono', text: c.check }),
        h('td', { text: c.status }),
        h('td', null, c.detail === undefined ? '' : typeof c.detail === 'string' ? c.detail : renderTree(c.detail))))));
  }

  function kvTable(rows) {
    return h('table', { class: 'kv' }, h('tbody', null, rows.map(([k, v]) => h('tr', null,
      h('th', { text: k }),
      h('td', null, v instanceof Node ? v : scalarText(v))))));
  }

  // ---------------------------------------------------------------------------------------------------------
  // Header and routing

  function header(active) {
    const meta = [];
    meta.push(h('span', null, SUITE === 'issuer' ? 'PID or Attestation Provider' : 'Relying Party'));
    if (RUN.adapter) meta.push(h('span', null, 'adapter ', h('b', { text: RUN.adapter })));
    const sut = SUITE === 'issuer' ? RUN.provider : RUN.rp;
    if (isPlainObject(sut)) {
      for (const [k, v] of Object.entries(sut)) {
        if (v === null || typeof v === 'object') continue;
        meta.push(h('span', null, k + ' ', h('b', { text: String(v) })));
      }
    }
    if (RUN.startedAt) {
      const span = RUN.startedAt + (RUN.finishedAt ? ' – ' + RUN.finishedAt : '');
      const ms = Date.parse(RUN.finishedAt) - Date.parse(RUN.startedAt);
      meta.push(h('span', null, span, isFinite(ms) ? ' (' + formatDuration(ms) + ')' : ''));
    }
    if (INDEX.ci && INDEX.ci.url) meta.push(link(INDEX.ci.url, 'CI run'));
    const nav = h('nav', { 'aria-label': 'Pages' },
      h('a', { href: '#/', 'aria-current': active === 'results' ? 'page' : null }, 'Results'),
      h('a', { href: '#/run', 'aria-current': active === 'run' ? 'page' : null }, 'Run'),
      hasTestBook() ? h('a', { href: '#/book', 'aria-current': active === 'book' ? 'page' : null }, 'Test book') : null);
    return [
      h('header', { class: 'top' },
        h('div', { class: 'top-line' }, h('h1', { text: 'PCAF report ' + (RUN.id || '') }), nav),
        h('div', { class: 'meta' }, meta)),
      RUN.error ? h('div', { class: 'banner', role: 'alert', text: 'Run error: ' + scalarText(RUN.error) }) : null,
      INDEX.error ? h('div', { class: 'banner', role: 'alert', text: INDEX.error }) : null,
    ];
  }

  function hasTestBook() {
    return SUITE === 'rp' && Array.isArray(INDEX.testBook) && INDEX.testBook.length > 0;
  }

  function parseRoute() {
    const raw = location.hash.replace(/^#/, '');
    const q = raw.indexOf('?');
    const path = q < 0 ? raw : raw.slice(0, q);
    const query = new URLSearchParams(q < 0 ? '' : raw.slice(q + 1));
    const parts = path.split('/').slice(1).map((p) => {
      try {
        return decodeURIComponent(p);
      } catch (e) {
        return p;
      }
    });
    if (parts[0] === 'tc' && parts.length >= 3) {
      const step = parts[3] !== undefined && parts[3] !== '' ? Number(parts[3]) : null;
      return {
        page: 'tc', testCase: parts[1], group: parts[2],
        step: Number.isInteger(step) ? step : null, file: parts[4] || null,
      };
    }
    if (parts[0] === 'run') return { page: 'run' };
    if (parts[0] === 'book') return { page: 'book' };
    return { page: 'landing', query };
  }

  let current = null; // { page, key, update(route) }

  function route() {
    const r = parseRoute();
    if (r.page === 'tc' && current && current.page === 'tc' && current.key === r.testCase + '\u0000' + r.group) {
      current.update(r);
      return;
    }
    if (current && current.dispose) current.dispose();
    document.title = 'PCAF report ' + (RUN.id || '');
    clear(app);
    if (r.page === 'tc') current = resultPage(r);
    else if (r.page === 'run') current = runPage();
    else if (r.page === 'book' && hasTestBook()) current = bookPage();
    else current = landingPage(r.query || new URLSearchParams());
    window.scrollTo(0, 0);
  }

  // ---------------------------------------------------------------------------------------------------------
  // Landing (triage)

  function counts() {
    const c = {};
    for (const key of VERDICT_ORDER) c[key] = 0;
    for (const r of results) c[category(r)] = (c[category(r)] || 0) + 1;
    return c;
  }

  function haystack(r) {
    if (r.$hay) return r.$hay;
    const parts = [r.testCase, r.group, r.reason, r.knownFinding];
    for (const s of r.steps || []) {
      parts.push(s.fault, s.reason);
      if (Array.isArray(s.failingChecks)) parts.push(...s.failingChecks);
    }
    const hay = parts.filter((p) => typeof p === 'string').join('\n').toLowerCase();
    Object.defineProperty(r, '$hay', { value: hay });
    return hay;
  }

  // Test cases in report order, each with its records.
  const rowsByTestCase = (() => {
    const map = new Map();
    for (const r of results) {
      let row = map.get(r.testCase);
      if (!row) {
        row = { testCase: r.testCase, records: [], order: map.size };
        map.set(r.testCase, row);
      }
      row.records.push(r);
    }
    for (const row of map.values()) row.rank = Math.min(...row.records.map(rank));
    return [...map.values()].sort((a, b) => a.rank - b.rank || a.order - b.order);
  })();

  const groups = [...new Set(results.map((r) => r.group).filter((g) => typeof g === 'string' && g))];

  function landingPage(query) {
    const c = counts();
    const hasProblems = PROBLEMS.some((k) => c[k] > 0);
    const state = {
      v: query.has('v') ? new Set(query.get('v').split(',').filter((v) => VERDICT_ORDER.includes(v))) :
        new Set(hasProblems ? PROBLEMS : []),
      k: ['new', 'known'].includes(query.get('k')) ? query.get('k') : 'all',
      g: query.get('g') || '',
      q: query.get('q') || '',
    };
    let selected = -1;

    // Known findings are the KNOWN category; "known findings only" under a verdict filter without it would show
    // nothing, so it brings that category in.
    function showKnown() {
      if (state.k !== 'known' || state.v.size === 0 || state.v.has('KNOWN')) return;
      state.v.add('KNOWN');
      if (state.v.size === VERDICT_ORDER.length) state.v.clear();
    }
    showKnown();

    const toggles = VERDICT_ORDER.map((cat) => {
      const button = h('button', { type: 'button', class: 'toggle chip ' + verdictClass(cat), 'data-cat': cat },
        CATEGORY_LABEL[cat], h('span', { class: 'count', text: String(c[cat] || 0) }));
      button.addEventListener('click', () => {
        if (state.v.size === 0) {
          // "All" is shown as every toggle pressed; the first click narrows to that one verdict.
          state.v = new Set([cat]);
        } else if (state.v.has(cat)) {
          state.v.delete(cat);
        } else {
          state.v.add(cat);
        }
        if (state.v.size === VERDICT_ORDER.length) state.v.clear();
        update();
      });
      return button;
    });
    const problemsButton = h('button', { type: 'button', class: 'preset' }, 'Problems');
    problemsButton.addEventListener('click', () => {
      state.v = new Set(PROBLEMS);
      update();
    });
    const allButton = h('button', { type: 'button', class: 'preset' }, 'All');
    allButton.addEventListener('click', () => {
      state.v.clear();
      state.k = 'all';
      knownSelect.value = 'all';
      update();
    });

    const search = h('input', {
      type: 'search', placeholder: 'Filter: test case, ' + GROUP_LABEL + ', reason, fault, check, known finding  ( / )',
      'aria-label': 'Filter text',
    });
    search.value = state.q;
    let searchTimer = 0;
    search.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.q = search.value;
        update();
      }, 120);
    });

    const groupSelect = h('select', { 'aria-label': GROUP_LABEL },
      h('option', { value: '' }, 'all ' + GROUP_LABEL + 's'),
      groups.map((g) => h('option', { value: g }, g)));
    groupSelect.value = groups.includes(state.g) ? state.g : '';
    groupSelect.addEventListener('change', () => {
      state.g = groupSelect.value;
      update();
    });

    const knownSelect = h('select', { 'aria-label': 'Known findings' },
      h('option', { value: 'all' }, 'new and known'),
      h('option', { value: 'new' }, 'new only'),
      h('option', { value: 'known' }, 'known findings only'));
    knownSelect.value = state.k;
    knownSelect.addEventListener('change', () => {
      state.k = knownSelect.value;
      showKnown();
      update();
    });

    const shown = h('span', { class: 'shown' });
    const list = h('div', { class: 'rows', role: 'list' });
    const book = h('div');

    append(app, header('results'), h('main', null,
      h('div', { class: 'vbar', role: 'group', 'aria-label': 'Verdict filter' }, toggles, h('span', { class: 'sep' }),
        problemsButton, allButton),
      h('div', { class: 'filters' }, search,
        groups.length > 1 ? h('label', null, GROUP_LABEL, groupSelect) : null,
        h('label', null, 'known', knownSelect), shown),
      list, book));

    function matches(r) {
      if (state.v.size && !state.v.has(category(r))) return false;
      if (state.k === 'new' && r.knownFinding) return false;
      if (state.k === 'known' && !r.knownFinding) return false;
      if (state.g && r.group !== state.g) return false;
      if (state.q) {
        const hay = haystack(r);
        for (const word of state.q.toLowerCase().split(/\s+/).filter(Boolean)) if (!hay.includes(word)) return false;
      }
      return true;
    }

    function writeHash() {
      const params = [];
      if (state.v.size) params.push('v=' + [...state.v].map(encodeURIComponent).join(','));
      else params.push('v=');
      if (state.k !== 'all') params.push('k=' + state.k);
      if (state.g) params.push('g=' + encodeURIComponent(state.g));
      if (state.q) params.push('q=' + encodeURIComponent(state.q));
      history.replaceState(null, '', '#/?' + params.join('&'));
    }

    function update() {
      writeHash();
      for (const button of toggles) {
        const cat = button.getAttribute('data-cat');
        button.setAttribute('aria-pressed', String(state.v.size === 0 || state.v.has(cat)));
      }
      problemsButton.setAttribute('aria-pressed', String(state.v.size === PROBLEMS.length && PROBLEMS.every((p) => state.v.has(p))));
      allButton.setAttribute('aria-pressed', String(state.v.size === 0));
      renderRows();
      renderBook();
    }

    function renderRows() {
      clear(list);
      selected = -1;
      let n = 0;
      const frag = document.createDocumentFragment();
      for (const row of rowsByTestCase) {
        const hits = row.records.filter(matches);
        if (!hits.length) continue;
        n++;
        frag.appendChild(rowElement(row, hits));
      }
      list.appendChild(frag);
      if (!rowsByTestCase.length) {
        list.appendChild(h('div', { class: 'empty', text: 'This run has no results' + (RUN.error ? ': see the run error above.' : '.') }));
        shown.textContent = 'no test cases';
        return;
      }
      if (!n) list.appendChild(h('div', { class: 'empty', text: 'No test case matches the filter.' }));
      shown.textContent = n + ' of ' + rowsByTestCase.length + ' test cases';
    }

    function renderBook() {
      clear(book);
      if (!hasTestBook()) return;
      if (state.v.size && !state.v.has('REVIEW')) return;
      book.appendChild(h('details', { class: 'book' },
        h('summary', null, 'Test book items (' + INDEX.testBook.length + ', REVIEW)'),
        bookTable()));
    }

    function rows() {
      return [...list.querySelectorAll('.row')];
    }

    function select(i) {
      const all = rows();
      if (!all.length) return;
      if (selected >= 0 && all[selected]) all[selected].classList.remove('sel');
      selected = Math.max(0, Math.min(all.length - 1, i));
      all[selected].classList.add('sel');
      all[selected].scrollIntoView({ block: 'nearest' });
    }

    function onKey(e) {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target;
      const typing = target && (target.tagName === 'INPUT' || target.tagName === 'SELECT' || target.tagName === 'TEXTAREA');
      if (e.key === '/' && !typing) {
        e.preventDefault();
        search.focus();
        search.select();
      } else if (e.key === 'Escape' && target === search) {
        search.blur();
      } else if (!typing && e.key === 'j') {
        select(selected + 1);
      } else if (!typing && e.key === 'k') {
        select(selected - 1);
      } else if (!typing && e.key === 'Enter' && selected >= 0) {
        const open = rows()[selected] && rows()[selected].getAttribute('data-open');
        if (open) {
          // Keep a focused filter button or link from also acting on this Enter: its click would rewrite the hash
          // (update() -> writeHash) or navigate before the hashchange of the selected row is handled.
          e.preventDefault();
          location.hash = open;
        }
      }
    }
    document.addEventListener('keydown', onKey);

    update();
    return {
      page: 'landing',
      key: '',
      update() {},
      dispose() {
        document.removeEventListener('keydown', onKey);
      },
    };
  }

  function rowElement(row, hits) {
    const lead = hits.slice().sort((a, b) => rank(a) - rank(b))[0];
    const leadHash = tcHash(lead.testCase, lead.group);
    const chips = row.records.map((r) => chip(category(r),
      (r.group || '—') + ' ' + (category(r) === 'KNOWN' ? 'FAIL (known)' : r.verdict),
      tcHash(r.testCase, r.group), r.reason || null));
    const el = h('div', { class: 'row', role: 'listitem', 'data-open': leadHash },
      h('div', { class: 'row-head' }, link(leadHash, row.testCase, { class: 'tc' }), h('span', { class: 'chips' }, chips)));
    if (lead.verdict === 'PASS' || lead.verdict === 'NOT APPLICABLE') {
      if (lead.verdict === 'NOT APPLICABLE' && lead.reason) {
        el.appendChild(h('div', { class: 'row-detail muted', text: lead.reason }));
      }
      return el;
    }
    const step = firstProblemStep(lead.steps);
    const where = [];
    if (step) {
      where.push('step ' + step.step);
      if (step.expected) where.push(step.expected);
      if (step.fault) where.push('fault ' + step.fault);
    }
    const reason = (step && step.reason) || lead.reason || '';
    el.appendChild(h('div', { class: 'row-detail' },
      where.length ? h('span', { class: 'where', text: where.join(' · ') + (reason ? ' — ' : '') }) : null,
      h('span', { class: 'reason', text: reason })));
    if (step && Array.isArray(step.failingChecks) && step.failingChecks.length) {
      el.appendChild(h('div', null, step.failingChecks.map((c) => h('span', { class: 'badge', text: c }))));
    }
    if (lead.knownFinding) {
      el.appendChild(h('div', { class: 'known-line', title: lead.knownFinding },
        'Known finding: ', lead.knownFindingUrl ? link(lead.knownFindingUrl, lead.knownFinding) : lead.knownFinding));
    }
    if (lead.verdict === 'INCONCLUSIVE' && lead.control && lead.control.verdict !== 'PASS') {
      const ctl = findRecord(lead.control.id, lead.group);
      el.appendChild(h('div', { class: 'ctl-line' }, 'control ',
        ctl ? link(tcHash(ctl.testCase, ctl.group), lead.control.id) : lead.control.id,
        ' did not pass (' + lead.control.verdict + ')'));
    }
    return el;
  }

  // ---------------------------------------------------------------------------------------------------------
  // Run and test book pages

  function runPage() {
    const c = RUN.summary && typeof RUN.summary === 'object' ? RUN.summary : null;
    const counted = counts();
    const items = RUN.ics && isPlainObject(RUN.ics.items) ? RUN.ics.items : null;
    const rest = Object.fromEntries(Object.entries(RUN).filter(([k]) =>
      !['ics', 'environment', 'harness', 'summary', 'id', 'error'].includes(k)));
    append(app, header('run'), h('main', { class: 'page' },
      h('h2', null, 'Summary'),
      h('div', { class: 'summary-counts' }, VERDICT_ORDER.map((cat) =>
        chip(cat, CATEGORY_LABEL[cat] + ' ' + (counted[cat] || 0)))),
      c ? h('div', { class: 'muted' }, 'report summary: ', Object.entries(c).map(([k, v]) => k + ' ' + v).join(', ')) : null,
      h('h2', null, 'Run'),
      renderTree(rest, { openDepth: 2 }),
      h('h2', null, 'ICS'),
      items ? kvTable(Object.entries(items)) : renderTree(RUN.ics === undefined ? null : RUN.ics),
      h('h2', null, 'Environment'),
      renderTree(RUN.environment === undefined ? null : RUN.environment, { openDepth: 2 }),
      h('h2', null, 'Harness'),
      renderTree(RUN.harness === undefined ? null : RUN.harness, { openDepth: 2 })));
    return { page: 'run', key: '', update() {} };
  }

  function bookTable() {
    return h('table', { class: 'kv full' },
      h('thead', null, h('tr', null, h('th', null, 'id'), h('th', null, 'verdict'), h('th', null, 'objective'),
        h('th', null, 'method'))),
      h('tbody', null, (INDEX.testBook || []).map((item) => h('tr', null,
        h('td', { class: 'mono', text: scalarText(item && item.id) }),
        h('td', null, chip('REVIEW', scalarText((item && item.verdict) || 'REVIEW'))),
        h('td', { text: scalarText(item && item.objective) }),
        h('td', { text: scalarText(item && item.method) })))));
  }

  function bookPage() {
    append(app, header('book'), h('main', { class: 'page' },
      h('h2', null, 'Test book (' + INDEX.testBook.length + ')'),
      h('p', { class: 'muted' }, 'These items are checked by a person, not by the harness.'),
      bookTable()));
    return { page: 'book', key: '', update() {} };
  }

  // ---------------------------------------------------------------------------------------------------------
  // Result page

  function resultPage(r) {
    const rec = findRecord(r.testCase, r.group);
    append(app, header('results'));
    const main = h('main');
    app.appendChild(main);
    if (!rec) {
      main.appendChild(h('p', { class: 'error' }, 'No result for ', r.testCase, ' [', r.group, '] in this report. ',
        h('a', { href: '#/' }, 'Back to the results')));
      return { page: 'tc', key: r.testCase + '\u0000' + r.group, update() {} };
    }
    document.title = rec.testCase + ' [' + rec.group + '] ' + rec.verdict + ' · PCAF report ' + (RUN.id || '');

    const problem = firstProblemStep(rec.steps);
    const view = {
      rec,
      shard: null,
      step: r.step,
      file: r.file,
      stepEls: new Map(),
      panel: h('section', { class: 'panel', 'aria-label': 'Artifacts' }),
    };

    // 1. Verdict, id, group, duration, reason, known finding.
    main.appendChild(h('div', { class: 'result-head' },
      verdictChip(rec.verdict, rec.knownFinding),
      h('h2', { text: rec.testCase }),
      h('span', { class: 'chip v-na', text: GROUP_LABEL + ' ' + (rec.group || '—') }),
      rec.durationMs !== undefined ? h('span', { class: 'muted', text: formatDuration(rec.durationMs) }) : null,
      h('span', { class: 'actions no-print' },
        h('button', { type: 'button', onclick: () => copyText(shareableLink(), 'Link') }, 'Copy link'),
        h('button', { type: 'button', onclick: () => copyText(issueMarkdown(view), 'Issue text') }, 'Copy for issue'))));
    if (rec.reason) main.appendChild(h('p', { class: 'lead', text: rec.reason }));
    if (rec.knownFinding) {
      main.appendChild(h('div', { class: 'known-box' }, h('b', null, 'Known finding: '),
        rec.knownFindingUrl ? link(rec.knownFindingUrl, rec.knownFinding) : rec.knownFinding));
    }

    // 2. Links: PCAF page, control, the same test case in other groups.
    const links = h('div', { class: 'links' });
    if (rec.url) {
      links.appendChild(h('div', { class: 'line' },
        link(rec.url, 'Test case on the PCAF site', { rel: 'noopener noreferrer', target: '_blank' }),
        h('span', { class: 'muted', text: '(current text, may be newer than this run)' })));
    }
    if (rec.control) {
      const ctl = findRecord(rec.control.id, rec.group);
      links.appendChild(h('div', { class: 'line' }, 'Control:',
        ctl ? link(tcHash(ctl.testCase, ctl.group), rec.control.id, { class: 'mono' }) : h('span', { class: 'mono', text: rec.control.id }),
        verdictChip(rec.control.verdict, ctl && ctl.knownFinding)));
    }
    const others = results.filter((o) => o.testCase === rec.testCase && o !== rec);
    if (others.length) {
      links.appendChild(h('div', { class: 'line' }, 'Other ' + GROUP_LABEL + 's:',
        others.map((o) => chip(category(o), (o.group || '—') + ' ' + o.verdict, tcHash(o.testCase, o.group)))));
    }
    main.appendChild(links);

    // 3. to 5. need the shard.
    const body = h('div', null, h('p', { class: 'muted' }, h('span', { class: 'spinner' }), 'Loading the result data…'));
    main.appendChild(body);

    loadShard(rec.i).then((shard) => {
      if (!document.body.contains(body)) return;
      view.shard = shard;
      clear(body);
      const record = isPlainObject(shard.record) ? shard.record : {};
      const steps = Array.isArray(record.steps) ? record.steps : [];
      if (problem) body.appendChild(failingStepCard(rec, problem, steps.find((s) => s && s.step === problem.step) || {}));
      const stepList = h('section', { 'aria-label': 'Steps' }, h('h3', null, 'Steps'));
      for (const s of rec.steps || []) {
        const full = steps.find((x) => x && x.step === s.step) || {};
        const el = stepCard(view, s, full);
        view.stepEls.set(s.step, el);
        stepList.appendChild(el);
      }
      body.appendChild(h('div', { class: 'layout' }, stepList, view.panel));
      selectStep(view, view.step !== null ? view.step : defaultStep(rec, problem), view.file, false);
    }, (err) => {
      if (!document.body.contains(body)) return;
      clear(body);
      body.appendChild(h('p', { class: 'error', role: 'alert', text: String(err && err.message ? err.message : err) }));
    });

    return {
      page: 'tc',
      key: rec.testCase + '\u0000' + rec.group,
      update(next) {
        if (!view.shard) {
          view.step = next.step;
          view.file = next.file;
          return;
        }
        selectStep(view, next.step !== null ? next.step : defaultStep(rec, problem), next.file, false);
      },
    };
  }

  // The step shown first: the failing one, else the first with artifacts, else the first.
  function defaultStep(rec, problem) {
    if (problem) return problem.step;
    const steps = rec.steps || [];
    const withFiles = steps.find((s) => s.artifacts && s.artifacts.length);
    return withFiles ? withFiles.step : steps[0] ? steps[0].step : null;
  }

  function shareableLink() {
    if (/^https?:$/.test(location.protocol)) return location.href;
    return 'report.html' + location.hash;
  }

  function faultCard(id) {
    const f = INDEX.faults && INDEX.faults[id];
    if (!f) return h('div', { class: 'fault-card' }, h('span', { class: 'fid', text: id }), h('span', { class: 'muted', text: ' (no description in this report)' }));
    return h('div', { class: 'fault-card' },
      h('div', null, h('span', { class: 'fid', text: id }),
        f.point ? h('span', { class: 'muted', text: ' · point ' + f.point }) : null,
        f.format ? h('span', { class: 'muted', text: ' · format ' + f.format }) : null,
        f.target ? h('span', { class: 'muted' }, ' · target check ', h('code', { text: f.target })) : null),
      f.text ? h('div', { class: 'fcaf', text: '… except that ' + f.text }) : null);
  }

  function failingStepCard(rec, s, full) {
    const card = h('section', { class: 'card fail-card', 'aria-label': 'Failing step' },
      h('h3', null, 'Step ' + s.step + ' · ', h('span', { class: 'mono', text: s.action || '' }), ' ', verdictChip(s.verdict)),
      h('div', { class: 'cols' },
        h('div', null, h('span', { class: 'label' }, 'Expected:'), h('code', { text: s.expected || '' }),
          full.expectedResult ? h('div', { text: scalarText(full.expectedResult) }) : null),
        h('div', null, h('span', { class: 'label' }, 'Observed:'), h('span', { text: scalarText(full.reason || s.reason || '') }))));
    if (Array.isArray(s.failingChecks) && s.failingChecks.length) {
      card.appendChild(h('div', null, 'Failing checks: ', s.failingChecks.map((c) => h('span', { class: 'badge', text: c }))));
    }
    for (const id of faultIds(s.fault)) card.appendChild(faultCard(id));
    const facts = [];
    if (SUITE === 'rp') {
      if (isPlainObject(full.rpResponse)) {
        facts.push(h('span', null, 'RP response ', h('b', { text: scalarText(full.rpResponse.endpoint) }), ' HTTP ',
          h('b', { text: scalarText(full.rpResponse.status) })));
      }
      if (isPlainObject(full.rpResult)) facts.push(h('span', null, 'RP outcome ', h('b', { text: scalarText(full.rpResult.outcome) })));
      if (Array.isArray(full.statusLog)) facts.push(h('span', null, 'status fetches ', h('b', { text: String(full.statusLog.length) })));
      if (Array.isArray(full.trustLog)) facts.push(h('span', null, 'trust fetches ', h('b', { text: String(full.trustLog.length) })));
    } else {
      if (full.error !== undefined && full.error !== null) facts.push(h('span', null, 'error ', h('b', { text: scalarText(full.error) })));
      if (isPlainObject(full.token) && full.token.tokenType) facts.push(h('span', null, 'token type ', h('b', { text: scalarText(full.token.tokenType) })));
      if (Array.isArray(full.credentials)) facts.push(h('span', null, 'credentials ', h('b', { text: String(full.credentials.length) })));
    }
    if (facts.length) card.appendChild(h('div', { class: 'facts' }, facts));
    return card;
  }

  function stepCard(view, s, full) {
    const fields = [];
    const seen = new Set(HEADER_FIELDS);
    for (const k of KNOWN_FIELDS) {
      if (full[k] !== undefined) {
        fields.push(k);
        seen.add(k);
      }
    }
    for (const k of Object.keys(full)) if (!seen.has(k)) fields.push(k);

    const body = h('div', { class: 'step-body' },
      s.fault ? h('div', null, faultIds(s.fault).map(faultCard)) : null,
      full.text ? h('div', { class: 'text', text: scalarText(full.text) }) : null,
      (full.reason || s.reason) ? h('div', { class: 'reason' }, h('b', null, 'Reason: '), scalarText(full.reason || s.reason)) : null,
      fields.map((k) => fieldNode(k, full[k])));
    const details = h('details', { class: 'step', open: s.verdict !== 'PASS' },
      h('summary', null,
        h('span', { class: 'sn', text: 'Step ' + s.step }),
        h('span', { class: 'act', text: s.action || '' }),
        verdictChip(s.verdict),
        s.expected ? h('span', { class: 'muted' }, 'expected ', h('code', { text: s.expected })) : null,
        s.fault ? h('span', { class: 'muted' }, 'fault ', h('code', { text: s.fault })) : null,
        h('button', {
          type: 'button', class: 'no-print',
          onclick: (e) => {
            e.preventDefault();
            // In the single-column layout the panel is below all steps: bring it into view once it is filled.
            view.revealPanel = true;
            const hash = tcHash(view.rec.testCase, view.rec.group, s.step);
            if (location.hash === hash) selectStep(view, s.step, null, false);
            else location.hash = hash;
          },
        }, 'Artifacts (' + ((s.artifacts || []).length) + ')')),
      body);
    return details;
  }

  function fieldNode(name, value) {
    if (name === 'exchanges' && Array.isArray(value)) {
      return h('details', { class: 'field', open: true }, h('summary', null, 'exchanges (' + value.length + ')'),
        value.map(exchangeNode));
    }
    if (value === null || typeof value !== 'object') {
      return h('div', { class: 'field tree' }, h('b', { text: name + ': ' }),
        typeof value === 'string' ? h('span', { class: 'str', text: value }) : scalarNode(value));
    }
    const failing = Array.isArray(value) && isCheckList(value) && value.some((c) => c.status === 'fail');
    const content = Array.isArray(value) && isCheckList(value) ? checkTable(value) : treeChildren(value);
    const size = Array.isArray(value) ? ' (' + value.length + ')' : '';
    return h('details', { class: 'field', open: failing || ['expectedResult', 'rpResult', 'error'].includes(name) },
      h('summary', null, name + size), content);
  }

  function exchangeNode(x) {
    if (!isPlainObject(x)) return renderTree(x);
    const req = isPlainObject(x.request) ? x.request : {};
    const res = isPlainObject(x.response) ? x.response : null;
    const status = res && typeof res.status === 'number' ? res.status : null;
    const title = [
      h('span', null, scalarText(req.method || '?') + ' ' + scalarText(req.url || '')),
      ' → ',
      status === null ? h('span', { class: 'st-bad', text: res ? 'no status' : 'no response' }) :
        h('span', { class: status < 400 ? 'st-ok' : 'st-bad', text: String(status) }),
      x.step ? h('span', { class: 'muted', text: ' (' + x.step + (x.attempt > 1 ? ', attempt ' + x.attempt : '') + ')' }) : null,
    ];
    const details = h('details', { class: 'http' }, h('summary', null, title));
    let built = false;
    details.addEventListener('toggle', () => {
      if (!details.open || built) return;
      built = true;
      append(details,
        httpPart('Request', req),
        res ? httpPart('Response', res) : null,
        x.error !== undefined ? h('div', { class: 'part error', text: 'error: ' + scalarText(x.error) }) : null,
        otherKeys(x, ['request', 'response', 'step', 'attempt', 'error']));
    });
    return details;
  }

  function otherKeys(obj, skip) {
    const rest = Object.fromEntries(Object.entries(obj).filter(([k]) => !skip.includes(k)));
    return Object.keys(rest).length ? h('div', { class: 'part' }, renderTree(rest)) : null;
  }

  function httpPart(label, part) {
    const headers = isPlainObject(part.headers) ? Object.entries(part.headers) : [];
    return h('div', { class: 'part' },
      h('h4', { text: label }),
      headers.length ? kvTable(headers.map(([k, v]) => [k, scalarText(v)])) : null,
      part.body !== undefined && part.body !== null && part.body !== '' ? bodyNode(part.body) : null,
      otherKeys(part, ['method', 'url', 'status', 'headers', 'body']));
  }

  // A body: JSON pretty-printed when it parses, a JWT decode toggle when it looks like one, else text.
  function bodyNode(body) {
    if (typeof body !== 'string') return renderTree(body, { openDepth: 2 });
    const trimmed = body.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        return renderTree(JSON.parse(trimmed), { openDepth: 2 });
      } catch (e) {
        // Not JSON; shown as text.
      }
    }
    if (D.looksLikeJws(trimmed) || D.looksLikeSdJwt(trimmed)) return renderTree(trimmed);
    return h('pre', { class: 'rawtext', text: body });
  }

  // ---------------------------------------------------------------------------------------------------------
  // Steps and the artifact panel

  function selectStep(view, stepNo, file, scroll) {
    const rec = view.rec;
    const s = (rec.steps || []).find((x) => x.step === stepNo) || (rec.steps || [])[0];
    for (const [n, el] of view.stepEls) el.classList.toggle('sel', s !== undefined && n === s.step);
    clear(view.panel);
    if (!s) {
      view.panel.appendChild(h('p', { class: 'muted', text: 'This result has no steps.' }));
      return;
    }
    view.step = s.step;
    const el = view.stepEls.get(s.step);
    if (el && !el.open) el.open = true;
    if (scroll && el) el.scrollIntoView({ block: 'nearest' });

    const artifacts = (s.artifacts || []).filter((a) => a && typeof a.path === 'string');
    view.panel.appendChild(h('h3', null, 'Artifacts of step ' + s.step));
    if (!artifacts.length) {
      view.panel.appendChild(h('p', { class: 'muted', text: 'This step has no artifact files.' }));
      revealPanel(view);
      return;
    }
    const names = artifacts.map((a) => fileName(a.path));
    const chosen = file && names.includes(file) ? file : names[preselect(s, names)];
    view.file = chosen;
    view.panel.appendChild(h('ul', { class: 'files' }, artifacts.map((a) => {
      const name = fileName(a.path);
      return h('li', { class: name === chosen ? 'sel' : null },
        link(tcHash(rec.testCase, rec.group, s.step, name), name),
        h('span', { class: 'size', text: formatBytes(a.size) + (a.inline ? '' : ' · not embedded') }));
    })));
    const artifact = artifacts[names.indexOf(chosen)];
    const holder = h('div');
    view.panel.appendChild(holder);
    artifactView(view, s, artifact, holder);
    revealPanel(view);
  }

  function revealPanel(view) {
    if (!view.revealPanel) return;
    view.revealPanel = false;
    const box = view.panel.getBoundingClientRect();
    if (box.top < 0 || box.top > window.innerHeight - 80) view.panel.scrollIntoView({ block: 'start' });
  }

  // Index of the file to open first for a step: by the fault's point, else the run's result file, else the first.
  function preselect(step, names) {
    const bases = names.map(baseName);
    const find = (pred) => bases.findIndex(pred);
    const startsWith = (prefix) => (b) => b.startsWith(prefix);
    for (const id of faultIds(step.fault)) {
      const point = INDEX.faults && INDEX.faults[id] && INDEX.faults[id].point;
      let i = -1;
      switch (point) {
        case 'credential':
          i = find((b) => b.startsWith('credential.') || b === 'credential-1.txt');
          break;
        case 'status-list':
          i = find(startsWith('status-list.'));
          break;
        case 'identifier-list':
          i = find(startsWith('identifier-list.'));
          break;
        case 'presentation':
          i = find(startsWith('presentation.'));
          break;
        case 'response':
        case 'vp-token':
          i = find((b) => b === 'response.form.json');
          if (i < 0) i = find((b) => b === 'response.data.json');
          break;
        case 'request':
          i = names.findIndex((n) => n.endsWith('captured-request.json'));
          if (i < 0) i = find((b) => b === 'request.jwt');
          break;
        default:
          if (SUITE === 'issuer') {
            i = find((b) => b === 'issuance.json');
            if (i < 0) i = find((b) => b === 'session.json');
          }
      }
      if (i >= 0) return i;
    }
    const fallback = find((b) => b === (SUITE === 'issuer' ? 'issuance.json' : 'rp-result.json'));
    return fallback >= 0 ? fallback : 0;
  }

  // Files read in this page session for artifacts that were too large to embed (path -> Uint8Array).
  const loadedFiles = new Map();

  function fileBytes(shard, path) {
    if (loadedFiles.has(path)) return loadedFiles.get(path);
    const entry = shard && shard.files && shard.files[path];
    if (!entry || entry.missing || entry.omitted) return null;
    if (entry.enc === 'base64') {
      const bytes = D.base64ToBytes(String(entry.data || ''));
      return bytes instanceof Uint8Array ? bytes : null;
    }
    if (typeof entry.data === 'string') return bytesFromText(entry.data);
    return null;
  }

  function stepFiles(shard, step) {
    const files = {};
    for (const a of step.artifacts || []) {
      const bytes = fileBytes(shard, a.path);
      files[fileName(a.path)] = bytes || undefined;
    }
    return files;
  }

  // Compare counterparts for a file: the .valid. sibling, the control's same step and file, an earlier step without
  // a fault with the same file name.
  function counterparts(view, step, name) {
    const out = [];
    const rec = view.rec;
    const sameStep = (step.artifacts || []).map((a) => a.path);
    const plain = name.replace('.valid.', '.');
    for (const path of sameStep) {
      const other = fileName(path);
      if (other !== name && other.replace('.valid.', '.') === plain && (other.includes('.valid.') || name.includes('.valid.'))) {
        out.push({ label: other + ' (same step)', rec, step, path });
      }
    }
    if (rec.control) {
      const ctl = findRecord(rec.control.id, rec.group);
      const ctlStep = ctl && (ctl.steps || []).find((x) => x.step === step.step);
      const art = ctlStep && (ctlStep.artifacts || []).find((a) => fileName(a.path) === name);
      if (art) out.push({ label: 'control ' + ctl.testCase + ', step ' + step.step, rec: ctl, step: ctlStep, path: art.path });
    }
    for (const earlier of rec.steps || []) {
      if (earlier.step >= step.step || earlier.fault) continue;
      const art = (earlier.artifacts || []).find((a) => fileName(a.path) === name);
      if (art) out.push({ label: 'step ' + earlier.step + ' (no fault)', rec, step: earlier, path: art.path });
    }
    return out;
  }

  function artifactView(view, step, artifact, holder) {
    const name = fileName(artifact.path);
    const shard = view.shard;
    const entry = (shard.files && shard.files[artifact.path]) || { missing: true };
    const bytes = fileBytes(shard, artifact.path);
    const others = counterparts(view, step, name);

    const actions = h('div', { class: 'file-actions' },
      h('b', { class: 'mono', text: name }),
      isArtifactPath(artifact.path) ? link(artifact.path, 'raw', { target: '_blank', rel: 'noopener' }) : null);
    holder.appendChild(actions);

    if (!bytes) {
      if (entry.omitted) {
        holder.appendChild(h('p', { class: 'muted', text: 'This file is ' + formatBytes(entry.size) + ' and was not embedded in the report.' }));
        holder.appendChild(readWholeFile(view, step, artifact));
        if (typeof entry.head === 'string') {
          holder.appendChild(h('details', { class: 'field', open: true }, h('summary', null, 'First 16 KiB'),
            h('pre', { class: 'rawtext', text: entry.head })));
        }
      } else {
        holder.appendChild(h('p', { class: 'muted', text: 'This file is not in the report (it was missing, or its path is not an artifact path).' }));
      }
      return;
    }

    const ctx = { stepFiles: stepFiles(shard, step), runStartedAt: RUN.startedAt };
    let decoded = null;
    const getDecoded = () => {
      if (!decoded) decoded = D.decodeArtifact(name, bytes, ctx);
      return decoded;
    };

    append(actions,
      h('button', {
        type: 'button',
        onclick: () => {
          getDecoded().then((v) => copyText(JSON.stringify(v, null, 2), 'Decoded JSON'));
        },
      }, 'Copy decoded JSON'),
      h('button', { type: 'button', onclick: () => download(name, bytes) }, 'Download'));

    const tabs = [['decoded', 'Decoded'], ['raw', 'Raw']];
    if (others.length) tabs.push(['compare', 'Compare']);
    const tabBar = h('div', { class: 'tabs', role: 'tablist' });
    const content = h('div', { role: 'tabpanel' });
    holder.append(tabBar, content);
    const show = (key) => {
      for (const b of tabBar.children) b.setAttribute('aria-selected', String(b.getAttribute('data-tab') === key));
      clear(content);
      if (key === 'decoded') {
        content.appendChild(h('p', { class: 'muted' }, h('span', { class: 'spinner' }), 'Decoding…'));
        getDecoded().then((v) => {
          clear(content);
          content.appendChild(renderView(v));
        });
      } else if (key === 'raw') {
        content.appendChild(rawNode(bytes));
      } else {
        content.appendChild(compareNode(view, name, bytes, ctx, getDecoded, others));
      }
    };
    for (const [key, label] of tabs) {
      tabBar.appendChild(h('button', { type: 'button', role: 'tab', 'data-tab': key, onclick: () => show(key) }, label));
    }
    show('decoded');
  }

  function rawNode(bytes) {
    const text = D.utf8(bytes);
    if (typeof text === 'string') return h('pre', { class: 'rawtext', text });
    const max = 4096;
    const hex = String(D.bytesToHex(bytes, max) || '');
    const lines = [];
    for (let i = 0; i < hex.length; i += 64) lines.push(hex.slice(i, i + 64));
    return h('div', null,
      h('p', { class: 'muted', text: 'Binary, ' + formatBytes(bytes.length) + (bytes.length > max ? '; first ' + max + ' bytes as hex' : '; hex') }),
      h('pre', { class: 'rawtext', text: lines.join('\n') }));
  }

  function renderView(v) {
    if (!v || typeof v !== 'object') return h('p', { class: 'error', text: 'The decoder returned nothing.' });
    if (v.error) return h('p', { class: 'error', text: String(v.error) });
    return h('div', null,
      v.kind ? h('div', { class: 'view-kind', text: 'decoded as ' + v.kind }) : null,
      Array.isArray(v.warnings) && v.warnings.length ?
        h('ul', { class: 'warnings', role: 'note' }, v.warnings.map((w) => h('li', { text: scalarText(w) }))) : null,
      Array.isArray(v.summary) && v.summary.length ?
        kvTable(v.summary.map((row) => Array.isArray(row) ? [scalarText(row[0]), scalarText(row[1])] : ['', scalarText(row)])) : null,
      (Array.isArray(v.sections) ? v.sections : []).map((section) => h('div', { class: 'section' },
        h('h4', { text: scalarText(section.label) }),
        section.note ? h('div', { class: 'note', text: scalarText(section.note) }) : null,
        renderTree(section.value, { openDepth: 2 }))));
  }

  function compareNode(view, name, bytes, ctx, getDecoded, others) {
    const select = h('select', { 'aria-label': 'Compare with' }, others.map((o, i) => h('option', { value: String(i) }, o.label)));
    const left = h('div', null, h('h4', { text: 'This file: ' + name }));
    const right = h('div');
    const wrap = h('div', null, others.length > 1 ? h('label', null, 'Compare with ', select) : null,
      h('div', { class: 'compare' }, left, right));
    const leftBody = h('div', null, h('span', { class: 'spinner' }));
    left.appendChild(leftBody);
    getDecoded().then((v) => {
      clear(leftBody);
      leftBody.appendChild(renderView(v));
    });
    const fill = () => {
      const o = others[Number(select.value) || 0];
      clear(right);
      right.appendChild(h('h4', { text: o.label + ': ' + fileName(o.path) }));
      const body = h('div', null, h('span', { class: 'spinner' }));
      right.appendChild(body);
      const shardPromise = o.rec === view.rec ? Promise.resolve(view.shard) : loadShard(o.rec.i);
      shardPromise.then((shard) => {
        const otherBytes = fileBytes(shard, o.path);
        if (!otherBytes) throw new Error('that file is not embedded in the report');
        return D.decodeArtifact(fileName(o.path), otherBytes, { stepFiles: stepFiles(shard, o.step), runStartedAt: RUN.startedAt });
      }).then((v) => {
        clear(body);
        body.appendChild(renderView(v));
      }, (err) => {
        clear(body);
        body.appendChild(h('p', { class: 'error', text: String(err && err.message ? err.message : err) }));
      });
    };
    select.addEventListener('change', fill);
    fill();
    return wrap;
  }

  function download(name, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const a = h('a', { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // "Read whole file" for an artifact that was too large to embed: fetch over http(s), a file picker on file://.
  function readWholeFile(view, step, artifact) {
    const box = h('div', { class: 'pick' });
    const done = (bytes) => {
      loadedFiles.set(artifact.path, bytes);
      selectStep(view, step.step, fileName(artifact.path), false);
    };
    const status = h('span', { class: 'muted' });
    if (/^https?:$/.test(location.protocol)) {
      if (!isArtifactPath(artifact.path)) return box;
      const button = h('button', { type: 'button' }, 'Read whole file');
      button.addEventListener('click', () => {
        status.textContent = ' loading…';
        fetch(artifact.path).then((res) => {
          if (!res.ok) throw new Error('HTTP ' + res.status);
          return res.arrayBuffer();
        }).then((buf) => done(new Uint8Array(buf)), (err) => {
          status.textContent = ' could not be loaded: ' + err.message;
        });
      });
      append(box, button, status);
      return box;
    }
    const input = h('input', { type: 'file', 'aria-label': 'Pick ' + fileName(artifact.path) });
    input.addEventListener('change', () => {
      const f = input.files && input.files[0];
      if (!f) return;
      f.arrayBuffer().then((buf) => done(new Uint8Array(buf)), (err) => {
        status.textContent = ' could not be read: ' + err.message;
      });
    });
    append(box,
      h('div', null, 'Read whole file: pick ', h('code', { text: artifact.path }), ' from the run folder. ', input, status),
      h('div', { class: 'muted' }, 'Nothing is uploaded; the browser reads the file you pick. ' +
        'Serving the run folder (npx serve <run dir>) loads files directly.'));
    return box;
  }

  // ---------------------------------------------------------------------------------------------------------
  // Copy for issue

  function issueMarkdown(view) {
    const rec = view.rec;
    const s = firstProblemStep(rec.steps);
    const record = view.shard && isPlainObject(view.shard.record) ? view.shard.record : null;
    const full = s && record && Array.isArray(record.steps) ? record.steps.find((x) => x && x.step === s.step) || {} : {};
    const lines = [];
    lines.push('**' + rec.testCase + '** [' + (rec.group || '') + '] ' + rec.verdict + (s ? ', step ' + s.step : ''));
    if (s) {
      lines.push('Expected: ' + (s.expected || '') + (full.expectedResult ? ': ' + scalarText(full.expectedResult) : ''));
      lines.push('Observed: ' + scalarText(full.reason || s.reason || rec.reason || ''));
      for (const id of faultIds(s.fault)) {
        const f = (INDEX.faults && INDEX.faults[id]) || {};
        lines.push('Fault: ' + id + (f.point ? ' (' + f.point + ')' : '') + (f.text ? ': … except that ' + f.text : '') +
          (f.target ? '; target check `' + f.target + '`' : ''));
      }
      if (Array.isArray(s.failingChecks) && s.failingChecks.length) lines.push('Failing checks: ' + s.failingChecks.join(', '));
    } else if (rec.reason) {
      lines.push('Observed: ' + rec.reason);
    }
    if (rec.knownFinding) lines.push('Known finding: ' + rec.knownFinding);
    if (rec.url) lines.push('Test case: ' + rec.url);
    const sut = SUITE === 'issuer' ? RUN.provider : RUN.rp;
    const sutText = isPlainObject(sut) ?
      Object.entries(sut).filter(([, v]) => v !== null && typeof v !== 'object').map(([k, v]) => k + '=' + v).join(' ') : '';
    lines.push('Run: ' + (RUN.id || '') + ', adapter ' + (RUN.adapter || '') + (sutText ? ', ' + sutText : ''));
    const evidence = [];
    if (INDEX.ci && INDEX.ci.url) evidence.push(INDEX.ci.url);
    const firstArtifact = s && (s.artifacts || [])[0];
    const dir = firstArtifact ? firstArtifact.path.slice(0, firstArtifact.path.lastIndexOf('/') + 1) : 'artifacts/';
    evidence.push(dir + ' in the run folder');
    evidence.push('report.html' + (s ? tcHash(rec.testCase, rec.group, s.step) : tcHash(rec.testCase, rec.group)));
    lines.push('Evidence: ' + evidence.join('; '));
    return lines.join('\n') + '\n';
  }

  // ---------------------------------------------------------------------------------------------------------
  // Start

  window.addEventListener('hashchange', route);
  route();
})();
