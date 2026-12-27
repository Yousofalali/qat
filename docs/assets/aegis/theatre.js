/*
 * QAT Aegis — Proof Theatre controller.
 *
 * Loads the sample bundle and qat_verify.wasm, runs the independent JS verifier
 * (docs/aegis.js) and the real WASM verifier (docs/wasm/verify_shim.js), then
 * renders the verdict seal, the check ledger, the time-travel stage and the
 * in-memory forgery lab.
 *
 * All untrusted strings (previews, paths, policy patterns, node labels, wasm
 * diagnostics) are inserted with textContent / createTextNode — never innerHTML.
 */
(function () {
  'use strict';

  var A = window.QatAegis;
  var SAMPLE_URL = 'wasm/sample.aegis.json';
  var TAMPERED_URL = 'wasm/sample-tampered.aegis.json';
  var WASM_URL = 'wasm/qat_verify.wasm';
  var PLAY_MS = 2500;

  var dom = {};
  var state = {
    phase: 'loading',
    token: 0,
    pin: '',
    loaded: null,   /* { bundle, kind, label, title } — the bundle the user loaded */
    display: null,  /* { bundle, tamper: {kind, description, target}|null, sourceKind, label } */
    base: null,     /* authentic bundle the forgery lab clones from, or null */
    report: null,
    wasmRun: null,
    wasmError: null,
    scenes: [],
    scene: 0,
    playing: false,
    playTimer: null,
    lastSeal: 'init',
    readyResolve: null
  };
  var readyResolved = false;
  var readyPromise = new Promise(function (resolve) { state.readyResolve = resolve; });

  /* ------------------------------------------------------------------ */
  /* Tiny DOM helpers                                                    */
  /* ------------------------------------------------------------------ */

  function $(id) { return document.getElementById(id); }

  function append(el, child) {
    if (child === null || child === undefined || child === false) { return; }
    if (Array.isArray(child)) {
      for (var i = 0; i < child.length; i++) { append(el, child[i]); }
      return;
    }
    if (child instanceof Node) { el.appendChild(child); }
    else { el.appendChild(document.createTextNode(String(child))); }
  }

  /* h(tag, props, ...children)
   * props: class, text, title, dataset, attrs, on, style, or any attribute. */
  function h(tag, props) {
    var el = document.createElement(tag);
    if (props) {
      for (var key in props) {
        if (!Object.prototype.hasOwnProperty.call(props, key)) { continue; }
        var value = props[key];
        if (value === null || value === undefined || value === false) { continue; }
        if (key === 'class') { el.className = value; }
        else if (key === 'text') { el.textContent = String(value); }
        else if (key === 'attrs') {
          for (var attr in value) {
            if (value[attr] !== null && value[attr] !== undefined && value[attr] !== false) {
              el.setAttribute(attr, String(value[attr]));
            }
          }
        } else if (key === 'dataset') {
          for (var data in value) {
            if (value[data] !== null && value[data] !== undefined) { el.dataset[data] = String(value[data]); }
          }
        } else if (key === 'on') {
          for (var event in value) { el.addEventListener(event, value[event]); }
        } else if (key === 'style') {
          el.style.cssText = value;
        } else if (value === true) {
          el.setAttribute(key, '');
        } else {
          el.setAttribute(key, String(value));
        }
      }
    }
    for (var i = 2; i < arguments.length; i++) { append(el, arguments[i]); }
    return el;
  }

  function badge(text, cls) {
    return h('span', { class: 'badge ' + (cls || 'badge-neutral'), text: text });
  }

  function short(value, n) {
    return A.shortHex(value == null ? '' : value, n || 12);
  }

  function messageOf(error) {
    return error && error.message ? error.message : String(error);
  }

  function fmtInt(value) {
    var number = Number(value);
    return Number.isFinite(number) ? number.toLocaleString('en-US') : String(value);
  }

  function fmtBytes(value) {
    if (value === null || value === undefined) { return '—'; }
    return fmtInt(value) + ' B';
  }

  function fmtTime(us) {
    if (us === null || us === undefined) { return '—'; }
    var date = new Date(Number(us) / 1000);
    if (isNaN(date.getTime())) { return String(us); }
    return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }

  function fmtMs(ms) {
    if (typeof ms !== 'number' || !Number.isFinite(ms)) { return '—'; }
    if (ms < 1) { return ms.toFixed(2) + ' ms'; }
    if (ms < 100) { return ms.toFixed(1) + ' ms'; }
    return Math.round(ms) + ' ms';
  }

  function pad2(n) { return (n < 10 ? '0' : '') + n; }

  function outcomeWord(outcome) {
    if (outcome === 'allow') { return 'ALLOW'; }
    if (outcome === 'block') { return 'BLOCK'; }
    return String(outcome === null || outcome === undefined ? '—' : outcome).toUpperCase();
  }

  function sameJson(left, right) {
    try { return A.canonicalJson(left === undefined ? null : left) === A.canonicalJson(right === undefined ? null : right); }
    catch (error) { return false; }
  }

  function checkOf(report, id) {
    if (!report || !Array.isArray(report.checks)) { return null; }
    for (var i = 0; i < report.checks.length; i++) {
      if (report.checks[i].id === id) { return report.checks[i]; }
    }
    return null;
  }

  function isOk(report, id) {
    var check = checkOf(report, id);
    return !!(check && check.ok);
  }

  function layerCounts(report) {
    var counts = { ledger: { passed: 0, total: 0 }, js: { passed: 0, total: 0 }, binding: { passed: 0, total: 0 } };
    (report.checks || []).forEach(function (check) {
      var bucket = counts[check.layer] || (counts[check.layer] = { passed: 0, total: 0 });
      bucket.total += 1;
      if (check.ok) { bucket.passed += 1; }
    });
    return counts;
  }

  function readoutLine(label, value, cls) {
    return h('div', { class: 'readout-line' }, h('span', { text: label }), h('b', { class: cls || '', text: value }));
  }

  function setTextWithTitle(el, text, title) {
    if (!el) { return; }
    el.textContent = text;
    if (title) { el.title = String(title); }
  }

  function scrollToEl(el, smooth) {
    if (!el || !el.scrollIntoView) { return; }
    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    el.scrollIntoView({ behavior: (smooth && !reduce) ? 'smooth' : 'auto', block: 'start' });
  }

  /* ------------------------------------------------------------------ */
  /* Generic builders                                                    */
  /* ------------------------------------------------------------------ */

  function mkFact(label, value, options) {
    options = options || {};
    var valueEl = h('span', {
      class: 'fact-value' + (options.mono ? ' mono' : '') + (options.ok ? ' is-ok' : '') + (options.bad ? ' is-bad' : '')
    });
    if (value instanceof Node) { valueEl.appendChild(value); }
    else { valueEl.textContent = String(value === null || value === undefined ? '—' : value); }
    return h('div', { class: 'fact' + (options.wide ? ' wide' : '') }, h('span', { class: 'fact-label', text: label }), valueEl);
  }

  function factGrid(items) {
    return h('div', { class: 'fact-grid' }, items);
  }

  function mkHash(value, options) {
    options = options || {};
    return h('code', {
      class: 'hash-full' + (options.bad ? ' is-bad' : ''),
      text: value === null || value === undefined ? '—' : String(value),
      title: value === null || value === undefined ? '' : String(value)
    });
  }

  function kvList(rows) {
    var dl = h('dl', { class: 'kv' });
    rows.forEach(function (row) {
      var dd = h('dd', { class: row[2] || '' });
      if (row[1] instanceof Node) { dd.appendChild(row[1]); }
      else { dd.textContent = String(row[1] === null || row[1] === undefined ? '—' : row[1]); }
      dl.appendChild(h('dt', { text: row[0] }));
      dl.appendChild(dd);
    });
    return dl;
  }

  function chipList(values, cls) {
    var list = Array.isArray(values) ? values : [];
    if (!list.length) { return h('span', { class: 'verdict-none', text: 'none' }); }
    return h('div', { class: 'chip-list' }, list.map(function (value) {
      return h('span', { class: 'chip ' + (cls || ''), text: String(value) });
    }));
  }

  function detailCard(head, body, aside) {
    return h('div', { class: 'detail-card' },
      h('div', { class: 'detail-head' }, h('span', { text: head }), aside || null),
      body
    );
  }

  function buildTable(headers, rows, tableClass) {
    return h('div', { class: 'table-wrap' },
      h('table', { class: tableClass || 'data-table' },
        h('thead', {}, h('tr', {}, headers.map(function (label) { return h('th', { attrs: { scope: 'col' }, text: label }); }))),
        h('tbody', {}, rows.map(function (cells) {
          return h('tr', {}, cells.map(function (cell) {
            if (cell instanceof Node) { return h('td', {}, cell); }
            return h('td', { text: cell === null || cell === undefined ? '—' : String(cell) });
          }));
        }))
      )
    );
  }

  function fold(summaryText, body) {
    return h('details', { class: 'fold' }, h('summary', { text: summaryText }), h('div', { class: 'fold-body' }, body));
  }

  function okBadge(ok, okText, badText) {
    return badge(ok ? (okText || 'match') : (badText || 'MISMATCH'), ok ? 'badge-match' : 'badge-mismatch');
  }

  /* ------------------------------------------------------------------ */
  /* Verification flow                                                   */
  /* ------------------------------------------------------------------ */

  async function runWasm(proof) {
    if (!proof || typeof proof !== 'object') { throw new Error('the bundle has no embedded proof object'); }
    if (!window.QatVerifyWasm) { throw new Error('wasm/verify_shim.js did not load'); }
    var run = await window.QatVerifyWasm.run(WASM_URL, JSON.stringify(proof));
    if (!run || !run.report) {
      var extra = run && run.stderr ? ' — ' + String(run.stderr).trim().slice(0, 200) : '';
      throw new Error('qat_verify.wasm returned no JSON report' + extra);
    }
    return run;
  }

  function failedVerifyReport(error) {
    return {
      schema: 'qat-aegis-js-report/1',
      valid: false,
      ledgerValid: false,
      recomputedValid: false,
      mode: state.pin ? 'pinned' : 'self-consistent',
      checks: [{ id: 'harness', layer: 'js', title: 'Verification harness', ok: false, detail: 'The verifier threw: ' + messageOf(error) }],
      issues: ['harness: ' + messageOf(error)],
      jsChecks: { passed: 0, total: 1 },
      wasm: { ran: false, ok: false, status: 'not-run' },
      derived: {}
    };
  }

  function baseEligible(report) {
    if (!report || !Array.isArray(report.checks)) { return false; }
    return report.checks.every(function (check) { return check.ok || check.id === 'key-pin'; });
  }

  function resolveReady() {
    if (readyResolved) { return; }
    readyResolved = true;
    try { if (state.readyResolve) { state.readyResolve(); } } catch (error) { /* ignore */ }
  }

  function updateBodyState() {
    document.body.dataset.state = state.phase;
    if (state.phase === 'ready' && state.report) {
      document.body.dataset.verdict = state.report.valid ? 'valid' : 'invalid';
    } else if (state.phase === 'error') {
      document.body.dataset.verdict = 'error';
    } else {
      document.body.dataset.verdict = 'loading';
    }
  }

  async function verifyDisplay(display, options) {
    options = options || {};
    var token = ++state.token;
    stopPlay();
    state.phase = 'verifying';
    updateBodyState();
    applySeal('loading', 'VERIFYING', 'reading both witnesses…');
    setLayerPending('layerLedger', '…', 'reading qat_verify.wasm…');
    setLayerPending('layerJs', '…', 'recomputing with WebCrypto…');
    setDockBusy(display);
    setSourceStatus('Running qat_verify.wasm and recomputing the SHA-256 commitments in this tab…', '');
    setTamperStatus('Verifying ' + display.label + '…');

    var wasmRun = null;
    var wasmError = null;
    try { wasmRun = await runWasm(display.bundle && display.bundle.proof); }
    catch (error) { wasmError = messageOf(error); }
    if (token !== state.token) { return; }

    var report;
    try {
      report = await A.verifyBundle(display.bundle, {
        wasm: wasmRun,
        wasmError: wasmError,
        expectedPublicKey: state.pin || undefined
      });
    } catch (error) {
      report = failedVerifyReport(error);
    }
    if (token !== state.token) { return; }

    var tamper = display.tamper || null;
    var previousLoaded = state.loaded;
    state.wasmRun = wasmRun;
    state.wasmError = wasmError;
    state.report = report;
    state.display = {
      bundle: display.bundle,
      tamper: tamper,
      sourceKind: display.sourceKind || 'upload',
      label: display.label || 'bundle'
    };

    if (!tamper) {
      var meta = options.loadedMeta || (previousLoaded && previousLoaded.bundle === display.bundle ? previousLoaded : null) || { title: 'Loaded bundle' };
      state.loaded = {
        bundle: display.bundle,
        kind: display.sourceKind || 'upload',
        label: display.label || 'bundle',
        title: meta.title || 'Loaded bundle'
      };
      if (!options.preserveBase) {
        state.base = baseEligible(report) ? { bundle: display.bundle } : null;
      }
    }

    state.scenes = buildScenes(display.bundle);
    var wanted = options.keepScene ? Math.min(state.scene, state.scenes.length - 1) : 0;
    state.scene = Math.max(0, wanted);
    state.phase = 'ready';

    var failed = report.checks.filter(function (check) { return !check.ok; });
    renderAll();
    updateBodyState();

    if (report.valid) {
      var wasmText = wasmRun ? 'qat_verify.wasm ' + fmtInt(wasmRun.wasmBytes) + ' B in ' + fmtMs(wasmRun.ms) : 'qat_verify.wasm not run';
      setSourceStatus('Accepted — ' + report.checks.length + ' checks pass · ' + wasmText + ' · receipt ' + short(display.bundle.receipt && display.bundle.receipt.id, 16), 'ok');
      clearGlobalError();
    } else {
      var ids = failed.map(function (check) { return check.id; });
      setSourceStatus('Rejected — ' + failed.length + ' of ' + report.checks.length + ' checks failed: ' + ids.join(', ') + ' · ' + display.label, 'bad');
      if (wasmError) {
        showGlobalError('The signed-ledger verifier could not run — ' + wasmError + '. The JS recomputation above still ran; serve the docs/ folder over http://localhost and reload so qat_verify.wasm can load.');
      }
    }
    if (state.playing) { updatePlayUi(); }
    resolveReady();
  }

  function loadFailed(message) {
    showGlobalError(message);
    setSourceStatus(message, 'bad');
    if (state.report && state.display) {
      /* Keep the previously verified proof on stage; only the load failed. */
      state.phase = 'ready';
      updateBodyState();
      renderAll();
    } else {
      state.phase = 'error';
      updateBodyState();
      applySeal('error', 'UNAVAILABLE', 'no bundle could be read');
      setLayerPending('layerLedger', '—', 'qat_verify.wasm idle');
      setLayerPending('layerJs', '—', 'nothing to recompute');
      setTamperStatus('Load a bundle to begin.');
    }
    resolveReady();
  }

  async function fetchText(url) {
    var response = await fetch(url, { cache: 'no-store' });
    if (!response.ok) { throw new Error('HTTP ' + response.status); }
    return response.text();
  }

  async function loadSample(kind, options) {
    options = options || {};
    var tampered = kind === 'tampered';
    var label = tampered ? 'sample-tampered.aegis.json' : 'sample.aegis.json';
    var title = tampered ? 'Tampered twin' : 'Sample transaction';
    clearGlobalError();
    setDockBusy({ label: 'loading ' + label, tamper: null });
    try {
      var text = await fetchText(tampered ? TAMPERED_URL : SAMPLE_URL);
      await loadText(text, { kind: kind, label: label, title: title });
      if (options.scroll) { scrollToEl(dom.dock, true); }
    } catch (error) {
      loadFailed('Could not load ' + label + ' — ' + messageOf(error) + '. Serve the docs/ folder over http (for example: python -m http.server -d docs 8080).');
    }
  }

  async function loadText(text, meta) {
    var bundle;
    if (A.assertSafeJsonIntegers && !A.assertSafeJsonIntegers(text)) {
      loadFailed('This bundle contains an integer outside the Lens exact-integer range (±2^53−1). Rust verifies u64 exactly; this browser page refuses to round-trip such values. Use `qat aegis verify` for an exact verdict.');
      return;
    }
    try { bundle = JSON.parse(text); }
    catch (error) { loadFailed('That file is not valid JSON — ' + messageOf(error) + '.'); return; }
    if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle) || !bundle.receipt || !bundle.proof) {
      loadFailed('That JSON does not look like an Aegis bundle: expected top-level receipt, tree_before, tree_after, proof and ledger.');
      return;
    }
    clearGlobalError();
    await verifyDisplay({ bundle: bundle, tamper: null, sourceKind: meta.kind, label: meta.label }, { loadedMeta: meta, scene: 0 });
  }

  async function loadFile(file) {
    if (!file) { return; }
    if (file.size > 16 * 1024 * 1024) {
      showGlobalError('That file is larger than 16 MB. Aegis bundles are compact JSON artefacts.');
      return;
    }
    try {
      var text = await file.text();
      await loadText(text, { kind: 'upload', label: file.name || 'dropped bundle', title: 'Uploaded bundle' });
    } catch (error) {
      loadFailed('Could not read ' + (file.name || 'that file') + ' — ' + messageOf(error) + '.');
    }
  }

  function reVerify(options) {
    options = options || {};
    if (!state.display) { return Promise.resolve(); }
    var display = state.display;
    return verifyDisplay({
      bundle: display.bundle,
      tamper: display.tamper || null,
      sourceKind: display.sourceKind,
      label: display.label
    }, { keepScene: true, preserveBase: !!display.tamper, loadedMeta: state.loaded || undefined });
  }

  /* ------------------------------------------------------------------ */
  /* Forgery lab                                                         */
  /* ------------------------------------------------------------------ */

  function applyForgery(kind) {
    if (!state.base) { return; }
    var result;
    try { result = A.applyTamper(state.base.bundle, kind); }
    catch (error) {
      setTamperStatus('Could not apply that forgery — ' + messageOf(error) + '.');
      return;
    }
    verifyDisplay({
      bundle: result.bundle,
      tamper: { kind: kind, description: result.description, target: result.target },
      sourceKind: 'tamper',
      label: 'in-memory forgery — ' + kind
    }, { keepScene: true, preserveBase: true });
  }

  function restoreBase() {
    if (!state.base || !state.loaded) { return; }
    verifyDisplay({
      bundle: state.loaded.bundle,
      tamper: null,
      sourceKind: state.loaded.kind,
      label: state.loaded.label
    }, { keepScene: true, loadedMeta: state.loaded });
  }

  function setTamperStatus(text) {
    if (dom.tamperStatus) { dom.tamperStatus.textContent = String(text); }
  }

  /* ------------------------------------------------------------------ */
  /* Small render helpers                                                */
  /* ------------------------------------------------------------------ */

  function showGlobalError(message) {
    dom.globalError.textContent = message;
    dom.globalError.hidden = false;
  }

  function clearGlobalError() {
    dom.globalError.textContent = '';
    dom.globalError.hidden = true;
  }

  function setSourceStatus(text, tone) {
    dom.sourceStatus.textContent = String(text);
    dom.sourceStatus.dataset.tone = tone || '';
  }

  function setLayerPending(id, stateText, detailText) {
    var el = $(id);
    if (!el) { return; }
    el.dataset.state = 'pending';
    var mark = el.querySelector('.pill-mark');
    if (mark) { mark.textContent = '◇'; }
    var stateEl = el.querySelector('.pill-state');
    if (stateEl) { stateEl.textContent = stateText; }
    var detailEl = el.querySelector('.pill-copy small');
    if (detailEl && detailText) { detailEl.textContent = detailText; }
  }

  function setLayerResult(id, ok, stateText, detailText) {
    var el = $(id);
    if (!el) { return; }
    el.dataset.state = ok ? 'pass' : 'fail';
    var mark = el.querySelector('.pill-mark');
    if (mark) { mark.textContent = ok ? '✓' : '✕'; }
    var stateEl = el.querySelector('.pill-state');
    if (stateEl) { stateEl.textContent = stateText; }
    var detailEl = el.querySelector('.pill-copy small');
    if (detailEl) { detailEl.textContent = detailText; }
  }

  function applySeal(verdict, word, sub) {
    if (!dom.seal) { return; }
    dom.seal.dataset.verdict = verdict;
    dom.sealVerdict.textContent = word;
    dom.sealSub.textContent = sub;
    if (verdict !== state.lastSeal && verdict !== 'loading' && state.lastSeal !== 'init') {
      dom.seal.classList.remove('seal-pop');
      void dom.seal.offsetWidth;
      dom.seal.classList.add('seal-pop');
      window.setTimeout(function () { dom.seal.classList.remove('seal-pop'); }, 720);
    }
    state.lastSeal = verdict;
  }

  function setDockBusy(display) {
    if (!dom.dockTitle) { return; }
    if (display && display.tamper) {
      dom.dockTitle.textContent = 'In-memory forgery';
      dom.dockSub.textContent = 'forged copy · ' + display.tamper.kind;
    } else if (display && display.label) {
      dom.dockTitle.textContent = 'Verifying…';
      dom.dockSub.textContent = display.label;
    }
  }

  /* ------------------------------------------------------------------ */
  /* Top-level renders                                                   */
  /* ------------------------------------------------------------------ */

  function renderAll() {
    if (!state.report || !state.display) { return; }
    renderHero();
    renderDock();
    renderSeal();
    renderLayers();
    renderCast();
    renderWitnesses();
    renderCheckLedger();
    renderSceneNav();
    renderScene();
    renderTamperLab();
    renderPin();
  }

  function renderHero() {
    var bundle = state.display.bundle;
    var receipt = bundle.receipt || {};
    var proof = bundle.proof || {};
    var head = proof.snapshot && proof.snapshot.head;
    setTextWithTitle(dom.heroReceipt, receipt.id ? short(receipt.id, 16) : '—', receipt.id || '');
    setTextWithTitle(dom.heroProof, head ? short(head, 16) : '—', head || '');
    var source = state.display.tamper ? 'forgery · ' + state.display.tamper.kind : (state.loaded ? state.loaded.label : '—');
    setTextWithTitle(dom.heroSource, source, source);
    setTextWithTitle(dom.heroMode, state.report.mode === 'pinned' ? 'pinned' : 'self-consistent', state.report.mode === 'pinned' ? 'Ledger key pinned out of band' : 'No key pinned — embedded-key consistency only');
  }

  function renderDock() {
    var loaded = state.loaded;
    var display = state.display;
    if (!loaded || !display) { return; }
    if (display.tamper) {
      dom.dockTitle.textContent = 'In-memory forgery';
      dom.dockSub.textContent = 'a cloned copy of ' + loaded.label + ' · ' + display.tamper.kind;
    } else {
      dom.dockTitle.textContent = loaded.title || 'Loaded bundle';
      var sub = loaded.label;
      if (loaded.kind === 'clean') { sub += ' · authentic sample'; }
      else if (loaded.kind === 'tampered') { sub += ' · tampered twin'; }
      else { sub += ' · uploaded file'; }
      dom.dockSub.textContent = sub;
    }
  }

  function renderSeal() {
    var report = state.report;
    var total = report.checks.length;
    var failed = report.checks.filter(function (check) { return !check.ok; });
    if (report.valid) {
      applySeal('valid', 'ACCEPTED', 'two witnesses agree');
    } else {
      applySeal('invalid', 'REJECTED', failed.length + ' of ' + total + ' checks failed');
    }
  }

  function renderLayers() {
    var report = state.report;
    var wasm = report.wasm || {};
    if (report.ledgerValid) {
      setLayerResult('layerLedger', true, 'VERIFIED', 'qat_verify.wasm · ' + (wasm.records === null || wasm.records === undefined ? '?' : wasm.records) + ' record(s) · ' + fmtMs(wasm.ms));
    } else {
      setLayerResult('layerLedger', false, 'REJECTED', 'qat_verify.wasm · ' + (wasm.ran ? 'proof rejected' : 'did not run'));
    }
    if (report.recomputedValid) {
      setLayerResult('layerJs', true, 'PASSED', 'WebCrypto SHA-256 · ' + report.jsChecks.passed + '/' + report.jsChecks.total + ' checks');
    } else {
      setLayerResult('layerJs', false, 'FAILED', (report.jsChecks.total - report.jsChecks.passed) + ' of ' + report.jsChecks.total + ' independent checks failed');
    }
  }

  function effectRecomputeStatus(index) {
    var bundle = state.display.bundle;
    var report = state.report;
    var receipt = bundle.receipt || {};
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var effect = effects[index] || {};
    var rec = report.derived && Array.isArray(report.derived.decision && report.derived.decision.effects) ? report.derived.decision.effects[index] : null;
    var policyOk = !!rec && rec.allowed === effect.allowed && sameJson(rec.reasons, Array.isArray(effect.reasons) ? effect.reasons : []);
    var observed = report.derived && Array.isArray(report.derived.diff) ? report.derived.diff[index] : null;
    var factsOk = !!observed &&
      observed.kind === effect.kind &&
      observed.path === effect.path &&
      sameJson(observed.before === undefined ? null : observed.before, effect.before === undefined ? null : effect.before) &&
      sameJson(observed.after === undefined ? null : observed.after, effect.after === undefined ? null : effect.after) &&
      observed.bytes_changed === effect.bytes_changed;
    return { policyOk: policyOk, factsOk: factsOk, all: policyOk && factsOk };
  }

  function renderCast() {
    var bundle = state.display.bundle;
    var report = state.report;
    var receipt = bundle.receipt || {};
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var currentScene = state.scenes[state.scene];
    dom.castList.replaceChildren();

    if (!effects.length) {
      dom.castList.appendChild(h('div', { class: 'cast-empty', text: 'No file effects were observed in this transaction.' }));
    }

    effects.forEach(function (effect, index) {
      var e = effect && typeof effect === 'object' ? effect : {};
      var status = effectRecomputeStatus(index);
      var previewSource = e.preview_after !== undefined && e.preview_after !== null ? e.preview_after : e.preview_before;
      var previewText = typeof previewSource === 'string' ? previewSource.replace(/\r\n/g, '\n').replace(/\r/g, '\n') : null;
      var previewSnippet = previewText ? previewText.slice(0, 120).replace(/\n/g, ' ⏎ ') + (previewText.length > 120 ? '…' : '') : null;
      var allowed = e.allowed === true;
      var item = h('button', {
        type: 'button',
        class: 'cast-item',
        dataset: { effectIndex: String(index) },
        title: 'Jump to effect ' + pad2(index + 1),
        on: { click: function () { stopPlay(); gotoScene(2 + index); } }
      },
        h('span', { class: 'cast-row' },
          badge(e.kind || 'effect', 'badge-' + (e.kind || 'neutral')),
          h('span', { class: 'cast-path', text: e.path || '(no path)' })
        ),
        previewSnippet ? h('span', { class: 'cast-preview', text: previewSnippet }) : null,
        h('span', { class: 'cast-meta' },
          badge(allowed ? 'allowed' : 'blocked', allowed ? 'badge-allow' : 'badge-block'),
          h('span', { text: fmtBytes(e.bytes_changed) + ' changed' }),
          h('span', { class: status.all ? '' : 'cell-bad', text: status.all ? 'recomputed ✓' : 'recompute mismatch' })
        )
      );
      if (currentScene && currentScene.kind === 'effect' && currentScene.index === index) {
        item.setAttribute('aria-current', 'true');
      }
      dom.castList.appendChild(item);
    });

    var decision = receipt.decision || {};
    var commit = receipt.commit || {};
    var totalBytes = effects.reduce(function (sum, e) { return sum + (e && typeof e.bytes_changed === 'number' ? e.bytes_changed : 0); }, 0);
    var exitCode = receipt.execution && receipt.execution.exit_code;
    dom.castOutcome.textContent = outcomeWord(decision.outcome);
    dom.castOutcome.dataset.outcome = decision.outcome || '';
    dom.castSummary.textContent = effects.length + ' file effect' + (effects.length === 1 ? '' : 's') + ' · ' + fmtInt(totalBytes) + ' bytes changed · exit ' + (exitCode === null || exitCode === undefined ? '—' : exitCode);
    dom.castCommit.textContent = 'Commit: ' + String(commit.status || '—') + (commit.requested ? ' (requested)' : ' (not requested)') + ' · ' + fmtInt(commit.files_written) + ' written / ' + fmtInt(commit.files_deleted) + ' deleted';
  }

  function renderWitnesses() {
    var report = state.report;
    var wasm = report.wasm || {};
    var derived = report.derived || {};
    var wasmReadout = dom.wasmReadout;
    wasmReadout.replaceChildren();
    if (wasm.ran) {
      wasmReadout.appendChild(readoutLine('qat_verify.wasm', (wasm.ok ? 'valid · ' : 'rejected · ') + (wasm.records === null || wasm.records === undefined ? '?' : wasm.records) + ' records', wasm.ok ? 'ok' : 'bad'));
      wasmReadout.appendChild(readoutLine('ledger checks', (wasm.checksPassed === null || wasm.checksPassed === undefined ? '—' : wasm.checksPassed) + ' / ' + (wasm.checksTotal === null || wasm.checksTotal === undefined ? '—' : wasm.checksTotal) + ' pass', wasm.ok ? 'ok' : 'bad'));
      wasmReadout.appendChild(readoutLine('records', (wasm.recordsPassed === null || wasm.recordsPassed === undefined ? '—' : wasm.recordsPassed) + ' / ' + (wasm.recordsTotal === null || wasm.recordsTotal === undefined ? '—' : wasm.recordsTotal) + ' verified', wasm.ok ? 'ok' : 'bad'));
      wasmReadout.appendChild(readoutLine('latency', fmtMs(wasm.ms) + ' · ' + fmtInt(wasm.wasmBytes) + ' B wasm', 'gold'));
      wasmReadout.appendChild(readoutLine('ledger key', short(wasm.key, 16), 'gold'));
    } else {
      wasmReadout.appendChild(readoutLine('qat_verify.wasm', 'did not run', 'bad'));
      wasmReadout.appendChild(readoutLine('reason', wasm.error ? String(wasm.error).slice(0, 120) : 'no report', 'bad'));
    }

    var jsReadout = dom.jsReadout;
    jsReadout.replaceChildren();
    jsReadout.appendChild(readoutLine('receipt id', derived.receiptId && derived.receiptId.ok ? short(derived.receiptId.computed, 16) : 'MISMATCH', derived.receiptId && derived.receiptId.ok ? 'ok' : 'bad'));
    jsReadout.appendChild(readoutLine('policy hash', derived.policyHash && derived.policyHash.ok ? short(derived.policyHash.computed, 16) : 'MISMATCH', derived.policyHash && derived.policyHash.ok ? 'ok' : 'bad'));
    jsReadout.appendChild(readoutLine('tree roots', (derived.treeBefore && derived.treeBefore.ok && derived.treeAfter && derived.treeAfter.ok) ? 'before + after match' : 'MISMATCH', (derived.treeBefore && derived.treeBefore.ok && derived.treeAfter && derived.treeAfter.ok) ? 'ok' : 'bad'));
    jsReadout.appendChild(readoutLine('effect root', derived.effectRoot && derived.effectRoot.ok ? short(derived.effectRoot.computed, 16) : 'MISMATCH', derived.effectRoot && derived.effectRoot.ok ? 'ok' : 'bad'));
    var recomputed = derived.decision && derived.decision.recomputed;
    jsReadout.appendChild(readoutLine('verdict', recomputed ? outcomeWord(recomputed.outcome) + ' ' + JSON.stringify(recomputed.reasons) : '—', derived.decision && derived.decision.ok ? 'ok' : 'bad'));
    jsReadout.appendChild(readoutLine('commit', derived.commit ? (derived.commit.ok ? 'consistent' : 'INCONSISTENT') : '—', derived.commit && derived.commit.ok ? 'ok' : 'bad'));
    var bindings = layerCounts(report).binding;
    jsReadout.appendChild(readoutLine('bindings', bindings.passed + ' / ' + bindings.total + ' pass', bindings.passed === bindings.total ? 'ok' : 'bad'));
  }

  function renderCheckLedger() {
    var report = state.report;
    var groups = [
      { layer: 'ledger', tag: 'SIGNED LEDGER', title: 'Authenticated by qat_verify.wasm', note: 'Ed25519 · BLAKE3 · hash chain · snapshot mirrors · bundle seal' },
      { layer: 'js', tag: 'RECOMPUTED', title: 'Recomputed here with WebCrypto SHA-256', note: 'Built from the bundle alone — no Rust, no server' },
      { layer: 'binding', tag: 'BINDINGS', title: 'Bindings & anchors — the join between the two', note: 'The signed nodes must commit to exactly this receipt' }
    ];
    var counts = layerCounts(report);
    dom.checkGroups.replaceChildren();

    groups.forEach(function (group) {
      var checks = report.checks.filter(function (check) { return check.layer === group.layer; });
      if (!checks.length) { return; }
      var passed = checks.filter(function (check) { return check.ok; }).length;
      var groupEl = h('section', { class: 'check-group', dataset: { layer: group.layer } },
        h('div', { class: 'check-group-head' },
          h('span', { class: 'layer-tag ' + group.layer, text: group.tag }),
          h('span', { class: 'check-group-title', text: group.title }),
          h('span', { class: 'check-group-note', text: group.note }),
          h('span', { class: 'check-count' + (passed === checks.length ? '' : ' bad'), text: passed + ' / ' + checks.length + ' pass' })
        ),
        h('ul', { class: 'check-list' }, checks.map(function (check) {
          return h('li', { class: 'check-row', dataset: { checkId: check.id, ok: check.ok ? 'true' : 'false' } },
            h('span', { class: 'check-icon', attrs: { 'aria-hidden': 'true' }, text: check.ok ? '✓' : '✕' }),
            h('div', {},
              h('div', { class: 'check-name' }, check.title || check.id, check.ok ? null : h('span', { class: 'sr-only', text: ' — failed' })),
              h('p', { class: 'check-detail', text: check.detail })
            ),
            h('code', { class: 'check-code', text: check.id })
          );
        }))
      );
      dom.checkGroups.appendChild(groupEl);
    });

    var total = report.checks.length;
    var failed = report.checks.filter(function (check) { return !check.ok; });
    dom.checkSummary.dataset.state = report.valid ? 'pass' : 'fail';
    if (report.valid) {
      dom.checkSummary.textContent = 'All ' + total + ' checks pass — signed ledger ' + counts.ledger.passed + '/' + counts.ledger.total + ', recomputed here ' + counts.js.passed + '/' + counts.js.total + ', bindings ' + counts.binding.passed + '/' + counts.binding.total + '.';
    } else {
      dom.checkSummary.textContent = failed.length + ' of ' + total + ' checks failed — ' + failed.map(function (check) { return check.id; }).join(', ') + '.' +
        (report.ledgerValid ? ' The signed proof verified; forged content or a broken binding was caught by this page.' : ' qat_verify.wasm rejected the signed ledger proof.');
    }
  }

  /* ------------------------------------------------------------------ */
  /* Scene model + navigation                                            */
  /* ------------------------------------------------------------------ */

  function buildScenes(bundle) {
    var receipt = bundle && bundle.receipt ? bundle.receipt : {};
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var scenes = [];
    scenes.push({ kind: 'before', chapterKey: 'before', chapter: 'Before', label: 'Before the curtain' });
    scenes.push({ kind: 'trial', chapterKey: 'trial', chapter: 'Trial', label: 'The trial runs off-stage' });
    effects.forEach(function (effect, index) {
      var e = effect && typeof effect === 'object' ? effect : {};
      scenes.push({
        kind: 'effect',
        index: index,
        chapterKey: 'effects',
        chapter: 'Effects',
        label: 'Effect ' + pad2(index + 1) + ' — ' + String(e.kind || 'effect') + ' ' + String(e.path || '')
      });
    });
    scenes.push({ kind: 'verdict', chapterKey: 'verdict', chapter: 'Verdict', label: 'The policy verdict' });
    scenes.push({ kind: 'commit', chapterKey: 'commit', chapter: 'Commit', label: 'The commit' });
    scenes.push({ kind: 'seal', chapterKey: 'seal', chapter: 'Seal', label: 'Sealed into the ledger' });
    return scenes;
  }

  function renderSceneNav() {
    var chapters = [];
    state.scenes.forEach(function (scene, index) {
      var last = chapters[chapters.length - 1];
      if (!last || last.key !== scene.chapterKey) {
        chapters.push({ key: scene.chapterKey, label: scene.chapter, start: index });
      }
    });
    dom.chapters.replaceChildren();
    chapters.forEach(function (chapter) {
      dom.chapters.appendChild(h('button', {
        type: 'button',
        class: 'chapter',
        dataset: { scene: String(chapter.start), chapterKey: chapter.key },
        title: 'Jump to ' + chapter.label,
        text: chapter.label,
        on: { click: function () { stopPlay(); gotoScene(chapter.start); } }
      }));
    });
    dom.scrubber.min = '0';
    dom.scrubber.max = String(Math.max(0, state.scenes.length - 1));
    updateNav();
  }

  function updateNav() {
    var total = state.scenes.length;
    if (!total) { return; }
    var scene = state.scenes[state.scene];
    dom.sceneCount.textContent = 'Scene ' + (state.scene + 1) + ' / ' + total;
    dom.scrubber.value = String(state.scene);
    dom.scrubber.style.setProperty('--progress', total > 1 ? ((state.scene / (total - 1)) * 100).toFixed(2) + '%' : '100%');
    dom.sceneHint.textContent = 'Scene ' + (state.scene + 1) + ' of ' + total + ' · ' + scene.label;
    Array.prototype.forEach.call(dom.chapters.children, function (button) {
      if (button.dataset.chapterKey === scene.chapterKey) { button.setAttribute('aria-current', 'true'); }
      else { button.removeAttribute('aria-current'); }
    });
    Array.prototype.forEach.call(dom.castList.querySelectorAll('.cast-item'), function (item) {
      if (scene.kind === 'effect' && Number(item.dataset.effectIndex) === scene.index) { item.setAttribute('aria-current', 'true'); }
      else { item.removeAttribute('aria-current'); }
    });
  }

  function gotoScene(index) {
    var total = state.scenes.length;
    if (!total) { return; }
    var next = Math.max(0, Math.min(total - 1, Number(index) || 0));
    if (next === state.scene) { updateNav(); return; }
    state.scene = next;
    renderScene();
  }

  function renderScene() {
    var scene = state.scenes[state.scene];
    if (!scene || !dom.sceneBody) { return; }
    dom.stageCard.dataset.tone = state.report && !state.report.valid ? 'invalid' : 'neutral';
    var nodes = [];
    if (state.report && !state.report.valid) { nodes.push(buildStageAlert()); }
    nodes.push(buildSceneNode(scene));
    dom.sceneBody.replaceChildren();
    nodes.forEach(function (node) { dom.sceneBody.appendChild(node); });
    dom.sceneBody.classList.remove('scene-enter');
    void dom.sceneBody.offsetWidth;
    dom.sceneBody.classList.add('scene-enter');
    updateNav();
  }

  async function reApplyPin() {
    var startedAt = Date.now();
    await reVerify();
    updatePinUi(Date.now() - startedAt);
  }

  function updatePinUi() {
    var pin = state.pin;
    if (!pin) {
      dom.pinStatus.dataset.state = '';
      dom.pinStatus.textContent = 'Mode: self-consistent (no key pinned).';
      return;
    }
    var check = checkOf(state.report, 'key-pin');
    var validFormat = /^[0-9a-fA-F]{64}$/.test(pin);
    if (check && check.ok) {
      dom.pinStatus.dataset.state = 'ok';
      dom.pinStatus.textContent = 'Pinned mode: the signed proof matches the key you supplied.';
    } else if (check) {
      dom.pinStatus.dataset.state = 'bad';
      dom.pinStatus.textContent = 'Pinned mode: MISMATCH — ' + check.detail + (validFormat ? '' : ' (That is not a 64-character hex key either.)');
    } else {
      dom.pinStatus.dataset.state = 'warn';
      dom.pinStatus.textContent = 'Pinned mode: applying…';
    }
  }

  function renderPin() {
    if (dom.keyPin && document.activeElement !== dom.keyPin && dom.keyPin.value !== state.pin) {
      dom.keyPin.value = state.pin;
    }
    if (dom.keyPin) {
      if (state.pin && !/^[0-9a-fA-F]{64}$/.test(state.pin)) { dom.keyPin.setAttribute('aria-invalid', 'true'); }
      else { dom.keyPin.removeAttribute('aria-invalid'); }
    }
    updatePinUi();
  }

  /* ------------------------------------------------------------------ */
  /* Stage alert                                                         */
  /* ------------------------------------------------------------------ */

  function buildStageAlert() {
    var report = state.report;
    var failed = report.checks.filter(function (check) { return !check.ok; });
    var ids = failed.map(function (check) { return check.id; });
    var text;
    if (ids.length === 1 && ids[0] === 'key-pin') {
      text = 'The proof itself is self-consistent, but the ledger key does not match the key you pinned. Treat the signer’s identity as unproven.';
    } else if (!report.ledgerValid) {
      text = 'qat_verify.wasm rejected the signed ledger proof, so the story below is unauthenticated.';
    } else if (ids.length === 1 && ids[0] === 'harness') {
      text = 'The verification harness threw an error; treat this bundle as unchecked.';
    } else {
      text = 'The signed ledger proof itself verified, but the receipt or its bindings do not match what was signed.';
    }
    return h('div', { class: 'stage-alert', attrs: { role: 'alert' } },
      h('span', { class: 'alert-mark', attrs: { 'aria-hidden': 'true' }, text: '!' }),
      h('div', {},
        h('strong', { text: 'Evidence disputed. ' }),
        'Failed checks: ',
        h('code', { text: ids.join(', ') || 'unknown' }),
        '. ' + text + ' The stage shows the bundle as it was handed in — previews are signed display hints, not verified facts.'
      )
    );
  }

  /* ------------------------------------------------------------------ */
  /* Scene builders                                                      */
  /* ------------------------------------------------------------------ */

  function buildSceneNode(scene) {
    switch (scene.kind) {
      case 'before': return buildBeforeScene();
      case 'trial': return buildTrialScene();
      case 'effect': return buildEffectScene(scene.index);
      case 'verdict': return buildVerdictScene();
      case 'commit': return buildCommitScene();
      case 'seal': return buildSealScene();
      default: return h('div', { class: 'scene-content' }, h('p', { class: 'scene-lead', text: 'Unknown scene.' }));
    }
  }

  function manifestPanel(tree, files, changeKinds) {
    var head = h('div', { class: 'manifest-head' },
      h('span', { text: 'tree_before · ' + files.length + ' file' + (files.length === 1 ? '' : 's') }),
      h('span', { text: '◆ marks a file that changes' })
    );
    var panel = h('div', { class: 'manifest' }, head);
    if (!files.length) {
      panel.appendChild(h('div', { class: 'manifest-empty', text: 'The manifest is empty — no observable files existed before the trial.' }));
      return panel;
    }
    files.forEach(function (entry) {
      if (!entry || typeof entry !== 'object') { return; }
      var kind = changeKinds.get(entry.path);
      panel.appendChild(h('div', { class: 'manifest-row' + (kind ? ' is-change' : '') },
        h('span', { class: 'file-path', text: entry.path || '(no path)', title: entry.path || '' }),
        h('span', { class: 'file-meta', text: fmtBytes(entry.size) }),
        h('span', { class: 'file-sha', text: short(entry.sha256, 14), title: entry.sha256 || '' }),
        h('span', { class: 'file-tag' + (kind ? ' will-change' : ''), text: kind ? '◆ ' + kind : 'untouched' })
      ));
    });
    return panel;
  }

  function buildBeforeScene() {
    var bundle = state.display.bundle;
    var report = state.report;
    var tree = bundle.tree_before || {};
    var files = Array.isArray(tree.files) ? tree.files : [];
    var effects = Array.isArray(bundle.receipt && bundle.receipt.effects) ? bundle.receipt.effects : [];
    var changeKinds = new Map();
    effects.forEach(function (effect) { if (effect && typeof effect.path === 'string') { changeKinds.set(effect.path, effect.kind); } });
    var derived = report.derived || {};
    var rootOk = !!(derived.treeBefore && derived.treeBefore.ok);
    return h('div', { class: 'scene-content' },
      h('p', { class: 'scene-kicker' }, 'Act I', h('span', { class: 'sep', text: '·' }), 'the workspace before'),
      h('h3', { class: 'scene-title', text: 'Before the curtain' }),
      h('p', { class: 'scene-lead' }, 'Aegis snapshots the workspace and copies it into a trial sandbox. Only files the policy can see are in the manifest — secrets, ', h('code', { text: '.git' }), ' and build output are excluded. Nothing here has changed yet; every effect that follows must be derivable from these entries and the after-tree.'),
      factGrid([
        mkFact('Files in tree_before', fmtInt(tree.file_count)),
        mkFact('Total size', fmtBytes(tree.total_bytes)),
        mkFact('tree_before root — recomputed here', derived.treeBefore && derived.treeBefore.root ? mkHash(derived.treeBefore.root, { bad: !rootOk }) : '—', { wide: true })
      ]),
      manifestPanel(tree, files, changeKinds),
      h('p', { class: 'scene-footnote', text: 'Root = SHA-256("qat-aegis/tree/v1\\n" + canonical JSON of the manifest). Recomputed in this tab and compared with receipt.before_root. File sha256/blake3 digests are signed manifest facts; the file bytes themselves are not in the bundle.' })
    );
  }

  function buildTrialScene() {
    var receipt = (state.display.bundle && state.display.bundle.receipt) || {};
    var op = receipt.operation || {};
    var ex = receipt.execution || {};
    var conf = receipt.confinement || {};
    var denials = Array.isArray(ex.sandbox_denials) ? ex.sandbox_denials : [];
    var exitCode = ex.exit_code;
    var exitText = exitCode === null || exitCode === undefined ? '— (no exit code)' : String(exitCode);
    var hasPreview = typeof ex.stdout_preview === 'string' || typeof ex.stderr_preview === 'string';

    var outputRows = [
      ['exit_code', exitText, exitCode === 0 ? 'is-ok' : ''],
      ['timed_out', ex.timed_out ? 'true' : 'false', ex.timed_out ? 'is-bad' : ''],
      ['duration_ms', fmtInt(ex.duration_ms), ''],
      ['stdout_sha256', ex.stdout_sha256 || '—', ''],
      ['stderr_sha256', ex.stderr_sha256 || '—', ''],
      ['stdout / stderr bytes', fmtInt(ex.stdout_bytes) + ' / ' + fmtInt(ex.stderr_bytes), ''],
      ['sandbox_denials', denials.length ? denials.join(', ') : 'none recorded', '']
    ];

    var detail = h('div', { class: 'detail-grid' },
      detailCard('Operation identity', kvList([
        ['program', op.program || '—'],
        ['argv_count', op.argv_count === null || op.argv_count === undefined ? '—' : fmtInt(op.argv_count)],
        ['argv_sha256', op.argv_sha256 || '—']
      ])),
      detailCard('Execution facts', kvList(outputRows)),
      detailCard('Confinement — a signed claim', kvList([
        ['backend', conf.backend || '—'],
        ['enforced', conf.enforced === true ? 'true' : 'false', conf.enforced === true ? 'is-ok' : 'is-bad'],
        ['policy_id', conf.policy_id || '—'],
        ['denial_reporting', conf.denial_reporting === true ? 'true' : 'false']
      ])),
      detailCard('Timing & workspace', kvList([
        ['actor', receipt.actor || '—'],
        ['recorded_at', fmtTime(receipt.created_at_us)],
        ['workspace', receipt.workspace && receipt.workspace.label ? receipt.workspace.label : '—'],
        ['path_sha256', receipt.workspace && receipt.workspace.path_sha256 ? receipt.workspace.path_sha256 : '—'],
        ['confinement notes', (Array.isArray(conf.notes) ? conf.notes.length : 0) + ' note(s)']
      ]))
    );

    var notes = Array.isArray(conf.notes) ? conf.notes : [];
    var folds = [];
    if (notes.length) {
      folds.push(fold('Confinement notes (' + notes.length + ')', h('ul', { class: 'rule-list' }, notes.map(function (note) { return h('li', { text: String(note) }); }))));
    }
    if (hasPreview) {
      folds.push(fold('Signed output previews', kvList([
        ['stdout_preview', typeof ex.stdout_preview === 'string' ? ex.stdout_preview : '—'],
        ['stderr_preview', typeof ex.stderr_preview === 'string' ? ex.stderr_preview : '—']
      ])));
    }

    return h('div', { class: 'scene-content' },
      h('p', { class: 'scene-kicker' }, 'Act II', h('span', { class: 'sep', text: '·' }), 'the trial runs off-stage'),
      h('h3', { class: 'scene-title', text: 'The trial runs off-stage' }),
      h('p', { class: 'scene-lead' }, 'The command runs inside the trial copy under whatever confinement the receipt records. The real workspace is not touched during the trial. Exit code, timeout, duration and output digests are signed facts; the output bytes themselves are not in the bundle.'),
      factGrid([
        mkFact('Program', op.program || '—', { mono: true }),
        mkFact('Exit code', exitText, { ok: exitCode === 0, bad: exitCode !== 0 }),
        mkFact('Duration', fmtInt(ex.duration_ms) + ' ms'),
        mkFact('Actor', receipt.actor || '—'),
        mkFact('Recorded', fmtTime(receipt.created_at_us)),
        mkFact('Confinement', conf.backend || '—', { bad: conf.enforced !== true })
      ]),
      detail,
      folds.length ? folds : null,
      h('p', { class: 'scene-footnote', text: 'OS confinement is real only when confinement.enforced is true. Without it, Aegis still observes effects inside the trial copy, but cannot stop effects outside it.' })
    );
  }

  /* ---- before/after previews ---- */

  function splitPreviewLines(text) {
    var normal = String(text).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    var lines = normal.split('\n');
    if (lines.length > 1 && lines[lines.length - 1] === '') { lines.pop(); }
    return lines;
  }

  /* Line-level LCS so changed lines can be shaded in each pane. The previews
   * are signed display hints; shading is a reading aid, not a verified fact. */
  function computeDiffMarks(beforeText, afterText) {
    var beforeLines = beforeText === null ? null : splitPreviewLines(beforeText);
    var afterLines = afterText === null ? null : splitPreviewLines(afterText);
    var removed = new Set();
    var added = new Set();
    var i;
    if (beforeLines && afterLines) {
      var n = beforeLines.length;
      var m = afterLines.length;
      if (n * m > 250000) {
        for (i = 0; i < n; i++) { removed.add(i); }
        for (i = 0; i < m; i++) { added.add(i); }
      } else {
        var dp = [];
        for (i = 0; i <= n; i++) { dp.push(new Uint32Array(m + 1)); }
        for (i = n - 1; i >= 0; i--) {
          for (var j = m - 1; j >= 0; j--) {
            dp[i][j] = beforeLines[i] === afterLines[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
          }
        }
        i = 0;
        var k = 0;
        while (i < n && k < m) {
          if (beforeLines[i] === afterLines[k]) { i++; k++; }
          else if (dp[i + 1][k] >= dp[i][k + 1]) { removed.add(i); i++; }
          else { added.add(k); k++; }
        }
        while (i < n) { removed.add(i); i++; }
        while (k < m) { added.add(k); k++; }
      }
    } else if (afterLines && !beforeLines) {
      for (i = 0; i < afterLines.length; i++) { added.add(i); }
    } else if (beforeLines && !afterLines) {
      for (i = 0; i < beforeLines.length; i++) { removed.add(i); }
    }
    return { beforeLines: beforeLines, afterLines: afterLines, removed: removed, added: added };
  }

  function buildPreviewPane(side, effect, marks) {
    var isBefore = side === 'before';
    var digest = isBefore ? effect.before : effect.after;
    var hasDigest = digest !== null && digest !== undefined && typeof digest === 'object';
    var text = isBefore ? effect.preview_before : effect.preview_after;
    var hasText = typeof text === 'string';

    var head = h('div', { class: 'pane-head' },
      h('span', { class: 'pane-tag', text: isBefore ? 'BEFORE' : 'AFTER' }),
      h('span', { class: 'pane-meta', text: hasDigest ? 'sha256 ' + short(digest.sha256, 10) + ' · ' + fmtBytes(digest.bytes) : (isBefore ? 'not in tree_before' : 'not in tree_after') }),
      h('span', { class: 'pane-hint', text: 'signed hint', attrs: { title: 'Preview text is a signed display hint: covered by the receipt id and ledger signature, but not recomputable from tree hashes.' } })
    );

    var body;
    if (!hasDigest) {
      body = h('div', { class: 'pane-body pane-empty' },
        h('span', { class: 'empty-mark', attrs: { 'aria-hidden': 'true' }, text: '∅' }),
        h('strong', { text: isBefore ? 'Not in tree_before' : 'Not in tree_after' }),
        h('span', { text: isBefore ? 'This file did not exist before the trial.' : 'This file was removed by the trial.' })
      );
    } else if (!hasText) {
      body = h('div', { class: 'pane-body pane-empty' },
        h('strong', { text: 'Preview not captured' }),
        h('span', { text: 'capture_previews is off, or the content was treated as binary. Only the digest facts are available.' })
      );
    } else {
      var lines = isBefore ? marks.beforeLines : marks.afterLines;
      var marked = isBefore ? marks.removed : marks.added;
      if (!lines) { lines = []; }
      var lineNodes = lines.map(function (line, index) {
        var isMarked = marked.has(index);
        var lineClass = 'code-line' + (isMarked ? (isBefore ? ' is-del' : ' is-add') : '');
        var sign = isMarked ? (isBefore ? '−' : '+') : ' ';
        return h('div', { class: lineClass },
          h('span', { class: 'code-sign', attrs: { 'aria-hidden': 'true' }, text: sign }),
          h('span', { class: 'code-no', attrs: { 'aria-hidden': 'true' }, text: String(index + 1) }),
          h('span', { class: 'code-text', text: line === '' ? ' ' : line })
        );
      });
      if (!lineNodes.length) {
        lineNodes = [h('div', { class: 'code-line' }, h('span', { class: 'code-text', text: '(empty file)' }))];
      }
      body = h('div', { class: 'pane-body', attrs: { role: 'group', 'aria-label': (isBefore ? 'Before' : 'After') + ' preview for ' + String(effect.path || '') } }, lineNodes);
    }

    return h('section', { class: 'pane pane-' + (isBefore ? 'before' : 'after') }, head, body);
  }

  function buildEffectScene(index) {
    var bundle = state.display.bundle;
    var report = state.report;
    var receipt = bundle.receipt || {};
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var effect = effects[index] && typeof effects[index] === 'object' ? effects[index] : {};
    var status = effectRecomputeStatus(index);
    var allowed = effect.allowed === true;
    var kind = String(effect.kind || 'effect');
    var reasons = Array.isArray(effect.reasons) ? effect.reasons : [];

    var beforeText = typeof effect.preview_before === 'string' ? effect.preview_before : null;
    var afterText = typeof effect.preview_after === 'string' ? effect.preview_after : null;
    var marks = computeDiffMarks(beforeText, afterText);

    var lead;
    if (kind === 'created') {
      lead = 'A new file appears in the trial tree. It has no before-state, so its whole content is attested by the after digest. The preview text below is a signed display hint — the recomputable facts are the digests and the byte count.';
    } else if (kind === 'modified') {
      lead = 'The file existed before and changed during the trial. Both digests are pinned by the before- and after-trees; bytes changed is the new size, not the delta. The preview is a signed display hint.';
    } else if (kind === 'deleted') {
      lead = 'The file was present before and is gone after. The before digest is pinned by tree_before; only deletions count as zero written bytes. The preview is a signed display hint.';
    } else {
      lead = 'The receipt records an effect of an unrecognised kind. The recomputed diff and the policy verdict are the checks that count.';
    }

    var badges = h('div', { class: 'badge-row' },
      badge(kind, 'badge-' + kind),
      badge(allowed ? 'allowed' : 'blocked', allowed ? 'badge-allow' : 'badge-block'),
      badge(status.factsOk ? 'facts match trees' : 'tree mismatch', status.factsOk ? 'badge-match' : 'badge-mismatch'),
      badge(status.policyOk ? 'policy recomputed' : 'policy mismatch', status.policyOk ? 'badge-match' : 'badge-mismatch')
    );

    var previews = h('div', { class: 'preview-grid' },
      buildPreviewPane('before', effect, marks),
      buildPreviewPane('after', effect, marks)
    );

    var factStrip = h('div', { class: 'fact-strip' },
      mkFact('Before sha256', effect.before && effect.before.sha256 ? short(effect.before.sha256, 14) + ' · ' + fmtBytes(effect.before.bytes) : 'not present', { mono: !!effect.before }),
      mkFact('After sha256', effect.after && effect.after.sha256 ? short(effect.after.sha256, 14) + ' · ' + fmtBytes(effect.after.bytes) : 'not present', { mono: !!effect.after }),
      mkFact('Bytes changed', fmtInt(effect.bytes_changed), { mono: true }),
      mkFact('Signed policy', allowed ? 'allowed' : 'blocked' + (reasons.length ? ' (' + reasons.join(', ') + ')' : ''), { ok: allowed, bad: !allowed })
    );

    var detailsBody = h('div', {},
      kvList([
        ['before.sha256', effect.before && effect.before.sha256 || '—'],
        ['before.blake3', effect.before && effect.before.blake3 || '—'],
        ['before.bytes', effect.before && effect.before.bytes !== undefined ? fmtInt(effect.before.bytes) : '—'],
        ['after.sha256', effect.after && effect.after.sha256 || '—'],
        ['after.blake3', effect.after && effect.after.blake3 || '—'],
        ['after.bytes', effect.after && effect.after.bytes !== undefined ? fmtInt(effect.after.bytes) : '—'],
        ['bytes_changed', fmtInt(effect.bytes_changed)],
        ['recomputed policy', status.policyOk ? (allowed ? 'allow' : 'block') + ' ' + JSON.stringify(reasons) : 'MISMATCH'],
        ['recomputed diff', status.factsOk ? 'agrees with the tree entries' : 'MISMATCH']
      ])
    );

    return h('div', { class: 'scene-content' },
      h('p', { class: 'scene-kicker' }, 'Act III', h('span', { class: 'sep', text: '·' }), 'effect ' + pad2(index + 1) + ' of ' + pad2(effects.length), h('span', { class: 'sep', text: '·' }), kind),
      h('h3', { class: 'scene-title' }, h('code', { class: 'scene-path', text: effect.path || '(no path)' })),
      badges,
      h('p', { class: 'scene-lead', text: lead }),
      previews,
      h('p', { class: 'pane-caption', text: 'Shaded lines are a reading aid computed from the preview hints. The digests, byte count, diff and verdict are the recomputable facts.' }),
      factStrip,
      fold('Full digests, recomputed diff and signed preview provenance', detailsBody),
      h('p', { class: 'scene-footnote', text: 'Preview text is covered by the receipt id and therefore by the signed transaction node, but it cannot be recomputed from the tree hashes. A forger can change what you read here — and the receipt id, effect root and node bindings will stop matching.' })
    );
  }

  /* ---- verdict scene ---- */

  function buildVerdictScene() {
    var receipt = (state.display.bundle && state.display.bundle.receipt) || {};
    var report = state.report;
    var derived = report.derived || {};
    var decision = receipt.decision || {};
    var recomputed = derived.decision && derived.decision.recomputed ? derived.decision.recomputed : { outcome: null, reasons: [] };
    var recomputedEffects = derived.decision && Array.isArray(derived.decision.effects) ? derived.decision.effects : [];
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var policy = receipt.policy || {};
    var agree = derived.decision && derived.decision.ok === true;
    var isAllow = decision.outcome === 'allow';
    var reasons = Array.isArray(decision.reasons) ? decision.reasons : [];

    var lead = isAllow
      ? 'Every effect sits inside the policy’s write grants and no limit or execution rule fired. The signed receipt records ALLOW with no reasons.'
      : 'At least one effect or execution fact broke the policy. The signed receipt records BLOCK; the reasons below are stable machine-readable codes.';

    var display = h('div', { class: 'verdict-display ' + (isAllow ? 'is-allow' : 'is-block') },
      h('span', { class: 'verdict-word', text: outcomeWord(decision.outcome) }),
      reasons.length
        ? h('div', { class: 'verdict-reasons' }, reasons.map(function (reason) { return h('span', { class: 'verdict-reason', text: String(reason) }); }))
        : h('span', { class: 'verdict-none', text: 'no blocking reasons' })
    );

    var compare = h('div', { class: 'compare' },
      h('div', { class: 'compare-row' },
        h('span', { class: 'compare-label', text: 'Signed verdict' }),
        h('span', { class: 'compare-value', text: JSON.stringify(decision.outcome) + ' ' + JSON.stringify(reasons) }),
        h('span', { class: 'compare-state' }, badge(isAllow ? 'allow' : 'block', isAllow ? 'badge-allow' : 'badge-block'))
      ),
      h('div', { class: 'compare-row' },
        h('span', { class: 'compare-label', text: 'Recomputed here' }),
        h('span', { class: 'compare-value', text: JSON.stringify(recomputed.outcome) + ' ' + JSON.stringify(recomputed.reasons || []) }),
        h('span', { class: 'compare-state' }, badge(agree ? 'match' : 'MISMATCH', agree ? 'badge-match' : 'badge-mismatch'))
      )
    );

    var rows = effects.map(function (effect, index) {
      var e = effect && typeof effect === 'object' ? effect : {};
      var rec = recomputedEffects[index] || null;
      var signedAllowed = e.allowed === true;
      var signedReasons = Array.isArray(e.reasons) ? e.reasons : [];
      var effectAgree = !!rec && rec.allowed === e.allowed && sameJson(rec.reasons, signedReasons);
      return [
        h('code', { text: e.path || '(no path)' }),
        h('span', { class: 'num', text: signedAllowed ? 'allow' : 'block' }),
        h('span', { class: 'num', text: signedReasons.length ? signedReasons.join(', ') : '[]' }),
        h('span', { class: 'num', text: rec ? (rec.allowed ? 'allow' : 'block') : '—' }),
        h('span', { class: 'num', text: rec && rec.reasons && rec.reasons.length ? rec.reasons.join(', ') : '[]' }),
        h('span', { class: effectAgree ? 'cell-ok' : 'cell-bad', text: effectAgree ? 'agree' : 'MISMATCH' })
      ];
    });

    var globMode = derived.caseInsensitive
      ? 'ASCII case-insensitive — the receipt records a Windows confinement backend, mirroring the Rust matcher on Windows.'
      : 'case-sensitive — the receipt does not record a Windows backend.';

    return h('div', { class: 'scene-content' },
      h('p', { class: 'scene-kicker' }, 'Act IV', h('span', { class: 'sep', text: '·' }), 'the policy rules on effects'),
      h('h3', { class: 'scene-title', text: 'The verdict' }),
      h('p', { class: 'scene-lead', text: lead }),
      display,
      compare,
      buildTable(['Effect', 'Signed', 'Signed reasons', 'Recomputed', 'Recomputed reasons', 'Agreement'], rows),
      h('div', { class: 'detail-grid' },
        detailCard('Write grants', h('div', {}, h('div', { class: 'fact-label', text: 'allow_write' }), chipList(policy.allow_write, 'allow'), h('div', { class: 'fact-label', text: 'deny_write — checked first' }), chipList(policy.deny_write, 'deny'))),
        detailCard('Limits & switches', kvList([
          ['allow_delete', policy.allow_delete ? 'true' : 'false'],
          ['max_files_changed', policy.max_files_changed === undefined ? '—' : fmtInt(policy.max_files_changed)],
          ['max_bytes_changed', policy.max_bytes_changed === undefined ? '—' : fmtInt(policy.max_bytes_changed)],
          ['commit_only_on_success', policy.commit_only_on_success ? 'true' : 'false'],
          ['capture_previews', policy.capture_previews ? 'true' : 'false'],
          ['preview_bytes', policy.preview_bytes === undefined ? '—' : fmtInt(policy.preview_bytes)]
        ]))
      ),
      factGrid([
        mkFact('Policy id', policy.id || '—', { mono: true }),
        mkFact('Policy hash — recomputed here', derived.policyHash && derived.policyHash.ok ? short(derived.policyHash.computed, 24) + '…' : 'MISMATCH', { bad: !(derived.policyHash && derived.policyHash.ok) }),
        mkFact('Effects · bytes changed', effects.length + ' · ' + fmtInt(effects.reduce(function (sum, e) { return sum + (e && typeof e.bytes_changed === 'number' ? e.bytes_changed : 0); }, 0)) + ' B'),
        mkFact('Glob case folding', globMode)
      ]),
      h('p', { class: 'scene-footnote', text: 'The verdict is recomputed from the receipt’s own policy, effects and execution facts. If any of those were edited after signing, the receipt id, effect root and node bindings fail as well — which is why the complete check ledger matters, not just this scene.' })
    );
  }

  /* ---- commit scene ---- */

  function buildCommitScene() {
    var receipt = (state.display.bundle && state.display.bundle.receipt) || {};
    var report = state.report;
    var derived = report.derived || {};
    var commit = receipt.commit || {};
    var decision = receipt.decision || {};
    var status = String(commit.status || 'unknown');
    var afterRoot = derived.treeAfter && derived.treeAfter.root ? derived.treeAfter.root : receipt.after_root;
    var postRoot = commit.post_root === null || commit.post_root === undefined ? null : commit.post_root;
    var consistent = !!(derived.commit && derived.commit.ok);

    var narrative;
    if (status === 'committed') {
      narrative = 'The verdict was ALLOW and commit was requested. Aegis applied the allowed effects to the real workspace, re-rooted the tree and compared it with the signed after-tree. The reported post-commit root equals the recomputed after-root, so the commit attests the same effects the proof recorded.';
    } else if (status === 'failed') {
      narrative = 'Commit was requested and allowed, but applying the effects failed. The receipt records the error instead of claiming a commit; no post-commit root is trusted.';
    } else if (status === 'dry_run') {
      narrative = 'The verdict was ALLOW, but commit was not requested: the run was a dry run. The real workspace was never touched.';
    } else if (status === 'blocked') {
      narrative = 'The verdict was BLOCK and commit was not requested. Nothing was written to the real workspace.';
    } else if (status === 'rolled_back') {
      narrative = 'Commit was requested, but the verdict was BLOCK. Aegis did not apply the effects to the real workspace; the transaction stays rolled back.';
    } else {
      narrative = 'The receipt records a commit state of ' + JSON.stringify(status) + '. The consistency check below decides whether that state is legal for the verdict.';
    }

    var railEq;
    if (postRoot === null) { railEq = h('span', { class: 'commit-eq', text: '∅' }); }
    else if (postRoot === afterRoot) { railEq = h('span', { class: 'commit-eq', text: '=' }); }
    else { railEq = h('span', { class: 'commit-eq bad', text: '≠' }); }

    var rail = h('div', { class: 'commit-rail' },
      h('div', { class: 'commit-node' }, h('small', { text: 'after-tree root — recomputed' }), h('code', { text: afterRoot || '—' })),
      h('span', { class: 'commit-arrow', attrs: { 'aria-hidden': 'true' }, text: '→' }),
      h('div', { class: 'commit-node' }, h('small', { text: 'commit post_root — signed' }), postRoot ? h('code', { text: postRoot }) : h('b', { text: 'not reported' })),
      railEq
    );

    var commitCheck = checkOf(report, 'commit-consistency');
    var facts = factGrid([
      mkFact('Commit requested', commit.requested === true ? 'true' : 'false'),
      mkFact('Verdict', outcomeWord(decision.outcome), { ok: decision.outcome === 'allow', bad: decision.outcome !== 'allow' }),
      mkFact('Status', status, { ok: status === 'committed', bad: !consistent }),
      mkFact('Files written', fmtInt(commit.files_written)),
      mkFact('Files deleted', fmtInt(commit.files_deleted)),
      mkFact('post_matches_after', commit.post_matches_after === true ? 'true' : commit.post_matches_after === false ? 'false' : 'not reported', { ok: commit.post_matches_after === true, bad: commit.post_matches_after === false })
    ]);

    var errorRow = commit.error !== null && commit.error !== undefined
      ? mkFact('Commit error', String(commit.error), { wide: true, bad: true })
      : null;

    return h('div', { class: 'scene-content' },
      h('p', { class: 'scene-kicker' }, 'Act V', h('span', { class: 'sep', text: '·' }), 'the commit'),
      h('h3', { class: 'scene-title', text: 'The commit' }),
      h('p', { class: 'scene-lead', text: narrative }),
      facts,
      rail,
      errorRow,
      h('div', { class: 'compare' },
        h('div', { class: 'compare-row' },
          h('span', { class: 'compare-label', text: 'Consistency' }),
          h('span', { class: 'compare-value', text: commitCheck ? commitCheck.detail : 'not checked' }),
          h('span', { class: 'compare-state' }, badge(consistent ? 'consistent' : 'INCONSISTENT', consistent ? 'badge-match' : 'badge-mismatch'))
        )
      ),
      h('p', { class: 'scene-footnote', text: 'Commit is optimistic and best-effort across files, not a crash-atomic filesystem transaction. post_matches_after is the commit stage’s report that the workspace re-rooted to the signed after-tree; this page can only check that the reported root equals the recomputed after-root and that the counts and status are legal.' })
    );
  }

  /* ---- seal scene ---- */

  function hashRow(label, value, ok, computed) {
    return h('div', { class: 'hash-row' },
      h('span', { class: 'hash-label', text: label }),
      h('span', { class: 'hash-code' },
        value === null || value === undefined ? '—' : String(value),
        (ok || !computed) ? null : h('small', { text: 'computed here: ' + String(computed) })
      ),
      h('span', { class: 'hash-state' }, badge(ok ? 'match' : 'MISMATCH', ok ? 'badge-match' : 'badge-mismatch'))
    );
  }

  function chainNodeCard(options) {
    var classes = ['chain-node'];
    if (options.extraClass) { classes.push(options.extraClass); }
    if (!options.good) { classes.push('unverified'); }
    var checkText = options.good ? (options.okText || '✓ signed & bound') : (options.signed ? (options.badText || '✗ binding') : (options.absentText || '✗ unverified'));
    return h('div', { class: classes.join(' ') },
      h('div', { class: 'chain-node-top' },
        h('span', { class: 'chain-kind', text: options.kind || 'node' }),
        h('span', { class: 'chain-id', text: short(options.id, 12), attrs: { title: options.id || '' } }),
        h('span', { class: 'chain-check' + (options.good ? '' : ' bad'), text: checkText })
      ),
      h('div', { class: 'chain-label', text: options.label || '(no label)' })
    );
  }

  function buildWasmDetails() {
    var raw = state.wasmRun && state.wasmRun.report;
    if (!raw) {
      return fold('Inspect the qat_verify.wasm report', h('p', { class: 'method-fine', text: state.wasmError ? 'qat_verify.wasm did not run: ' + state.wasmError : 'No qat_verify.wasm report is available for this bundle.' }));
    }
    var body = [];
    if (raw.error) { body.push(h('p', { class: 'tr-desc', text: String(raw.error) })); }
    var checks = Array.isArray(raw.checks) ? raw.checks : [];
    if (checks.length) {
      body.push(buildTable(['WASM check', 'Result', 'Detail'], checks.map(function (check) {
        return [
          h('code', { text: check.id || '—' }),
          badge(check.ok ? 'ok' : 'fail', check.ok ? 'badge-ok' : 'badge-bad'),
          String(check.detail || '')
        ];
      }), 'wasm-table'));
    }
    var records = Array.isArray(raw.record_reports) ? raw.record_reports : [];
    if (records.length) {
      body.push(h('div', { class: 'detail-head', attrs: { style: 'margin-top:12px' } }, h('span', { text: 'Record replay — ' + records.length + ' record(s)' })));
      body.push(buildTable(['#', 'Seq', 'Type', 'Status', 'Detail'], records.map(function (record) {
        var kind = record.record_type === 'edge' ? 'edge' : String(record.node_kind || record.record_type || 'node');
        var flagged = record.status === 'flagged' || (Array.isArray(record.flags) && record.flags.length);
        var detail = String(record.summary || '');
        if (Array.isArray(record.flags) && record.flags.length) { detail += ' — flags: ' + record.flags.join(', '); }
        if (Array.isArray(record.issues) && record.issues.length) { detail += ' — ' + record.issues.join('; '); }
        return [
          h('span', { class: 'num', text: String(record.position) }),
          h('span', { class: 'num', text: String(record.seq) }),
          h('code', { text: kind }),
          badge(flagged ? 'flagged' : 'ok', flagged ? 'badge-bad' : 'badge-ok'),
          detail
        ];
      }), 'wasm-table'));
    }
    if (!body.length) { body.push(h('p', { class: 'method-fine', text: 'The WASM report contains no per-check or per-record detail.' })); }
    return fold('Inspect the qat_verify.wasm report', h('div', {}, body));
  }

  function buildSealScene() {
    var bundle = state.display.bundle;
    var report = state.report;
    var derived = report.derived || {};
    var receipt = bundle.receipt || {};
    var proof = bundle.proof || {};
    var snapshot = proof.snapshot || {};
    var ledger = bundle.ledger || {};
    var nodes = snapshot.nodes && typeof snapshot.nodes === 'object' ? snapshot.nodes : {};
    var wasm = report.wasm || {};
    var wasmOk = wasm.ok === true;
    var effectNodeIds = Array.isArray(ledger.effect_node_ids) ? ledger.effect_node_ids : [];

    var hashes = h('div', { class: 'hash-list' },
      hashRow('Receipt id', receipt.id, !!(derived.receiptId && derived.receiptId.ok), derived.receiptId && derived.receiptId.computed),
      hashRow('Effect root', receipt.effect_root, !!(derived.effectRoot && derived.effectRoot.ok), derived.effectRoot && derived.effectRoot.computed),
      hashRow('Policy hash', receipt.policy_hash, !!(derived.policyHash && derived.policyHash.ok), derived.policyHash && derived.policyHash.computed),
      hashRow('tree_before root', receipt.before_root, !!(derived.treeBefore && derived.treeBefore.ok), derived.treeBefore && derived.treeBefore.root),
      hashRow('tree_after root', receipt.after_root, !!(derived.treeAfter && derived.treeAfter.ok), derived.treeAfter && derived.treeAfter.root),
      hashRow('Proof head', snapshot.head, isOk(report, 'ledger-anchors'), null)
    );

    function nodeGood(checkId) { return wasmOk && isOk(report, checkId); }

    var chainNodes = [];
    if (effectNodeIds.length) {
      var effectCol = h('div', { class: 'chain-col' });
      effectNodeIds.forEach(function (id, index) {
        var node = nodes[id];
        var label = node && typeof node.label === 'string' ? node.label : 'effect node ' + pad2(index + 1);
        effectCol.appendChild(chainNodeCard({
          kind: node && node.kind ? node.kind : 'patch',
          id: id,
          label: label,
          good: nodeGood('effect-nodes'),
          signed: wasmOk
        }));
      });
      chainNodes.push(effectCol);
      chainNodes.push(h('div', { class: 'chain-arrow', attrs: { 'aria-hidden': 'true' }, text: '→' }));
    }
    var txNode = nodes[ledger.transaction_node_id];
    chainNodes.push(chainNodeCard({
      kind: txNode && txNode.kind ? txNode.kind : 'skill_artifact',
      id: ledger.transaction_node_id || '',
      label: txNode && typeof txNode.label === 'string' ? txNode.label : 'transaction node (missing)',
      good: nodeGood('transaction-node'),
      signed: wasmOk,
      extraClass: 'tx',
      okText: '✓ signed & embedded',
      badText: '✗ binding'
    }));
    chainNodes.push(h('div', { class: 'chain-arrow', attrs: { 'aria-hidden': 'true' }, text: '→' }));
    var decisionNode = nodes[ledger.decision_node_id];
    chainNodes.push(chainNodeCard({
      kind: decisionNode && decisionNode.kind ? decisionNode.kind : 'skill_artifact',
      id: ledger.decision_node_id || '',
      label: (decisionNode && typeof decisionNode.label === 'string' ? decisionNode.label : 'decision node (missing)') + ' · proof head',
      good: nodeGood('decision-node'),
      signed: wasmOk,
      extraClass: 'decision',
      okText: '✓ signed & bound',
      badText: '✗ binding'
    }));

    var wasmFacts = factGrid([
      mkFact('qat_verify.wasm', wasm.ran ? (wasmOk ? 'valid' : 'rejected') : 'not run', { ok: wasmOk, bad: !wasmOk }),
      mkFact('Ledger checks', (wasm.checksPassed === null || wasm.checksPassed === undefined ? '—' : wasm.checksPassed) + ' / ' + (wasm.checksTotal === null || wasm.checksTotal === undefined ? '—' : wasm.checksTotal)),
      mkFact('Records verified', (wasm.recordsPassed === null || wasm.recordsPassed === undefined ? '—' : wasm.recordsPassed) + ' / ' + (wasm.recordsTotal === null || wasm.recordsTotal === undefined ? '—' : wasm.recordsTotal), { ok: wasmOk, bad: !wasmOk }),
      mkFact('Latency', fmtMs(wasm.ms) + (wasm.wasmBytes ? ' · ' + fmtInt(wasm.wasmBytes) + ' B wasm' : '')),
      mkFact('Ledger key', wasm.key ? short(wasm.key, 24) + '…' : '—', { mono: true, wide: true }),
      mkFact('Mode', report.mode === 'pinned' ? 'pinned — key supplied out of band' : 'self-consistent — embedded key only')
    ]);

    return h('div', { class: 'scene-content' },
      h('p', { class: 'scene-kicker' }, 'Act VI', h('span', { class: 'sep', text: '·' }), 'sealed into the ledger'),
      h('h3', { class: 'scene-title', text: 'Sealed into the ledger' }),
      h('p', { class: 'scene-lead' }, 'The receipt was hashed into its content id, then written into signed Sijill nodes: one patch node per effect, a transaction node that embeds the receipt, and a decision node whose id is the proof head. qat_verify.wasm authenticated that ledger; this page tied the signed nodes back to the receipt and the trees.'),
      hashes,
      h('div', { class: 'ledger-chain' }, chainNodes),
      wasmFacts,
      buildWasmDetails(),
      h('p', { class: 'scene-footnote', text: 'The embedded ledger key proves this proof is self-consistent, not who signed it — pin a key you trust in the method section to make an identity claim. Previews, command identity, timestamps and confinement notes sit inside the signed receipt, so the ledger authenticates them, but the trees cannot recompute them.' })
    );
  }

  /* ------------------------------------------------------------------ */
  /* Tamper lab render                                                   */
  /* ------------------------------------------------------------------ */

  function wasmFailureSummary() {
    var raw = state.wasmRun && state.wasmRun.report;
    if (!raw) { return state.wasmError ? 'qat_verify.wasm could not run: ' + state.wasmError : 'qat_verify.wasm did not run.'; }
    var flagged = Array.isArray(raw.record_reports) ? raw.record_reports.filter(function (record) { return record && (record.status === 'flagged' || (Array.isArray(record.flags) && record.flags.length)); }) : [];
    if (flagged.length) {
      return 'qat_verify.wasm flagged ' + flagged.map(function (record) {
        var flags = Array.isArray(record.flags) && record.flags.length ? ' [' + record.flags.join(', ') + ']' : '';
        return 'record #' + record.position + ' (' + (record.record_type || 'record') + ')' + flags;
      }).join('; ') + '.';
    }
    if (raw.first_invalid && raw.first_invalid.reason) { return 'qat_verify.wasm: ' + raw.first_invalid.reason; }
    if (raw.error) { return 'qat_verify.wasm: ' + raw.error; }
    return 'qat_verify.wasm rejected the proof.';
  }

  function renderTamperResult() {
    var report = state.report;
    var tamper = state.display && state.display.tamper;
    if (!tamper || !report) {
      dom.tamperResult.hidden = true;
      dom.tamperResult.replaceChildren();
      return;
    }
    var jsFails = report.checks.filter(function (check) { return check.layer !== 'ledger' && !check.ok; }).map(function (check) { return check.id; });
    var ledgerOk = report.ledgerValid === true;
    var ledgerFailIds = report.checks.filter(function (check) { return check.layer === 'ledger' && !check.ok; }).map(function (check) { return check.id; });

    var jsState = jsFails.length
      ? h('span', { class: 'tr-witness-state', text: 'CAUGHT — ' + jsFails.length + ' check(s) failed' })
      : h('span', { class: 'tr-witness-state ok', text: 'no JS failure' });
    var jsDetail = jsFails.length
      ? h('span', { class: 'tr-witness-detail', text: jsFails.join(', ') })
      : h('span', { class: 'tr-witness-detail', text: 'The JS recomputation and bindings accepted this bundle.' });

    var ledgerState, ledgerDetail;
    if (!ledgerOk) {
      ledgerState = h('span', { class: 'tr-witness-state', text: 'CAUGHT — ledger proof rejected' });
      ledgerDetail = h('span', { class: 'tr-witness-detail', text: wasmFailureSummary() });
    } else if (tamper.kind === 'ledger') {
      ledgerState = h('span', { class: 'tr-witness-state', text: 'INTACT — unexpected' });
      ledgerDetail = h('span', { class: 'tr-witness-detail', text: 'The forged proof still verified; qat_verify.wasm did not catch it.' });
    } else {
      ledgerState = h('span', { class: 'tr-witness-state intact', text: 'INTACT — proof still authentic' });
      ledgerDetail = h('span', { class: 'tr-witness-detail', text: 'The .qat-proof was left untouched, so qat_verify.wasm still accepts it. The forged bundle receipt no longer matches the receipt embedded in the signed transaction node — the JS checks and bindings catch it.' });
    }

    dom.tamperResult.hidden = false;
    dom.tamperResult.replaceChildren(
      h('div', { class: 'tr-head' },
        badge('Forgery applied', 'badge-bad'),
        h('span', { text: 'in memory · ' + (report.valid ? 'NOT caught' : 'rejected') })
      ),
      h('div', { class: 'tr-desc', text: tamper.description }),
      h('div', { class: 'tr-rows' },
        h('div', { class: 'tr-witness' },
          h('span', { class: 'tr-witness-label', text: 'Independent checks · JS + bindings' }),
          jsState,
          jsDetail
        ),
        h('div', { class: 'tr-witness' },
          h('span', { class: 'tr-witness-label', text: 'Signed ledger · qat_verify.wasm' }),
          ledgerState,
          ledgerDetail
        )
      )
    );
  }

  function renderTamperLab() {
    var report = state.report;
    var hasBase = !!state.base;
    var tampered = !!(state.display && state.display.tamper);
    Array.prototype.forEach.call(dom.tamperGrid.querySelectorAll('.tamper-btn'), function (button) {
      button.disabled = !hasBase;
      if (tampered && state.display.tamper.kind === button.dataset.tamper) { button.setAttribute('aria-pressed', 'true'); }
      else { button.removeAttribute('aria-pressed'); }
    });

    var isBaseShown = !tampered && state.loaded && state.display && state.display.bundle === state.loaded.bundle;
    dom.restoreBtn.disabled = !hasBase || isBaseShown;

    if (hasBase && state.loaded) {
      dom.tamperBase.textContent = state.loaded.label + ' · authentic base';
      dom.tamperNote.textContent = tampered
        ? 'Current view: in-memory forgery — ' + state.display.tamper.description + '.'
        : 'Verified base loaded. Pick a forgery to clone it in memory and re-run both witnesses.';
    } else if (state.loaded) {
      dom.tamperBase.textContent = state.loaded.label + ' · does not verify';
      dom.tamperNote.textContent = 'Forgery lab locked — the loaded bundle failed verification. Load the clean sample to try forgeries.';
    } else {
      dom.tamperBase.textContent = 'waiting for a verified sample…';
      dom.tamperNote.textContent = 'The lab unlocks when the loaded bundle verifies.';
    }

    if (tampered) {
      setTamperStatus('Forgery applied in memory — ' + state.display.tamper.description + '. Nothing was uploaded or saved.');
      renderTamperResult();
    } else if (report && !report.valid) {
      setTamperStatus('Forgery lab locked: the loaded bundle is already invalid. Load the clean sample to forge in memory.');
      renderTamperResult();
    } else {
      setTamperStatus('Pick a forgery. The bundle is cloned and re-verified in your browser; nothing is uploaded or written.');
      renderTamperResult();
    }
  }

  /* ------------------------------------------------------------------ */
  /* Playback                                                            */
  /* ------------------------------------------------------------------ */

  function updatePlayUi() {
    dom.playIcon.textContent = state.playing ? '❚❚' : '▶';
    dom.playLabel.textContent = state.playing ? 'Pause' : 'Play';
    dom.btnPlay.setAttribute('aria-pressed', state.playing ? 'true' : 'false');
    dom.stageCard.classList.toggle('is-playing', state.playing);
  }

  function stopPlay() {
    if (state.playTimer) { window.clearInterval(state.playTimer); state.playTimer = null; }
    if (state.playing) {
      state.playing = false;
      if (dom.stageCard) { updatePlayUi(); }
    }
  }

  function play() {
    if (!state.scenes.length || state.playing) { return; }
    if (state.scenes.length <= 1) { return; }
    if (state.scene >= state.scenes.length - 1) {
      state.scene = 0;
      renderScene();
    }
    state.playing = true;
    updatePlayUi();
    state.playTimer = window.setInterval(function () {
      if (state.scene >= state.scenes.length - 1) { stopPlay(); return; }
      state.scene += 1;
      renderScene();
      if (state.scene >= state.scenes.length - 1) { stopPlay(); }
    }, PLAY_MS);
  }

  function togglePlay() {
    if (state.playing) { stopPlay(); }
    else { play(); }
  }

  /* ------------------------------------------------------------------ */
  /* Events                                                              */
  /* ------------------------------------------------------------------ */

  function bindEvents() {
    dom.loadSample.addEventListener('click', function () { loadSample('clean'); });
    dom.loadTampered.addEventListener('click', function () { loadSample('tampered'); });
    dom.chooseBtn.addEventListener('click', function () { dom.fileInput.click(); });
    dom.fileInput.addEventListener('change', function () {
      var file = dom.fileInput.files && dom.fileInput.files[0];
      if (file) { loadFile(file); }
      dom.fileInput.value = '';
    });

    dom.btnFirst.addEventListener('click', function () { stopPlay(); gotoScene(0); });
    dom.btnLast.addEventListener('click', function () { stopPlay(); gotoScene(state.scenes.length - 1); });
    dom.btnPrev.addEventListener('click', function () { stopPlay(); gotoScene(state.scene - 1); });
    dom.btnNext.addEventListener('click', function () { stopPlay(); gotoScene(state.scene + 1); });
    dom.btnPlay.addEventListener('click', togglePlay);
    dom.scrubber.addEventListener('input', function () { stopPlay(); gotoScene(Number(dom.scrubber.value)); });

    dom.heroPlay.addEventListener('click', function (event) {
      event.preventDefault();
      scrollToEl(dom.stageCard || dom.stage, true);
      if (!state.scenes.length) { return; }
      stopPlay();
      state.scene = 0;
      renderScene();
      play();
    });

    Array.prototype.forEach.call(dom.tamperGrid.querySelectorAll('.tamper-btn'), function (button) {
      button.addEventListener('click', function () { applyForgery(button.dataset.tamper); });
    });
    dom.restoreBtn.addEventListener('click', restoreBase);

    dom.pinForm.addEventListener('submit', function (event) {
      event.preventDefault();
      state.pin = dom.keyPin ? dom.keyPin.value.trim() : '';
      if (state.pin && !/^[0-9a-fA-F]{64}$/.test(state.pin)) { dom.keyPin.setAttribute('aria-invalid', 'true'); }
      else if (dom.keyPin) { dom.keyPin.removeAttribute('aria-invalid'); }
      reApplyPin();
    });
    dom.clearPin.addEventListener('click', function () {
      state.pin = '';
      if (dom.keyPin) { dom.keyPin.value = ''; dom.keyPin.removeAttribute('aria-invalid'); }
      reApplyPin();
    });

    /* Drag and drop anywhere on the page. */
    var dragDepth = 0;
    function hasFiles(event) {
      var types = event.dataTransfer && event.dataTransfer.types;
      if (!types) { return false; }
      for (var i = 0; i < types.length; i++) { if (types[i] === 'Files') { return true; } }
      return false;
    }
    window.addEventListener('dragenter', function (event) {
      if (!hasFiles(event)) { return; }
      event.preventDefault();
      dragDepth += 1;
      document.body.classList.add('is-dragging');
    });
    window.addEventListener('dragover', function (event) {
      if (hasFiles(event)) { event.preventDefault(); }
    });
    window.addEventListener('dragleave', function (event) {
      if (!hasFiles(event)) { return; }
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) { document.body.classList.remove('is-dragging'); }
    });
    window.addEventListener('drop', function (event) {
      event.preventDefault();
      dragDepth = 0;
      document.body.classList.remove('is-dragging');
      var files = event.dataTransfer && event.dataTransfer.files ? event.dataTransfer.files : [];
      if (files.length) { loadFile(files[0]); }
    });

    /* Keyboard: arrows scrub, Home/End jump, Space toggles play — unless the
     * user is typing or focused on a control that owns the key. */
    document.addEventListener('keydown', function (event) {
      if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) { return; }
      var target = event.target;
      if (target && target.closest) {
        if (target.closest('input, textarea, select, button, a, [contenteditable="true"]')) { return; }
      }
      if (!state.scenes.length) { return; }
      var key = event.key;
      if (key === 'ArrowLeft') { event.preventDefault(); stopPlay(); gotoScene(state.scene - 1); }
      else if (key === 'ArrowRight') { event.preventDefault(); stopPlay(); gotoScene(state.scene + 1); }
      else if (key === 'Home') { event.preventDefault(); stopPlay(); gotoScene(0); }
      else if (key === 'End') { event.preventDefault(); stopPlay(); gotoScene(state.scenes.length - 1); }
      else if (key === ' ' || key === 'Spacebar') { event.preventDefault(); togglePlay(); }
    });
  }

  /* ------------------------------------------------------------------ */
  /* Init                                                                */
  /* ------------------------------------------------------------------ */

  function cacheDom() {
    [
      'heroPlay', 'heroReceipt', 'heroProof', 'heroSource', 'heroMode', 'seal', 'sealVerdict', 'sealSub',
      'layerLedger', 'layerLedgerDetail', 'layerLedgerState', 'layerJs', 'layerJsDetail', 'layerJsState',
      'dock', 'dockTitle', 'dockSub', 'loadSample', 'loadTampered', 'chooseBtn', 'fileInput', 'sourceStatus', 'globalError',
      'stage', 'stageCard', 'sceneCount', 'sceneBody', 'btnFirst', 'btnPrev', 'btnPlay', 'playIcon', 'playLabel', 'btnNext', 'btnLast',
      'chapters', 'scrubber', 'sceneHint', 'castList', 'castOutcome', 'castSummary', 'castCommit',
      'wasmReadout', 'jsReadout', 'checkSummary', 'checkGroups',
      'tamperBase', 'tamperNote', 'restoreBtn', 'tamperGrid', 'tamperStatus', 'tamperResult',
      'pinForm', 'keyPin', 'applyPin', 'clearPin', 'pinStatus'
    ].forEach(function (id) { dom[id] = $(id); });
  }

  function init() {
    if (!A) {
      var errorEl = $('globalError');
      if (errorEl) { errorEl.hidden = false; errorEl.textContent = 'aegis.js did not load, so this page cannot recompute the proof.'; }
      return;
    }
    cacheDom();
    bindEvents();
    updatePlayUi();

    window.__QAT_AEGIS_THEATRE__ = {
      ready: readyPromise,
      state: state,
      gotoScene: function (index) { stopPlay(); gotoScene(index); },
      play: play,
      stop: stopPlay,
      loadSample: loadSample,
      loadText: loadText,
      applyTamper: applyForgery,
      restore: restoreBase,
      version: 1
    };

    if (location.protocol === 'file:') {
      showGlobalError('This page loads its sample and qat_verify.wasm with fetch(), which browsers block on file:// URLs. Serve the docs/ folder over http — for example: python -m http.server -d docs 8080 — then open http://localhost:8080/aegis.html.');
    }
    loadSample('clean');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
