/*
 * QAT Aegis — independent browser verifier core.
 *
 * One file, no dependencies, no network. Works in a browser (window.QatAegis)
 * and in Node (module.exports) so the exact same code that runs in the proof
 * theatre is exercised by tests/aegis_browser.mjs.
 *
 * What this file does — independently of QAT's Rust verifier:
 *   - canonical JSON that matches qat_ledger::canonical_json byte for byte
 *     (keys sorted by Unicode code point, compact, standard JSON escapes);
 *   - WebCrypto SHA-256 with the four Aegis domain separators
 *     (`qat-aegis/receipt/v1`, `/policy/v1`, `/tree/v1`, `/effects/v1`);
 *   - receipt id, policy hash, before/after tree roots, effect root;
 *   - the tree diff and the per-effect facts (digests, byte counts, kinds);
 *   - the deterministic effect-policy verdict (glob rules, limits, reasons);
 *   - commit-state consistency;
 *   - the optional receipt authorization binding: its shape is validated with
 *     the schemas check, its digest commitment is covered by the receipt id,
 *     the signed transaction node and the ledger proof, and the
 *     `authorization-binding` check reports it. The binding is a hash
 *     commitment only: the Lens never validates the token or passport itself;
 *   - the receipt ↔ effect-node ↔ transaction-node ↔ decision-node ↔ ledger
 *     bindings, checked against the node map the WASM verifier authenticated.
 *
 * What this file deliberately does NOT do:
 *   - Ed25519 signatures, BLAKE3 node ids, the prev_hash chain, snapshot
 *     mirrors or the Sijill bundle seal. Those are verified by the real
 *     qat_verify.wasm (docs/wasm/qat_verify.wasm via docs/wasm/verify_shim.js)
 *     and its report is folded into the final verdict as the `proof` check.
 *   - The Aegis bundle is NOT a Sijill bundle: qat_verify.wasm is run on the
 *     embedded `bundle.proof` (a qat-sijill/1 document). The JS binding checks
 *     are what tie that signed proof back to the bundle's receipt and trees.
 *
 * Authoritative rules: crates/qat-aegis/src/{crypto,receipt,snapshot,policy,glob,verify}.rs
 * and crates/qat-ledger/src/canonical.rs.
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.QatAegis = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var BUNDLE_SCHEMA = 'qat-aegis.bundle/1';
  var RECEIPT_SCHEMA = 'qat-aegis.receipt/1';
  var POLICY_SCHEMA = 'qat-aegis.policy/1';
  var TREE_SCHEMA = 'qat-aegis.tree/1';
  var EFFECT_NODE_SCHEMA = 'qat-aegis.effect/1';
  var TRANSACTION_NODE_SCHEMA = 'qat-aegis.transaction/1';
  var DECISION_NODE_SCHEMA = 'qat-aegis.decision/1';
  var SIJILL_FORMAT = 'qat-sijill/1';
  var AUTHORIZATION_BINDING_SCHEMA = 'qat-aegis.authorization-binding/1';
  var AUTHORIZATION_KINDS = ['wag-token', 'agent-passport'];
  var AUTHORIZATION_DIGEST_ALGORITHM = 'sha-256';
  var AUTHORIZATION_TEXT_MAX_CHARS = 256;

  /* Domain separators used by sha256_prefixed(domain, canonical_json). */
  var DOMAINS = {
    receipt: 'qat-aegis/receipt/v1',
    policy: 'qat-aegis/policy/v1',
    tree: 'qat-aegis/tree/v1',
    effects: 'qat-aegis/effects/v1'
  };

  /* Human labels for the check ledger. Ids mirror the Rust verifier where a
   * corresponding check exists; `effect-facts` and `key-pin` are additions. */
  var CHECK_TITLES = {
    proof: 'Signed ledger — Ed25519 signatures, BLAKE3 ids, hash chain',
    'ledger-public-key': 'Ledger ref key equals the signed proof key',
    schemas: 'Bundle and receipt schemas',
    'receipt-id': 'Receipt id — content address of the receipt',
    'tree-roots': 'Tree roots — before and after manifests',
    'effect-diff': 'Effect diff — recomputed from the two trees',
    'effect-facts': 'Effect facts — kinds, digests and byte counts',
    'policy-hash': 'Policy hash — the exact rules that ruled',
    'policy-verdict': 'Policy verdict — recomputed from effects, not command text',
    'effect-root': 'Effect root — committed hash of the effects array',
    'effect-nodes': 'Effect nodes — signed patches embed each effect',
    'transaction-node': 'Transaction node — embeds the exact receipt and effect parents',
    'decision-node': 'Decision node — binds verdict, policy hash and commit status',
    'ledger-anchors': 'Ledger anchors — proof head, decision node, transaction node',
    'commit-consistency': 'Commit consistency — status, counts and post-commit root',
    'authorization-binding': 'Authorization binding — signed SHA-256 commitment to a token or passport',
    'key-pin': 'Pinned ledger key — out-of-band identity check'
  };

  var CHECK_LAYERS = {
    proof: 'ledger',
    'ledger-public-key': 'binding',
    schemas: 'js',
    'receipt-id': 'js',
    'tree-roots': 'js',
    'effect-diff': 'js',
    'effect-facts': 'js',
    'policy-hash': 'js',
    'policy-verdict': 'js',
    'effect-root': 'js',
    'effect-nodes': 'binding',
    'transaction-node': 'binding',
    'decision-node': 'binding',
    'ledger-anchors': 'binding',
    'commit-consistency': 'js',
    'authorization-binding': 'binding',
    'key-pin': 'binding'
  };

  var TAMPER_KINDS = ['preview', 'verdict', 'effect', 'tree', 'policy', 'commit', 'ledger'];

  /* ------------------------------------------------------------------ */
  /* Small helpers                                                       */
  /* ------------------------------------------------------------------ */

  function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }

  function hasOwn(object, key) {
    return isObject(object) && Object.prototype.hasOwnProperty.call(object, key);
  }

  function messageOf(error) {
    return error && error.message ? error.message : String(error);
  }

  function deepClone(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function bytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* Canonical JSON — mirrors qat_ledger::canonical_json                 */
  /* ------------------------------------------------------------------ */

  /* Rust compares `&str` as UTF-8 bytes, which is Unicode code point order.
   * JS `.sort()` compares UTF-16 code units, which differs for astral keys,
   * so sort explicitly by code point. */
  function compareCodePoints(left, right) {
    var a = Array.from(String(left));
    var b = Array.from(String(right));
    var length = Math.min(a.length, b.length);
    for (var i = 0; i < length; i++) {
      var x = a[i].codePointAt(0);
      var y = b[i].codePointAt(0);
      if (x !== y) { return x < y ? -1 : 1; }
    }
    if (a.length === b.length) { return 0; }
    return a.length < b.length ? -1 : 1;
  }

  /* Standard JSON escapes; raw UTF-8 for everything else, exactly like
   * qat-ledger's write_json_string (only `"` `\` and C0 controls are escaped). */
  function quoteJsonString(text) {
    var out = '"';
    for (var ch of String(text)) {
      var code = ch.codePointAt(0);
      if (ch === '"') { out += '\\"'; }
      else if (ch === '\\') { out += '\\\\'; }
      else if (ch === '\n') { out += '\\n'; }
      else if (ch === '\r') { out += '\\r'; }
      else if (ch === '\t') { out += '\\t'; }
      else if (ch === '\b') { out += '\\b'; }
      else if (ch === '\f') { out += '\\f'; }
      else if (code < 0x20) { out += '\\u' + code.toString(16).padStart(4, '0'); }
      else { out += ch; }
    }
    return out + '"';
  }

  /* serde_json prints integers as integers and non-integers in the shortest
   * round-trip form. Bundle integers (timestamps, sizes, counts) are within
   * JavaScript's safe-integer range; a float uses the same shortest form. */
  function formatJsonNumber(value) {
    if (!Number.isFinite(value)) {
      throw new TypeError('cannot canonicalize a non-finite number');
    }
    if (Object.is(value, -0)) { return '0'; }
    if (Number.isInteger(value)) { return String(value); }
    return JSON.stringify(value);
  }

  function writeCanonical(value, out) {
    if (value === null) { out.push('null'); return; }
    var type = typeof value;
    if (type === 'boolean') { out.push(value ? 'true' : 'false'); return; }
    if (type === 'number') { out.push(formatJsonNumber(value)); return; }
    if (type === 'string') { out.push(quoteJsonString(value)); return; }
    if (Array.isArray(value)) {
      out.push('[');
      for (var i = 0; i < value.length; i++) {
        if (i > 0) { out.push(','); }
        var item = value[i];
        if (item === undefined || typeof item === 'function' || typeof item === 'symbol') {
          out.push('null');
        } else {
          writeCanonical(item, out);
        }
      }
      out.push(']');
      return;
    }
    if (type === 'object') {
      var keys = Object.keys(value).filter(function (key) {
        var item = value[key];
        return item !== undefined && typeof item !== 'function' && typeof item !== 'symbol';
      }).sort(compareCodePoints);
      out.push('{');
      for (var k = 0; k < keys.length; k++) {
        if (k > 0) { out.push(','); }
        out.push(quoteJsonString(keys[k]));
        out.push(':');
        writeCanonical(value[keys[k]], out);
      }
      out.push('}');
      return;
    }
    throw new TypeError('cannot canonicalize a value of type ' + type);
  }

  function canonicalJson(value) {
    var out = [];
    writeCanonical(value, out);
    return out.join('');
  }

  /* ------------------------------------------------------------------ */
  /* WebCrypto SHA-256                                                   */
  /* ------------------------------------------------------------------ */

  function subtleCrypto() {
    var host = typeof globalThis !== 'undefined' ? globalThis : null;
    if (host && host.crypto && host.crypto.subtle && host.crypto.subtle.digest) {
      return host.crypto.subtle;
    }
    throw new Error('WebCrypto SHA-256 is unavailable in this context (serve over http://localhost or https://)');
  }

  function utf8(text) {
    return new TextEncoder().encode(String(text));
  }

  async function sha256BytesHex(input) {
    var bytes;
    if (typeof input === 'string') { bytes = utf8(input); }
    else if (input instanceof Uint8Array) { bytes = input; }
    else if (input instanceof ArrayBuffer) { bytes = new Uint8Array(input); }
    else if (ArrayBuffer.isView(input)) { bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength); }
    else { throw new TypeError('sha256BytesHex expects a string, ArrayBuffer or typed array'); }
    var digest = await subtleCrypto().digest('SHA-256', bytes);
    return bytesToHex(new Uint8Array(digest));
  }

  async function sha256Hex(text) {
    return sha256BytesHex(String(text));
  }

  /* SHA-256 hex of `<domain>\n<canonical>` (crates/qat-aegis/src/crypto.rs). */
  async function sha256Prefixed(domain, canonical) {
    return sha256Hex(String(domain) + '\n' + String(canonical));
  }

  /* ------------------------------------------------------------------ */
  /* serde-shaped wire normalisation                                     */
  /* ------------------------------------------------------------------ */
  /* Rust deserialises into structs and re-serialises for every digest, so
   * Option::None fields listed in skip_serializing_if disappear even if the
   * incoming JSON carried an explicit null. These helpers reproduce that
   * wire shape for the fields the Aegis rules hash or compare. */

  function effectForWire(effect) {
    var e = isObject(effect) ? effect : {};
    var out = {
      kind: e.kind,
      path: e.path,
      before: e.before === undefined ? null : e.before,
      after: e.after === undefined ? null : e.after,
      bytes_changed: e.bytes_changed,
      allowed: e.allowed,
      reasons: e.reasons === undefined ? [] : e.reasons
    };
    if (e.preview_before !== undefined && e.preview_before !== null) { out.preview_before = e.preview_before; }
    if (e.preview_after !== undefined && e.preview_after !== null) { out.preview_after = e.preview_after; }
    return out;
  }

  function executionForWire(execution) {
    var ex = isObject(execution) ? execution : null;
    if (!ex) { return execution; }
    var out = {
      exit_code: ex.exit_code === undefined ? null : ex.exit_code,
      timed_out: ex.timed_out,
      duration_ms: ex.duration_ms,
      stdout_sha256: ex.stdout_sha256,
      stderr_sha256: ex.stderr_sha256,
      stdout_bytes: ex.stdout_bytes,
      stderr_bytes: ex.stderr_bytes,
      sandbox_denials: Array.isArray(ex.sandbox_denials) ? ex.sandbox_denials : []
    };
    if (ex.stdout_preview !== undefined && ex.stdout_preview !== null) { out.stdout_preview = ex.stdout_preview; }
    if (ex.stderr_preview !== undefined && ex.stderr_preview !== null) { out.stderr_preview = ex.stderr_preview; }
    return out;
  }

  function commitForWire(commit) {
    var c = isObject(commit) ? commit : null;
    if (!c) { return commit; }
    var out = {
      requested: c.requested,
      status: c.status,
      files_written: c.files_written,
      files_deleted: c.files_deleted
    };
    if (c.post_root !== undefined && c.post_root !== null) { out.post_root = c.post_root; }
    if (c.post_matches_after !== undefined && c.post_matches_after !== null) { out.post_matches_after = c.post_matches_after; }
    if (c.error !== undefined && c.error !== null) { out.error = c.error; }
    return out;
  }

  function decisionForWire(decision) {
    var d = isObject(decision) ? decision : null;
    if (!d) { return decision; }
    return { outcome: d.outcome, reasons: d.reasons === undefined ? [] : d.reasons };
  }

  /* Authorization binding as Rust serde would re-serialise it: the four
   * required fields, then action_id / issuer only when they are present
   * (serde's Option fields skip serializing when absent). */
  function authorizationForWire(authorization) {
    if (authorization === undefined || authorization === null) { return undefined; }
    if (!isObject(authorization)) { return authorization; }
    var out = {
      schema: authorization.schema,
      kind: authorization.kind,
      algorithm: authorization.algorithm,
      digest: authorization.digest
    };
    if (authorization.action_id !== undefined && authorization.action_id !== null) { out.action_id = authorization.action_id; }
    if (authorization.issuer !== undefined && authorization.issuer !== null) { out.issuer = authorization.issuer; }
    return out;
  }

  /* Receipt as serde would re-serialise it. `includeId` matches the receipt
   * id preimage (id omitted) vs the receipt embedded in the transaction node
   * (id present). */
  function receiptForWire(receipt, includeId) {
    var r = isObject(receipt) ? receipt : {};
    var out = {};
    if (includeId && r.id !== undefined && r.id !== null) { out.id = r.id; }
    out.schema = r.schema;
    out.created_at_us = r.created_at_us;
    out.actor = r.actor;
    out.operation = isObject(r.operation) ? {
      program: r.operation.program,
      argv_sha256: r.operation.argv_sha256,
      argv_count: r.operation.argv_count
    } : r.operation;
    out.workspace = isObject(r.workspace) ? {
      label: r.workspace.label,
      path_sha256: r.workspace.path_sha256
    } : r.workspace;
    out.policy = r.policy;
    out.policy_hash = r.policy_hash;
    out.confinement = isObject(r.confinement) ? {
      backend: r.confinement.backend,
      enforced: r.confinement.enforced,
      policy_id: r.confinement.policy_id,
      denial_reporting: r.confinement.denial_reporting,
      notes: Array.isArray(r.confinement.notes) ? r.confinement.notes : []
    } : r.confinement;
    out.before_root = r.before_root;
    out.after_root = r.after_root;
    out.effects = Array.isArray(r.effects) ? r.effects.map(effectForWire) : r.effects;
    out.effect_root = r.effect_root;
    out.execution = executionForWire(r.execution);
    out.decision = decisionForWire(r.decision);
    out.commit = commitForWire(r.commit);
    if (r.authorization !== undefined && r.authorization !== null) {
      out.authorization = authorizationForWire(r.authorization);
    }
    return out;
  }

  function treeForWire(tree) {
    var t = isObject(tree) ? tree : {};
    var files = Array.isArray(t.files) ? t.files : [];
    return {
      schema: t.schema,
      file_count: t.file_count,
      total_bytes: t.total_bytes,
      files: files.map(function (entry) {
        var f = isObject(entry) ? entry : {};
        return { path: f.path, size: f.size, sha256: f.sha256, blake3: f.blake3 };
      })
    };
  }

  /* ------------------------------------------------------------------ */
  /* Domain-separated commitments                                        */
  /* ------------------------------------------------------------------ */

  async function receiptId(receipt) {
    return sha256Prefixed(DOMAINS.receipt, canonicalJson(receiptForWire(receipt, false)));
  }

  async function policyHash(policy) {
    return sha256Prefixed(DOMAINS.policy, canonicalJson(policy));
  }

  async function treeRoot(tree) {
    return sha256Prefixed(DOMAINS.tree, canonicalJson(treeForWire(tree)));
  }

  async function effectRoot(effects) {
    var list = Array.isArray(effects) ? effects.map(effectForWire) : effects;
    return sha256Prefixed(DOMAINS.effects, canonicalJson(list));
  }

  /* ------------------------------------------------------------------ */
  /* Deterministic tree diff (snapshot.rs::diff)                         */
  /* ------------------------------------------------------------------ */

  function entryDigest(entry) {
    return { sha256: entry.sha256, blake3: entry.blake3, bytes: entry.size };
  }

  function byPath(tree) {
    var map = new Map();
    var files = isObject(tree) && Array.isArray(tree.files) ? tree.files : [];
    for (var i = 0; i < files.length; i++) {
      var entry = files[i];
      if (isObject(entry) && typeof entry.path === 'string') { map.set(entry.path, entry); }
    }
    return map;
  }

  function sortedUnion(beforeMap, afterMap) {
    var paths = new Set();
    beforeMap.forEach(function (_value, key) { paths.add(key); });
    afterMap.forEach(function (_value, key) { paths.add(key); });
    return Array.from(paths).sort(compareCodePoints);
  }

  /* Deterministic diff from `before` to `after`, sorted by path.
   *   both & same sha256            -> unchanged (ignored)
   *   both & different sha256       -> modified, bytes_changed = new size
   *   only in after                 -> created,  bytes_changed = new size
   *   only in before                -> deleted,  bytes_changed = 0
   * Digests are FileDigest { sha256, blake3, bytes = entry.size }. */
  function treeDiff(before, after) {
    var beforeMap = byPath(before);
    var afterMap = byPath(after);
    var paths = sortedUnion(beforeMap, afterMap);
    var out = [];
    for (var i = 0; i < paths.length; i++) {
      var path = paths[i];
      var oldEntry = beforeMap.get(path);
      var newEntry = afterMap.get(path);
      if (oldEntry && newEntry) {
        if (oldEntry.sha256 === newEntry.sha256) { continue; }
        out.push({ kind: 'modified', path: path, before: entryDigest(oldEntry), after: entryDigest(newEntry), bytes_changed: newEntry.size });
      } else if (!oldEntry && newEntry) {
        out.push({ kind: 'created', path: path, before: null, after: entryDigest(newEntry), bytes_changed: newEntry.size });
      } else if (oldEntry && !newEntry) {
        out.push({ kind: 'deleted', path: path, before: entryDigest(oldEntry), after: null, bytes_changed: 0 });
      }
    }
    return out;
  }

  function sameJson(left, right) {
    try {
      return canonicalJson(left === undefined ? null : left) === canonicalJson(right === undefined ? null : right);
    } catch (error) {
      return false;
    }
  }

  function digestOf(value) {
    if (!isObject(value)) { return null; }
    return { sha256: value.sha256, blake3: value.blake3, bytes: value.bytes };
  }

  function describeDigest(value) {
    var digest = digestOf(value);
    if (!digest) { return 'null'; }
    return '{sha256:' + String(digest.sha256).slice(0, 12) + '…, blake3:' + String(digest.blake3).slice(0, 12) + '…, bytes:' + digest.bytes + '}';
  }

  function firstDiffIndex(observed, signed) {
    var count = Math.max(observed.length, signed.length);
    for (var i = 0; i < count; i++) {
      var a = observed[i];
      var b = signed[i];
      if (!a || !b) { return { index: i, field: 'count', observed: a, signed: b }; }
      if (a.kind !== b.kind) { return { index: i, field: 'kind', observed: a.kind, signed: b.kind }; }
      if (a.path !== b.path) { return { index: i, field: 'path', observed: a.path, signed: b.path }; }
      if (!sameJson(digestOf(a.before), digestOf(b.before))) { return { index: i, field: 'before', observed: describeDigest(a.before), signed: describeDigest(b.before) }; }
      if (!sameJson(digestOf(a.after), digestOf(b.after))) { return { index: i, field: 'after', observed: describeDigest(a.after), signed: describeDigest(b.after) }; }
      if (a.bytes_changed !== b.bytes_changed) { return { index: i, field: 'bytes_changed', observed: a.bytes_changed, signed: b.bytes_changed }; }
    }
    return null;
  }

  /* ------------------------------------------------------------------ */
  /* Deterministic effect facts (kinds + digests + byte counts)          */
  /* ------------------------------------------------------------------ */

  function digestMatchesEntry(digest, entry) {
    return isObject(digest) && isObject(entry) &&
      digest.sha256 === entry.sha256 &&
      digest.blake3 === entry.blake3 &&
      digest.bytes === entry.size;
  }

  /* Check that every signed effect derives cleanly from the two manifests:
   * a created file has no before digest and its after digest equals the
   * tree_after entry; a modified file has both digests equal to the two
   * entries and a changed sha256; a deleted file has no after digest and its
   * before digest equals the tree_before entry. bytes_changed is the new size
   * for created/modified and 0 for deleted (snapshot.rs::diff). Effects are
   * sorted by path with no duplicates, as a recomputed diff would be. */
  function effectFacts(effects, treeBefore, treeAfter) {
    var problems = [];
    var beforeMap = byPath(treeBefore);
    var afterMap = byPath(treeAfter);
    if (!isObject(treeBefore) || !Array.isArray(treeBefore.files) || !isObject(treeAfter) || !Array.isArray(treeAfter.files)) {
      return { ok: false, problems: ['tree_before or tree_after has no files array'] };
    }
    var seen = new Set();
    var lastPath = null;
    for (var i = 0; i < effects.length; i++) {
      var e = effects[i];
      var label = 'effect #' + i;
      if (!isObject(e)) { problems.push(label + ' is not an object'); continue; }
      if (typeof e.path !== 'string' || e.path === '') { problems.push(label + ' has no path'); continue; }
      label += ' (' + e.path + ')';
      if (seen.has(e.path)) { problems.push(label + ' duplicates an earlier effect path'); }
      seen.add(e.path);
      if (lastPath !== null && compareCodePoints(lastPath, e.path) > 0) {
        problems.push(label + ' is out of path order');
      }
      lastPath = e.path;
      var oldEntry = beforeMap.get(e.path);
      var newEntry = afterMap.get(e.path);
      if (e.kind === 'created') {
        if (e.before !== null && e.before !== undefined) { problems.push(label + ': created effect must not carry a before digest'); }
        if (oldEntry) { problems.push(label + ': created path already exists in tree_before'); }
        if (!isObject(e.after)) { problems.push(label + ': created effect has no after digest'); }
        else if (!newEntry) { problems.push(label + ': created path is missing from tree_after'); }
        else if (!digestMatchesEntry(e.after, newEntry)) { problems.push(label + ': after digest does not match the tree_after entry'); }
        if (isObject(e.after) && e.bytes_changed !== e.after.bytes) {
          problems.push(label + ': bytes_changed ' + e.bytes_changed + ' is not the new size ' + e.after.bytes);
        }
      } else if (e.kind === 'modified') {
        if (!isObject(e.before) || !isObject(e.after)) {
          problems.push(label + ': modified effect needs both before and after digests');
        } else {
          if (!oldEntry) { problems.push(label + ': modified path is missing from tree_before'); }
          else if (!digestMatchesEntry(e.before, oldEntry)) { problems.push(label + ': before digest does not match the tree_before entry'); }
          if (!newEntry) { problems.push(label + ': modified path is missing from tree_after'); }
          else if (!digestMatchesEntry(e.after, newEntry)) { problems.push(label + ': after digest does not match the tree_after entry'); }
          if (oldEntry && newEntry && oldEntry.sha256 === newEntry.sha256) {
            problems.push(label + ': modified path has the same sha256 in both trees');
          }
          if (e.bytes_changed !== e.after.bytes) {
            problems.push(label + ': bytes_changed ' + e.bytes_changed + ' is not the new size ' + e.after.bytes);
          }
        }
      } else if (e.kind === 'deleted') {
        if (e.after !== null && e.after !== undefined) { problems.push(label + ': deleted effect must not carry an after digest'); }
        if (newEntry) { problems.push(label + ': deleted path still exists in tree_after'); }
        if (!isObject(e.before)) { problems.push(label + ': deleted effect has no before digest'); }
        else if (!oldEntry) { problems.push(label + ': deleted path is missing from tree_before'); }
        else if (!digestMatchesEntry(e.before, oldEntry)) { problems.push(label + ': before digest does not match the tree_before entry'); }
        if (e.bytes_changed !== 0) { problems.push(label + ': bytes_changed ' + e.bytes_changed + ' is not 0 for a deletion'); }
      } else {
        problems.push(label + ': unknown effect kind ' + JSON.stringify(e.kind));
      }
    }
    return { ok: problems.length === 0, problems: problems };
  }

  /* ------------------------------------------------------------------ */
  /* Glob matching — mirrors crates/qat-aegis/src/glob.rs                */
  /* ------------------------------------------------------------------ */

  function normalizeGlobPath(value) {
    return String(value)
      .replace(/\\/g, '/')
      .replace(/^(?:\.\/)+/, '')
      .replace(/\/+$/, '');
  }

  /* Rust's `to_ascii_lowercase` on Windows; ASCII-only folding. */
  function asciiFold(value, fold) {
    if (!fold) { return value; }
    return value.replace(/[A-Z]/g, function (ch) { return ch.toLowerCase(); });
  }

  /* Byte-level DP: `*` = any run within a segment, `?` = one byte. */
  function segmentMatches(pattern, text) {
    var p = utf8(pattern);
    var t = utf8(text);
    var rows = p.length + 1;
    var cols = t.length + 1;
    var dp = new Array(rows);
    for (var i = 0; i < rows; i++) { dp[i] = new Array(cols).fill(false); }
    dp[0][0] = true;
    for (var a = 1; a <= p.length; a++) {
      if (p[a - 1] === 0x2a) { dp[a][0] = dp[a - 1][0]; }
    }
    for (var r = 1; r <= p.length; r++) {
      for (var c = 1; c <= t.length; c++) {
        if (p[r - 1] === 0x2a) {
          dp[r][c] = dp[r - 1][c] || dp[r][c - 1];
        } else if (p[r - 1] === 0x3f) {
          dp[r][c] = dp[r - 1][c - 1];
        } else {
          dp[r][c] = p[r - 1] === t[c - 1] && dp[r - 1][c - 1];
        }
      }
    }
    return dp[p.length][t.length];
  }

  function segmentsMatch(pattern, path) {
    /* DP over (pattern segment, path segment): bounded on hostile `**`
     * patterns that would otherwise take exponential time. */
    var pLen = pattern.length;
    var sLen = path.length;
    var dp = new Array(pLen + 1);
    for (var i = 0; i <= pLen; i++) { dp[i] = new Array(sLen + 1).fill(false); }
    dp[pLen][sLen] = true;
    for (var r = pLen - 1; r >= 0; r--) {
      for (var c = sLen; c >= 0; c--) {
        if (pattern[r] === '**') {
          dp[r][c] = dp[r + 1][c] || (c < sLen && dp[r][c + 1]);
        } else {
          dp[r][c] = c < sLen && segmentMatches(pattern[r], path[c]) && dp[r + 1][c + 1];
        }
      }
    }
    return dp[0][0];
  }

  /* True when `path` matches `pattern`. `caseInsensitive` folds ASCII case,
   * which is what the Rust matcher does on Windows. */
  function matchesGlob(pattern, path, options) {
    var fold = !!(options && options.caseInsensitive);
    var pText = asciiFold(normalizeGlobPath(pattern), fold);
    var sText = asciiFold(normalizeGlobPath(path), fold);
    if (sText.charAt(0) === '/' || sText.split('/').some(function (segment) { return segment === '..' || segment === '.'; })) {
      return false;
    }
    var p = pText.split('/').filter(function (s) { return s !== ''; });
    var s = sText.split('/').filter(function (s) { return s !== ''; });
    if (p.length === 0) { return s.length === 0; }
    return segmentsMatch(p, s);
  }

  function matchesAny(patterns, path, options) {
    if (!Array.isArray(patterns)) { return false; }
    for (var i = 0; i < patterns.length; i++) {
      if (matchesGlob(patterns[i], path, options)) { return true; }
    }
    return false;
  }

  /* ------------------------------------------------------------------ */
  /* Policy verdict — mirrors receipt.rs::evaluate_effects               */
  /* ------------------------------------------------------------------ */
  /* Pure and deterministic. Per effect: deny_write wins ("denied_path");
   * otherwise allow_write ("write_not_allowed") and delete permission
   * ("delete_not_allowed") are checked. Global reasons follow in fixed
   * order: max_files_changed, max_bytes_changed, then either
   * execution_timed_out or (when commit_only_on_success) non-zero exit /
   * unsuccessful command. The decision reason list is unique, effects in
   * order first, then global reasons. Allow iff every effect is allowed and
   * there is no global reason. */
  function evaluateEffects(policy, effects, execution, options) {
    var p = isObject(policy) ? policy : {};
    var ex = isObject(execution) ? execution : {};
    var list = Array.isArray(effects) ? effects : [];
    var globOptions = { caseInsensitive: !!(options && options.caseInsensitive) };
    var evaluated = list.map(function (effect) {
      var e = isObject(effect) ? effect : {};
      var reasons = [];
      if (matchesAny(p.deny_write, e.path, globOptions)) {
        reasons.push('denied_path');
      } else {
        if (!matchesAny(p.allow_write, e.path, globOptions)) { reasons.push('write_not_allowed'); }
        if (e.kind === 'deleted' && !p.allow_delete) { reasons.push('delete_not_allowed'); }
      }
      var copy = {};
      Object.keys(e).forEach(function (key) { copy[key] = e[key]; });
      copy.allowed = reasons.length === 0;
      copy.reasons = reasons;
      return copy;
    });

    var totalFiles = evaluated.length;
    var totalBytes = 0;
    for (var i = 0; i < evaluated.length; i++) {
      var bytes = evaluated[i].bytes_changed;
      totalBytes += (typeof bytes === 'number' && Number.isFinite(bytes)) ? bytes : 0;
    }
    var global = [];
    if (totalFiles > p.max_files_changed) { global.push('max_files_changed_exceeded'); }
    if (totalBytes > p.max_bytes_changed) { global.push('max_bytes_changed_exceeded'); }
    var timedOut = ex.timed_out === true;
    var exitCode = ex.exit_code;
    var succeeded = !timedOut && exitCode === 0;
    if (timedOut) {
      global.push('execution_timed_out');
    } else if (p.commit_only_on_success && !succeeded) {
      if (exitCode !== null && exitCode !== undefined) { global.push('command_exited_nonzero'); }
      else { global.push('command_not_successful'); }
    }

    var reasons = [];
    function pushUnique(reason) {
      if (reasons.indexOf(reason) === -1) { reasons.push(reason); }
    }
    for (var e = 0; e < evaluated.length; e++) {
      for (var r = 0; r < evaluated[e].reasons.length; r++) { pushUnique(evaluated[e].reasons[r]); }
    }
    for (var g = 0; g < global.length; g++) { pushUnique(global[g]); }

    var allAllowed = evaluated.every(function (effect) { return effect.allowed === true; });
    return {
      effects: evaluated,
      decision: {
        outcome: allAllowed && global.length === 0 ? 'allow' : 'block',
        reasons: reasons
      }
    };
  }

  /* Commit consistency — mirrors verify.rs::verify_commit_record. */
  function verifyCommitConsistency(receipt) {
    var r = isObject(receipt) ? receipt : {};
    var decision = isObject(r.decision) ? r.decision.outcome : undefined;
    var commit = isObject(r.commit) ? r.commit : {};
    var effects = Array.isArray(r.effects) ? r.effects : [];
    var expectedWritten = effects.filter(function (e) { return e && (e.kind === 'created' || e.kind === 'modified'); }).length;
    var expectedDeleted = effects.filter(function (e) { return e && e.kind === 'deleted'; }).length;
    var problems = [];
    if (!isObject(r.confinement) || r.confinement.enforced !== true) {
      problems.push('transaction was not OS-confined (confinement.enforced=false); Aegis only verifies confined trials');
    }
    var requested = commit.requested === true;
    var status = commit.status;
    var statusAllowed =
      (!requested && decision === 'allow' && status === 'dry_run') ||
      (!requested && decision === 'block' && status === 'blocked') ||
      (requested && decision === 'block' && status === 'rolled_back') ||
      (requested && decision === 'allow' && (status === 'committed' || status === 'failed'));
    if (!statusAllowed) {
      problems.push('status ' + JSON.stringify(status) + ' is invalid for requested=' + requested + ' outcome=' + JSON.stringify(decision));
    }
    var hasError = commit.error !== null && commit.error !== undefined;
    var hasPostRoot = commit.post_root !== null && commit.post_root !== undefined;
    if (status === 'committed') {
      if (commit.post_matches_after !== true) { problems.push('committed transaction did not verify its post-commit tree'); }
      if (commit.post_root !== r.after_root) { problems.push('committed post root does not equal the signed after root'); }
      if (commit.files_written !== expectedWritten || commit.files_deleted !== expectedDeleted) { problems.push('committed file counts do not match the effects'); }
      if (hasError) { problems.push('committed transaction carries an error'); }
    } else if (status === 'failed') {
      if (!hasError) { problems.push('failed commit has no error'); }
      if (typeof commit.error === 'string' && commit.error.indexOf('rollback was incomplete') >= 0) {
        problems.push('rollback was incomplete; the workspace may be partially changed and this receipt is not a valid success or safe-failure record');
      }
    } else if (status === 'dry_run' || status === 'blocked' || status === 'rolled_back') {
      if (commit.files_written !== 0 || commit.files_deleted !== 0) { problems.push('non-committing transaction reports changed files'); }
      if (hasPostRoot || hasError) { problems.push('non-committing transaction carries commit output'); }
    }
    return {
      ok: problems.length === 0,
      problems: problems,
      expected: { written: expectedWritten, deleted: expectedDeleted }
    };
  }

  /* ------------------------------------------------------------------ */
  /* WASM proof report → the `proof` check                               */
  /* ------------------------------------------------------------------ */

  function readWasmOutcome(options, receipt, proof) {
    var run = options ? options.wasm : null;
    var report = null;
    var ms = null;
    var exitCode = null;
    var wasmBytes = null;
    if (run && typeof run === 'object') {
      if (run.report && typeof run.report === 'object') {
        report = run.report;
        if (typeof run.ms === 'number') { ms = run.ms; }
        if (typeof run.exitCode === 'number') { exitCode = run.exitCode; }
        if (typeof run.wasmBytes === 'number') { wasmBytes = run.wasmBytes; }
      } else if (typeof run.ok === 'boolean') {
        report = run;
      }
    }
    var wasmError = options && options.wasmError ? String(options.wasmError) : null;

    var summary = {
      ran: !!report,
      ok: false,
      verdict: report ? report.verdict || null : null,
      error: wasmError,
      ms: ms,
      exitCode: exitCode,
      wasmBytes: wasmBytes,
      records: null,
      head: null,
      key: null,
      checksTotal: null,
      checksPassed: null,
      recordsTotal: null,
      recordsPassed: null
    };
    var detail = '';

    if (wasmError) {
      detail = 'Sijill verification could not run: ' + wasmError;
    } else if (!report) {
      detail = 'the signed ledger verifier (qat_verify.wasm) was not run';
    } else {
      var proofObj = isObject(proof) ? proof : {};
      var snapshot = isObject(proofObj.snapshot) ? proofObj.snapshot : {};
      var recordReports = Array.isArray(report.record_reports) ? report.record_reports : [];
      var wasmChecks = Array.isArray(report.checks) ? report.checks : [];
      var recordCount = typeof report.records === 'number'
        ? report.records
        : (recordReports.length > 0 ? recordReports.length : (isObject(report.snapshot) && typeof report.snapshot.record_count === 'number' ? report.snapshot.record_count : (Array.isArray(snapshot.records) ? snapshot.records.length : 0)));
      var head = report.head != null ? report.head : (snapshot.head || '');
      var key = report.ledger_public_key != null ? report.ledger_public_key : (proofObj.ledger_public_key || '');
      summary.records = recordCount;
      summary.head = head;
      summary.key = key;
      summary.checksTotal = wasmChecks.length || null;
      summary.checksPassed = wasmChecks.length ? wasmChecks.filter(function (c) { return c && c.ok === true; }).length : null;
      summary.recordsTotal = recordReports.length || null;
      summary.recordsPassed = recordReports.length ? recordReports.filter(function (r) { return r && r.flagged !== true && r.status !== 'flagged' && (!Array.isArray(r.issues) || r.issues.length === 0); }).length : null;

      summary.ok = report.ok === true && (report.verdict === undefined || report.verdict === 'valid');
      if (summary.ok) {
        detail = 'Sijill verifies: ' + recordCount + ' record(s), head ' + head + ', key ' + key;
      } else {
        var reason = report.error ||
          (Array.isArray(report.issues) && report.issues.length ? report.issues.join('; ') : null) ||
          (report.first_invalid && report.first_invalid.reason) ||
          report.verdict || 'unknown failure';
        detail = 'Sijill verification failed: ' + reason;
      }
    }
    return { ok: summary.ok, detail: detail, summary: summary };
  }

  /* ------------------------------------------------------------------ */
  /* Node bindings + anchors (verify.rs::verify_effect_nodes etc.)       */
  /* ------------------------------------------------------------------ */

  function checkEffectNodes(receipt, proof, ledger) {
    var snapshot = isObject(proof) && isObject(proof.snapshot) ? proof.snapshot : {};
    var nodes = isObject(snapshot.nodes) ? snapshot.nodes : {};
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var ids = Array.isArray(ledger.effect_node_ids) ? ledger.effect_node_ids : null;
    var receiptIdValue = typeof receipt.id === 'string' ? receipt.id : null;
    if (!ids) { return { ok: false, detail: 'ledger.effect_node_ids is missing' }; }
    if (ids.length !== effects.length) {
      return { ok: false, detail: 'ledger lists ' + ids.length + ' effect node(s) for ' + effects.length + ' effect(s)' };
    }
    if (receiptIdValue === null) { return { ok: false, detail: 'receipt has no id to bind effect nodes to' }; }
    for (var i = 0; i < ids.length; i++) {
      var id = ids[i];
      if (typeof id !== 'string' || !hasOwn(nodes, id) || !isObject(nodes[id])) {
        return { ok: false, detail: 'effect node #' + i + ' (' + String(id).slice(0, 12) + '…) is missing from the signed proof snapshot' };
      }
      var node = nodes[id];
      var attrs = isObject(node.attributes) ? node.attributes : {};
      var problem = null;
      if (node.kind !== 'patch') { problem = 'kind is ' + JSON.stringify(node.kind) + ', expected "patch"'; }
      else if (!Array.isArray(node.parents) || node.parents.length !== 0) { problem = 'effect node must have no parents'; }
      else if (attrs.schema !== EFFECT_NODE_SCHEMA) { problem = 'attributes.schema is not ' + EFFECT_NODE_SCHEMA; }
      else if (attrs.tx_id !== receiptIdValue) { problem = 'attributes.tx_id does not equal the receipt id'; }
      else if (attrs.index !== i) { problem = 'attributes.index is ' + JSON.stringify(attrs.index) + ', expected ' + i; }
      else if (!sameJson(attrs.effect, effectForWire(effects[i]))) { problem = 'attributes.effect does not equal receipt.effects[' + i + ']'; }
      if (problem) {
        return { ok: false, detail: 'effect node #' + i + ' (' + id.slice(0, 12) + '…): ' + problem };
      }
    }
    return { ok: true, detail: ids.length + ' effect node(s) are signed patches that bind each effect to the receipt' };
  }

  function checkTransactionNode(receipt, proof, ledger) {
    var snapshot = isObject(proof) && isObject(proof.snapshot) ? proof.snapshot : {};
    var nodes = isObject(snapshot.nodes) ? snapshot.nodes : {};
    var receiptIdValue = typeof receipt.id === 'string' ? receipt.id : null;
    var txId = ledger.transaction_node_id;
    if (receiptIdValue === null) { return { ok: false, detail: 'receipt has no id to bind the transaction node to' }; }
    if (typeof txId !== 'string' || !hasOwn(nodes, txId) || !isObject(nodes[txId])) {
      return { ok: false, detail: 'transaction node ' + JSON.stringify(txId) + ' is missing from the signed proof snapshot' };
    }
    var node = nodes[txId];
    var attrs = isObject(node.attributes) ? node.attributes : {};
    var ids = Array.isArray(ledger.effect_node_ids) ? ledger.effect_node_ids : null;
    var nodeIds = Array.isArray(attrs.effect_node_ids) && attrs.effect_node_ids.every(function (v) { return typeof v === 'string'; })
      ? attrs.effect_node_ids : null;
    var problem = null;
    if (node.kind !== 'skill_artifact') { problem = 'kind is ' + JSON.stringify(node.kind) + ', expected "skill_artifact"'; }
    else if (attrs.schema !== TRANSACTION_NODE_SCHEMA) { problem = 'attributes.schema is not ' + TRANSACTION_NODE_SCHEMA; }
    else if (attrs.receipt_id !== receiptIdValue) { problem = 'attributes.receipt_id does not equal the receipt id'; }
    else if (!sameJson(attrs.receipt, receiptForWire(receipt, true))) { problem = 'attributes.receipt is not the exact receipt (the signed node embeds different content)'; }
    else if (nodeIds === null || !sameStringArray(nodeIds, ids)) { problem = 'attributes.effect_node_ids does not equal ledger.effect_node_ids'; }
    else if (!sameStringArray(node.parents, ledger.effect_node_ids)) { problem = 'node.parents does not equal ledger.effect_node_ids'; }
    if (problem) { return { ok: false, detail: 'transaction node (' + txId.slice(0, 12) + '…): ' + problem }; }
    return { ok: true, detail: 'signed transaction node embeds the exact receipt and effect parents' };
  }

  function checkDecisionNode(receipt, proof, ledger) {
    var snapshot = isObject(proof) && isObject(proof.snapshot) ? proof.snapshot : {};
    var nodes = isObject(snapshot.nodes) ? snapshot.nodes : {};
    var receiptIdValue = typeof receipt.id === 'string' ? receipt.id : null;
    var nodeId = ledger.decision_node_id;
    if (receiptIdValue === null) { return { ok: false, detail: 'receipt has no id to bind the decision node to' }; }
    if (typeof nodeId !== 'string' || !hasOwn(nodes, nodeId) || !isObject(nodes[nodeId])) {
      return { ok: false, detail: 'decision node ' + JSON.stringify(nodeId) + ' is missing from the signed proof snapshot' };
    }
    var node = nodes[nodeId];
    var attrs = isObject(node.attributes) ? node.attributes : {};
    var decision = isObject(receipt.decision) ? receipt.decision : {};
    var commit = isObject(receipt.commit) ? receipt.commit : {};
    var problem = null;
    if (node.kind !== 'skill_artifact') { problem = 'kind is ' + JSON.stringify(node.kind) + ', expected "skill_artifact"'; }
    else if (attrs.schema !== DECISION_NODE_SCHEMA) { problem = 'attributes.schema is not ' + DECISION_NODE_SCHEMA; }
    else if (attrs.receipt_id !== receiptIdValue) { problem = 'attributes.receipt_id does not equal the receipt id'; }
    else if (attrs.outcome !== decision.outcome) { problem = 'attributes.outcome is ' + JSON.stringify(attrs.outcome) + ' but the receipt verdict is ' + JSON.stringify(decision.outcome); }
    else if (!sameJson(attrs.reasons, Array.isArray(decision.reasons) ? decision.reasons : [])) { problem = 'attributes.reasons does not equal the receipt verdict reasons'; }
    else if (attrs.policy_hash !== receipt.policy_hash) { problem = 'attributes.policy_hash does not equal receipt.policy_hash'; }
    else if (attrs.commit_status !== commit.status) { problem = 'attributes.commit_status is ' + JSON.stringify(attrs.commit_status) + ' but the receipt commit status is ' + JSON.stringify(commit.status); }
    else if (!Array.isArray(node.parents) || node.parents.length !== 1 || node.parents[0] !== ledger.transaction_node_id) { problem = 'node.parents is not exactly [ledger.transaction_node_id]'; }
    if (problem) { return { ok: false, detail: 'decision node (' + nodeId.slice(0, 12) + '…): ' + problem }; }
    return { ok: true, detail: 'signed decision node matches the receipt verdict, policy hash and commit state' };
  }

  function checkLedgerAnchors(proof, ledger) {
    var snapshot = isObject(proof) && isObject(proof.snapshot) ? proof.snapshot : {};
    var nodes = isObject(snapshot.nodes) ? snapshot.nodes : {};
    var head = snapshot.head;
    var hasDecision = typeof ledger.decision_node_id === 'string' && hasOwn(nodes, ledger.decision_node_id);
    var hasTransaction = typeof ledger.transaction_node_id === 'string' && hasOwn(nodes, ledger.transaction_node_id);
    var ok = typeof head === 'string' && ledger.proof_head === head &&
      ledger.proof_head === ledger.decision_node_id &&
      hasDecision && hasTransaction;
    return {
      ok: ok,
      detail: ok
        ? 'signed proof head is the decision node and contains the transaction'
        : 'proof head, decision node id and transaction anchors disagree'
    };
  }

  function sameStringArray(left, right) {
    if (!Array.isArray(left) || !Array.isArray(right)) { return false; }
    if (left.length !== right.length) { return false; }
    for (var i = 0; i < left.length; i++) { if (left[i] !== right[i]) { return false; } }
    return true;
  }

  /* Structural validation of a receipt authorization binding. Mirrors
   * AuthorizationBinding::validate in crates/qat-aegis/src/receipt.rs: the
   * stored values are checked as-is (no trimming or case folding), digest and
   * kind are exact, and optional metadata is bounded. Returns null when the
   * binding is valid, otherwise a human-readable problem. A null optional
   * field is treated as absent, matching serde's Option handling. */
  function authorizationBindingProblem(binding) {
    if (!isObject(binding)) { return 'authorization binding must be an object'; }
    if (binding.schema !== AUTHORIZATION_BINDING_SCHEMA) {
      return 'authorization binding schema ' + JSON.stringify(binding.schema) + ' is not ' + JSON.stringify(AUTHORIZATION_BINDING_SCHEMA);
    }
    if (AUTHORIZATION_KINDS.indexOf(binding.kind) === -1) {
      return 'authorization binding kind ' + JSON.stringify(binding.kind) + ' is not one of: ' + AUTHORIZATION_KINDS.join(', ');
    }
    if (binding.algorithm !== AUTHORIZATION_DIGEST_ALGORITHM) {
      return 'authorization binding algorithm ' + JSON.stringify(binding.algorithm) + ' is not ' + JSON.stringify(AUTHORIZATION_DIGEST_ALGORITHM);
    }
    if (typeof binding.digest !== 'string' || !/^[0-9a-f]{64}$/.test(binding.digest)) {
      var digestChars = typeof binding.digest === 'string' ? Array.from(binding.digest).length : 0;
      return 'authorization binding digest must be 64 lowercase hex characters (SHA-256), got ' + digestChars + ' character(s)';
    }
    var optionalFields = ['action_id', 'issuer'];
    for (var i = 0; i < optionalFields.length; i++) {
      var field = optionalFields[i];
      var value = binding[field];
      if (value === undefined || value === null) { continue; }
      if (typeof value !== 'string') {
        return 'authorization binding ' + field + ' must be a string when present';
      }
      if (value.trim() === '') {
        return 'authorization binding ' + field + ' must not be empty when present';
      }
      if (Array.from(value).length > AUTHORIZATION_TEXT_MAX_CHARS) {
        return 'authorization binding ' + field + ' must be at most ' + AUTHORIZATION_TEXT_MAX_CHARS + ' characters';
      }
    }
    return null;
  }

  /* Requirement sentence used when a strict expectation asks for a binding the
   * receipt does not carry. Mirrors verify_authorization_binding in verify.rs. */
  function authorizationRequirementDetail(expectedKind, expectedDigest) {
    if (expectedKind !== null && expectedDigest !== null) {
      return 'an authorization binding of kind ' + JSON.stringify(expectedKind) + ' with digest ' + expectedDigest + ' is required';
    }
    if (expectedKind !== null) {
      return 'an authorization binding of kind ' + JSON.stringify(expectedKind) + ' is required';
    }
    if (expectedDigest !== null) {
      return 'an authorization binding with digest ' + expectedDigest + ' is required';
    }
    return 'an authorization binding is required';
  }

  /* The authorization-binding check. It reports the structural result and,
   * when the caller supplied expectations, whether the signed kind/digest
   * match. It never validates the external token or passport artifact. */
  function authorizationCheckResult(binding, present, problem, expectedKind, expectedDigest) {
    if (!present) {
      return { ok: false, detail: authorizationRequirementDetail(expectedKind, expectedDigest) + ' but the receipt carries none' };
    }
    if (problem !== null) {
      return { ok: false, detail: 'receipt authorization binding is structurally invalid: ' + problem };
    }
    var mismatches = [];
    if (expectedKind !== null && binding.kind !== expectedKind) {
      mismatches.push('kind is ' + JSON.stringify(binding.kind) + ' but ' + JSON.stringify(expectedKind) + ' was expected');
    }
    if (expectedDigest !== null && binding.digest !== expectedDigest) {
      mismatches.push('digest is ' + binding.digest + ' but ' + expectedDigest + ' was expected');
    }
    if (mismatches.length) {
      return { ok: false, detail: 'authorization binding mismatch: ' + mismatches.join('; ') };
    }
    var matchNote = expectedKind !== null || expectedDigest !== null
      ? '; matches the expected kind/digest'
      : '; no expected kind/digest supplied, so only the binding structure is checked';
    var detail = 'receipt binds authorization kind=' + binding.kind + ' algorithm=' + binding.algorithm + ' digest=' + binding.digest + matchNote + ' (hash binding only; the token or passport itself is not validated)';
    if (binding.action_id !== undefined && binding.action_id !== null) { detail += ' action_id=' + JSON.stringify(binding.action_id); }
    if (binding.issuer !== undefined && binding.issuer !== null) { detail += ' issuer=' + JSON.stringify(binding.issuer); }
    return { ok: true, detail: detail };
  }

  /* ------------------------------------------------------------------ */
  /* Bundle verification                                                 */
  /* ------------------------------------------------------------------ */

  /* Verify an Aegis bundle.
   *
   * options:
   *   wasm            the result of QatVerifyWasm.run(wasmUrl, JSON.stringify(bundle.proof)),
   *                   or a qat-verify-report/1 object directly. Required for a
   *                   valid verdict: without it the `proof` check fails.
   *   wasmError       an error string if the WASM verifier could not be run.
   *   expectedPublicKey  optional out-of-band ledger key pin (hex). Adds the
   *                   `key-pin` check and switches the mode to "pinned".
   *   requireAuthorizationBinding  strict mode: fail unless the receipt
   *                   carries a valid authorization binding. Absent by
   *                   default, so unbound bundles keep the 15 JS checks.
   *   expectedAuthorizationKind  expected binding kind (implies require).
   *   expectedAuthorizationDigest  expected 64-hex binding digest (implies require).
   *                   Both are trimmed and lowercased, matching the Rust CLI.
   *   caseInsensitive override glob case folding. By default the page folds
   *                   ASCII case when the receipt records a windows* confinement
   *                   backend (the Rust verifier folds on Windows hosts).
   *
   * Resolves to a report:
   *   { schema, valid, ledgerValid, recomputedValid, mode, checks, issues,
   *     jsChecks, wasm, derived }
   * `valid` is true only when the WASM ledger proof and every JS /
   * binding check pass. */
  async function verifyBundle(bundle, options) {
    options = isObject(options) ? options : {};
    var b = isObject(bundle) ? bundle : {};
    var receipt = isObject(b.receipt) ? b.receipt : {};
    var proof = isObject(b.proof) ? b.proof : {};
    var snapshot = isObject(proof.snapshot) ? proof.snapshot : {};
    var nodes = isObject(snapshot.nodes) ? snapshot.nodes : {};
    var ledger = isObject(b.ledger) ? b.ledger : {};
    var treeBefore = isObject(b.tree_before) ? b.tree_before : null;
    var treeAfter = isObject(b.tree_after) ? b.tree_after : null;
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];
    var expectedKeyRaw = options.expectedPublicKey == null ? '' : String(options.expectedPublicKey).trim();
    var pinned = expectedKeyRaw !== '';
    var expectedKey = expectedKeyRaw.toLowerCase();
    var requireAuthBinding = options.requireAuthorizationBinding === true;
    var expectedAuthKind = options.expectedAuthorizationKind == null ? null : String(options.expectedAuthorizationKind).trim().toLowerCase();
    var expectedAuthDigest = options.expectedAuthorizationDigest == null ? null : String(options.expectedAuthorizationDigest).trim().toLowerCase();
    var authCheckRequired = requireAuthBinding || expectedAuthKind !== null || expectedAuthDigest !== null;
    var backend = isObject(receipt.confinement) ? String(receipt.confinement.backend || '') : '';
    var caseInsensitive = options.caseInsensitive === undefined ? /windows/i.test(backend) : !!options.caseInsensitive;
    var authorizationPresent = receipt.authorization !== undefined && receipt.authorization !== null;
    var authorizationProblem = authorizationPresent ? authorizationBindingProblem(receipt.authorization) : null;
    var unsafeInteger = findUnsafeInteger(b);
    if (unsafeInteger !== null) {
      var unsafeDetail = 'bundle contains an integer outside the exact JavaScript range (±2^53−1): ' + unsafeInteger + '; the Lens refuses to round-trip it. Use `qat aegis verify` for an exact u64 verdict.';
      return {
        schema: 'qat-aegis-js-report/1',
        valid: false,
        ledgerValid: false,
        recomputedValid: false,
        mode: pinned ? 'pinned' : 'self-consistent',
        expectedPublicKey: pinned ? expectedKey : null,
        checks: [{
          id: 'safe-integers',
          layer: 'js',
          title: 'Exact integer range — no IEEE-754 rounding of signed values',
          ok: false,
          detail: unsafeDetail
        }],
        issues: ['safe-integers: ' + unsafeDetail],
        jsChecks: { passed: 0, total: 1 },
        wasm: { ran: false, ok: false, error: 'skipped: unsafe integer in bundle' },
        derived: { unsafeInteger: unsafeInteger }
      };
    }

    var checks = [];
    function add(id, ok, detail) {
      checks.push({ id: id, layer: CHECK_LAYERS[id] || 'js', title: CHECK_TITLES[id] || id, ok: ok === true, detail: String(detail) });
    }

    var derived = {
      receiptId: { recorded: receipt.id === undefined ? null : receipt.id, computed: null, ok: false },
      policyHash: { recorded: receipt.policy_hash === undefined ? null : receipt.policy_hash, computed: null, ok: false },
      treeBefore: { root: null, recorded: receipt.before_root === undefined ? null : receipt.before_root, fileCount: null, ok: false },
      treeAfter: { root: null, recorded: receipt.after_root === undefined ? null : receipt.after_root, fileCount: null, ok: false },
      effectRoot: { recorded: receipt.effect_root === undefined ? null : receipt.effect_root, computed: null, ok: false },
      decision: { recorded: decisionForWire(receipt.decision), recomputed: null, effects: null, ok: false },
      authorization: {
        present: authorizationPresent,
        binding: authorizationPresent ? authorizationForWire(receipt.authorization) : null,
        problem: authorizationProblem,
        checked: false,
        ok: null,
        detail: null
      },
      diff: [],
      commit: null,
      caseInsensitive: caseInsensitive,
      effectCount: effects.length,
      nodeCount: Object.keys(nodes).length,
      recordCount: Array.isArray(snapshot.records) ? snapshot.records.length : 0
    };

    /* ---- 1. signed ledger (qat_verify.wasm report) ---- */
    var wasmOutcome = readWasmOutcome(options, receipt, proof);
    add('proof', wasmOutcome.ok, wasmOutcome.detail);

    /* ---- 2. key pin (only when requested) ---- */
    var proofKey = typeof proof.ledger_public_key === 'string' ? proof.ledger_public_key : null;
    if (pinned) {
      add('key-pin', proofKey !== null && expectedKey === proofKey,
        proofKey !== null && expectedKey === proofKey
          ? 'pinned key matches the signed proof\'s ledger key'
          : 'bundle was signed by ' + String(proofKey) + ' but the pinned public key is ' + expectedKey);
    }

    /* ---- 3. ledger ref key equals signed proof key ---- */
    var refKey = ledger.public_key;
    var keyMatches = typeof refKey === 'string' && typeof proofKey === 'string' && refKey === proofKey;
    add('ledger-public-key', keyMatches,
      keyMatches
        ? 'bundle ledger public key matches the signed proof'
        : 'bundle ledger public key does not match the signed proof');

    /* ---- 4. schemas ---- */
    var schemasOk = b.schema === BUNDLE_SCHEMA && receipt.schema === RECEIPT_SCHEMA && authorizationProblem === null;
    var schemasDetail = 'bundle schema ' + JSON.stringify(b.schema) + ', receipt schema ' + JSON.stringify(receipt.schema);
    if (authorizationPresent) {
      schemasDetail += '; ' + (authorizationProblem === null
        ? 'authorization binding present (kind ' + receipt.authorization.kind + ', algorithm ' + receipt.authorization.algorithm + ')'
        : 'authorization binding present but invalid: ' + authorizationProblem);
    }
    add('schemas', schemasOk, schemasDetail);

    /* ---- 5. receipt id ---- */
    var receiptIdComputed = null;
    var receiptIdError = null;
    try { receiptIdComputed = await receiptId(receipt); } catch (error) { receiptIdError = messageOf(error); }
    if (receiptIdError) {
      add('receipt-id', false, 'receipt id could not be computed: ' + receiptIdError);
    } else if (typeof receipt.id !== 'string' || receipt.id === '') {
      add('receipt-id', false, 'receipt has no id');
    } else {
      derived.receiptId.computed = receiptIdComputed;
      derived.receiptId.ok = receipt.id === receiptIdComputed;
      add('receipt-id', derived.receiptId.ok,
        derived.receiptId.ok
          ? 'receipt id recomputes: ' + receiptIdComputed
          : 'receipt id mismatch: recorded ' + receipt.id + ', recomputed ' + receiptIdComputed);
    }

    /* ---- 6. tree roots ---- */
    var beforeRoot = null;
    var afterRoot = null;
    var treeError = null;
    try {
      if (treeBefore) { beforeRoot = await treeRoot(treeBefore); }
      if (treeAfter) { afterRoot = await treeRoot(treeAfter); }
    } catch (error) { treeError = messageOf(error); }
    if (treeError) {
      add('tree-roots', false, 'tree root error: ' + treeError);
    } else {
      var beforeOk = beforeRoot !== null && beforeRoot === receipt.before_root;
      var afterOk = afterRoot !== null && afterRoot === receipt.after_root;
      derived.treeBefore.root = beforeRoot;
      derived.treeBefore.fileCount = treeBefore && Array.isArray(treeBefore.files) ? treeBefore.files.length : null;
      derived.treeBefore.ok = beforeOk;
      derived.treeAfter.root = afterRoot;
      derived.treeAfter.fileCount = treeAfter && Array.isArray(treeAfter.files) ? treeAfter.files.length : null;
      derived.treeAfter.ok = afterOk;
      var treeOk = beforeOk && afterOk;
      var treeDetail;
      if (treeOk) {
        treeDetail = 'before matches (' + derived.treeBefore.fileCount + ' files); after matches (' + derived.treeAfter.fileCount + ' files)';
      } else {
        var parts = [];
        if (!beforeOk) { parts.push('before MISMATCH: recorded ' + String(receipt.before_root) + ', recomputed ' + String(beforeRoot)); }
        if (!afterOk) { parts.push('after MISMATCH: recorded ' + String(receipt.after_root) + ', recomputed ' + String(afterRoot)); }
        treeDetail = parts.join('; ');
      }
      add('tree-roots', treeOk, treeDetail);
    }

    /* ---- 7. tree diff vs signed effects ---- */
    var observedDiff = [];
    try {
      observedDiff = treeDiff(treeBefore, treeAfter);
      derived.diff = observedDiff;
    } catch (error) {
      add('effect-diff', false, 'tree diff could not be computed: ' + messageOf(error));
    }
    if (derived.diff === observedDiff && observedDiff.length >= 0) {
      var signedFacts = effects.map(function (effect) {
        var e = isObject(effect) ? effect : {};
        return {
          kind: e.kind,
          path: e.path,
          before: e.before === undefined ? null : e.before,
          after: e.after === undefined ? null : e.after,
          bytes_changed: e.bytes_changed
        };
      });
      var diffOk = observedDiff.length === signedFacts.length;
      var mismatch = null;
      if (diffOk) { mismatch = firstDiffIndex(observedDiff, signedFacts); }
      if (diffOk && !mismatch) {
        add('effect-diff', true, observedDiff.length + ' effect(s) recomputed from the trees and match the signed receipt');
      } else if (observedDiff.length !== signedFacts.length) {
        add('effect-diff', false, 'tree diff (' + observedDiff.length + ' effect(s)) does not match receipt effects (' + signedFacts.length + ')');
      } else {
        add('effect-diff', false, 'tree diff differs at effect #' + (mismatch.index + 1) + ' (' + String(mismatch.signed && mismatch.signed.path) + '): ' + mismatch.field + ' is ' + String(mismatch.observed) + ' from the trees but ' + String(mismatch.signed) + ' in the receipt');
      }
    }

    /* ---- 8. effect facts ---- */
    try {
      var facts = effectFacts(effects, treeBefore, treeAfter);
      add('effect-facts', facts.ok,
        facts.ok
          ? effects.length + ' effect fact(s) derive from the tree entries: kinds, before/after digests and byte counts agree'
          : facts.problems.join('; '));
    } catch (error) {
      add('effect-facts', false, 'effect facts could not be checked: ' + messageOf(error));
    }

    /* ---- 9. policy hash ---- */
    var policyComputed = null;
    var policyError = null;
    try { policyComputed = await policyHash(receipt.policy); } catch (error) { policyError = messageOf(error); }
    if (policyError) {
      add('policy-hash', false, 'policy hash could not be computed: ' + policyError);
    } else {
      derived.policyHash.computed = policyComputed;
      derived.policyHash.ok = policyComputed === receipt.policy_hash;
      add('policy-hash', derived.policyHash.ok,
        derived.policyHash.ok
          ? 'policy hash recomputes: ' + policyComputed
          : 'policy hash mismatch: receipt ' + String(receipt.policy_hash) + ', recomputed ' + policyComputed);
    }

    /* ---- 10. policy verdict ---- */
    try {
      var evaluation = evaluateEffects(receipt.policy, effects, receipt.execution, { caseInsensitive: caseInsensitive });
      derived.decision.recomputed = evaluation.decision;
      derived.decision.effects = evaluation.effects;
      var signedDecision = decisionForWire(receipt.decision);
      var verdictOk = sameJson(evaluation.decision, signedDecision);
      var verdictProblem = null;
      if (verdictOk) {
        for (var vi = 0; vi < evaluation.effects.length; vi++) {
          var recomputedEffect = evaluation.effects[vi];
          var signedEffect = isObject(effects[vi]) ? effects[vi] : {};
          if (recomputedEffect.allowed !== signedEffect.allowed || !sameJson(recomputedEffect.reasons, Array.isArray(signedEffect.reasons) ? signedEffect.reasons : [])) {
            verdictOk = false;
            verdictProblem = 'effect #' + (vi + 1) + ' (' + String(signedEffect.path) + '): recomputed allowed=' + recomputedEffect.allowed + ' reasons=' + JSON.stringify(recomputedEffect.reasons) + ', signed allowed=' + signedEffect.allowed + ' reasons=' + JSON.stringify(signedEffect.reasons) + '; ';
            break;
          }
        }
      }
      derived.decision.ok = verdictOk;
      if (verdictOk) {
        add('policy-verdict', true, 'policy verdict recomputes: ' + evaluation.decision.outcome + ' ' + JSON.stringify(evaluation.decision.reasons) + ' (' + effects.length + ' effect(s) agree)');
      } else {
        var baseProblem = verdictProblem || ('verdict mismatch: receipt ' + JSON.stringify(signedDecision) + ', recomputed ' + JSON.stringify(evaluation.decision));
        add('policy-verdict', false, baseProblem);
      }
    } catch (error) {
      add('policy-verdict', false, 'policy verdict could not be recomputed: ' + messageOf(error));
    }

    /* ---- 11. effect root ---- */
    var effectRootComputed = null;
    var effectRootError = null;
    try { effectRootComputed = await effectRoot(effects); } catch (error) { effectRootError = messageOf(error); }
    if (effectRootError) {
      add('effect-root', false, 'effect root could not be computed: ' + effectRootError);
    } else {
      derived.effectRoot.computed = effectRootComputed;
      derived.effectRoot.ok = effectRootComputed === receipt.effect_root;
      add('effect-root', derived.effectRoot.ok,
        derived.effectRoot.ok
          ? 'effect root recomputes: ' + effectRootComputed
          : 'effect root mismatch: receipt ' + String(receipt.effect_root) + ', recomputed ' + effectRootComputed);
    }

    /* ---- 12–14. node bindings ---- */
    try {
      var effectNodes = checkEffectNodes(receipt, proof, ledger);
      add('effect-nodes', effectNodes.ok, effectNodes.detail);
    } catch (error) {
      add('effect-nodes', false, 'effect nodes could not be checked: ' + messageOf(error));
    }
    try {
      var transactionNode = checkTransactionNode(receipt, proof, ledger);
      add('transaction-node', transactionNode.ok, transactionNode.detail);
    } catch (error) {
      add('transaction-node', false, 'transaction node could not be checked: ' + messageOf(error));
    }
    try {
      var decisionNode = checkDecisionNode(receipt, proof, ledger);
      add('decision-node', decisionNode.ok, decisionNode.detail);
    } catch (error) {
      add('decision-node', false, 'decision node could not be checked: ' + messageOf(error));
    }

    /* ---- 15. ledger anchors ---- */
    try {
      var anchors = checkLedgerAnchors(proof, ledger);
      add('ledger-anchors', anchors.ok, anchors.detail);
    } catch (error) {
      add('ledger-anchors', false, 'ledger anchors could not be checked: ' + messageOf(error));
    }

    /* ---- 16. commit consistency ---- */
    try {
      var commit = verifyCommitConsistency(receipt);
      derived.commit = commit;
      add('commit-consistency', commit.ok,
        commit.ok
          ? 'commit state ' + String(receipt.commit && receipt.commit.status) + ' is consistent with outcome ' + String(receipt.decision && receipt.decision.outcome) + ' (' + (receipt.commit && receipt.commit.files_written) + ' written, ' + (receipt.commit && receipt.commit.files_deleted) + ' deleted)'
          : commit.problems.join('; '));
    } catch (error) {
      add('commit-consistency', false, 'commit consistency could not be checked: ' + messageOf(error));
    }

    /* ---- 17. authorization binding (only when present or required) ---- */
    if (authorizationPresent || authCheckRequired) {
      var authResult = authorizationCheckResult(receipt.authorization, authorizationPresent, authorizationProblem, expectedAuthKind, expectedAuthDigest);
      derived.authorization.checked = true;
      derived.authorization.ok = authResult.ok;
      derived.authorization.detail = authResult.detail;
      add('authorization-binding', authResult.ok, authResult.detail);
    }

    /* ---- final verdict ---- */
    var ledgerCheck = checks.filter(function (c) { return c.layer === 'ledger'; });
    var jsCheckList = checks.filter(function (c) { return c.layer !== 'ledger'; });
    var ledgerValid = ledgerCheck.every(function (c) { return c.ok; });
    var recomputedValid = jsCheckList.every(function (c) { return c.ok; });
    var issues = checks.filter(function (c) { return !c.ok; }).map(function (c) { return c.id + ': ' + c.detail; });
    return {
      schema: 'qat-aegis-js-report/1',
      valid: ledgerValid && recomputedValid,
      ledgerValid: ledgerValid,
      recomputedValid: recomputedValid,
      mode: pinned ? 'pinned' : 'self-consistent',
      expectedPublicKey: pinned ? expectedKey : null,
      checks: checks,
      issues: issues,
      jsChecks: {
        passed: jsCheckList.filter(function (c) { return c.ok; }).length,
        total: jsCheckList.length
      },
      wasm: wasmOutcome.summary,
      derived: derived
    };
  }

  /* ------------------------------------------------------------------ */
  /* In-memory forgery lab                                               */
  /* ------------------------------------------------------------------ */
  /* Pure helpers: each returns a new bundle (the input is never mutated)
   * plus a one-line description of exactly what was rewritten. The forgery
   * deliberately leaves the signed proof (or other commitments) alone, so
   * the page can show which witness notices. */

  function flipFirstHex(value) {
    var text = String(value == null ? '' : value);
    if (text === '') { return '0'.repeat(64); }
    return (text.charAt(0) === '0' ? '1' : '0') + text.slice(1);
  }

  function shortHex(value, length) {
    var text = String(value == null ? '' : value);
    var n = length || 12;
    return text.length > n ? text.slice(0, n) + '…' : text;
  }

  function applyTamper(bundle, kind) {
    if (!isObject(bundle)) { throw new Error('no bundle to tamper with'); }
    var copy = deepClone(bundle);
    var receipt = copy.receipt;
    if (!isObject(receipt)) { throw new Error('bundle has no receipt'); }
    var effects = Array.isArray(receipt.effects) ? receipt.effects : [];

    if (kind === 'preview') {
      if (!effects.length) { throw new Error('bundle has no effects to forge a preview on'); }
      var target = -1;
      for (var i = effects.length - 1; i >= 0; i--) {
        if (isObject(effects[i]) && typeof effects[i].preview_after === 'string') { target = i; break; }
      }
      if (target === -1) { target = effects.length - 1; }
      var pe = effects[target];
      var existing = typeof pe.preview_after === 'string' ? pe.preview_after : '';
      var forged = existing + (existing !== '' && !/\n$/.test(existing) ? '\n' : '') + '// forged in memory — this line was never signed';
      pe.preview_after = forged;
      return {
        kind: kind,
        bundle: copy,
        description: 'receipt.effects[' + target + '].preview_after (' + String(pe.path) + ') appended a forged line; nothing else changed',
        target: 'receipt.effects[' + target + '].preview_after'
      };
    }

    if (kind === 'verdict') {
      var previous = isObject(receipt.decision) ? receipt.decision : {};
      var nextOutcome = previous.outcome === 'allow' ? 'block' : 'allow';
      receipt.decision = { outcome: nextOutcome, reasons: ['forged_verdict'] };
      return {
        kind: kind,
        bundle: copy,
        description: 'receipt.decision rewritten from ' + JSON.stringify(previous.outcome || null) + ' ' + JSON.stringify(previous.reasons || []) + ' to ' + JSON.stringify(nextOutcome) + ' ["forged_verdict"]',
        target: 'receipt.decision'
      };
    }

    if (kind === 'effect') {
      if (!effects.length) { throw new Error('bundle has no effects to forge'); }
      var ei = effects.length - 1;
      var ef = effects[ei];
      var beforeBytes = typeof ef.bytes_changed === 'number' ? ef.bytes_changed : 0;
      var afterBytes = beforeBytes > 0 ? beforeBytes - 1 : beforeBytes + 1;
      ef.bytes_changed = afterBytes;
      return {
        kind: kind,
        bundle: copy,
        description: 'receipt.effects[' + ei + '].bytes_changed (' + String(ef.path) + ') rewritten from ' + beforeBytes + ' to ' + afterBytes + '; the trees are unchanged',
        target: 'receipt.effects[' + ei + '].bytes_changed'
      };
    }

    if (kind === 'tree') {
      var afterTree = isObject(copy.tree_after) ? copy.tree_after : null;
      var files = afterTree && Array.isArray(afterTree.files) ? afterTree.files : [];
      if (!files.length) { throw new Error('bundle has no tree_after files to rewrite'); }
      var fi = -1;
      for (var ti = effects.length - 1; ti >= 0; ti--) {
        var te = effects[ti];
        if (isObject(te) && isObject(te.after) && typeof te.after.sha256 === 'string') {
          for (var fj = 0; fj < files.length; fj++) {
            if (isObject(files[fj]) && files[fj].path === te.path) { fi = fj; break; }
          }
          if (fi !== -1) { break; }
        }
      }
      if (fi === -1) { fi = files.length - 1; }
      var file = files[fi];
      var oldSha = file && file.sha256;
      file.sha256 = flipFirstHex(oldSha);
      return {
        kind: kind,
        bundle: copy,
        description: 'tree_after.files[' + fi + '].sha256 (' + String(file.path) + ') rewritten ' + shortHex(oldSha, 10) + ' → ' + shortHex(file.sha256, 10) + '; receipt and tree_before unchanged',
        target: 'tree_after.files[' + fi + '].sha256'
      };
    }

    if (kind === 'policy') {
      if (!isObject(receipt.policy)) { throw new Error('bundle has no policy to rewrite'); }
      var previousAllow = receipt.policy.allow_write;
      receipt.policy.allow_write = ['**'];
      return {
        kind: kind,
        bundle: copy,
        description: 'receipt.policy.allow_write replaced ' + JSON.stringify(previousAllow) + ' → ["**"]; policy_hash not updated',
        target: 'receipt.policy.allow_write'
      };
    }

    if (kind === 'commit') {
      if (!isObject(receipt.commit)) { throw new Error('bundle has no commit record to fake'); }
      var commit = receipt.commit;
      var oldPost = commit.post_root;
      var oldWritten = commit.files_written;
      var fakePost = receipt.before_root;
      if (typeof fakePost !== 'string' || fakePost === receipt.after_root) { fakePost = flipFirstHex(String(receipt.after_root || '')); }
      commit.post_root = fakePost;
      commit.files_written = typeof oldWritten === 'number' && oldWritten > 0 ? oldWritten - 1 : oldWritten + 1;
      return {
        kind: kind,
        bundle: copy,
        description: 'receipt.commit.post_root rewritten ' + shortHex(oldPost, 10) + ' → ' + shortHex(fakePost, 10) + ' and files_written ' + oldWritten + ' → ' + commit.files_written + '; status still ' + JSON.stringify(commit.status),
        target: 'receipt.commit.{post_root,files_written}'
      };
    }

    if (kind === 'ledger') {
      var proof = isObject(copy.proof) ? copy.proof : null;
      var snap = proof && isObject(proof.snapshot) ? proof.snapshot : null;
      var nodeMap = snap && isObject(snap.nodes) ? snap.nodes : null;
      var records = snap && Array.isArray(snap.records) ? snap.records : [];
      var decisionId = isObject(copy.ledger) ? copy.ledger.decision_node_id : null;
      var node = nodeMap && typeof decisionId === 'string' && isObject(nodeMap[decisionId]) ? nodeMap[decisionId] : null;
      var recNode = null;
      if (node) {
        for (var ri = 0; ri < records.length; ri++) {
          var rec = records[ri];
          if (rec && rec.record_type === 'node' && isObject(rec.node) && rec.node.id === decisionId) { recNode = rec.node; break; }
        }
      }
      if (node && recNode && isObject(node.attributes) && isObject(recNode.attributes)) {
        var oldOutcome = node.attributes.outcome;
        var newOutcome = oldOutcome === 'allow' ? 'block' : 'allow';
        node.attributes.outcome = newOutcome;
        recNode.attributes.outcome = newOutcome;
        return {
          kind: kind,
          bundle: copy,
          description: 'proof decision node ' + shortHex(decisionId, 12) + ' attributes.outcome rewritten ' + JSON.stringify(oldOutcome) + ' → ' + JSON.stringify(newOutcome) + ' in the record and its mirror; signature not re-sealed',
          target: 'proof.snapshot.nodes[decision_node_id].attributes.outcome'
        };
      }
      if (proof && typeof proof.signature === 'string') {
        var oldSig = proof.signature;
        proof.signature = flipFirstHex(oldSig);
        return {
          kind: kind,
          bundle: copy,
          description: 'proof.signature flipped ' + shortHex(oldSig, 12) + ' → ' + shortHex(proof.signature, 12),
          target: 'proof.signature'
        };
      }
      throw new Error('bundle has no signed decision node or proof signature to forge');
    }

    throw new Error('unknown tamper kind ' + JSON.stringify(kind));
  }

  /* Reject integers outside the exact IEEE-754 range before parsing. This
   * prevents a bundle with e.g. 2^53+1 from being rounded into a different
   * receipt value while its proof still verifies (the documented browser
   * integer bound; Rust remains exact for all u64). Strings are removed first
   * so hashes, keys and text fields cannot trigger a false rejection. */
  function assertSafeJsonIntegers(text) {
    var withoutStrings = String(text).replace(/"(?:\\.|[^"\\])*"/g, '""');
    var number = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    var match;
    var max = BigInt('9007199254740991');
    while ((match = number.exec(withoutStrings)) !== null) {
      if (/[.eE]/.test(match[0])) { continue; }
      var value;
      try { value = BigInt(match[0]); } catch (error) { return false; }
      if (value > max || value < -max) { return false; }
    }
    return true;
  }

  function findUnsafeInteger(value) {
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) { return String(value); }
      if (value > Number.MAX_SAFE_INTEGER || value < -Number.MAX_SAFE_INTEGER) {
        return String(value);
      }
      return null;
    }
    if (Array.isArray(value)) {
      for (var i = 0; i < value.length; i++) {
        var found = findUnsafeInteger(value[i]);
        if (found !== null) { return found; }
      }
      return null;
    }
    if (isObject(value)) {
      var keys = Object.keys(value);
      for (var k = 0; k < keys.length; k++) {
        var nested = findUnsafeInteger(value[keys[k]]);
        if (nested !== null) { return nested; }
      }
    }
    return null;
  }

  return {
    schema: 'qat-aegis-js/1',
    BUNDLE_SCHEMA: BUNDLE_SCHEMA,
    RECEIPT_SCHEMA: RECEIPT_SCHEMA,
    AUTHORIZATION_BINDING_SCHEMA: AUTHORIZATION_BINDING_SCHEMA,
    POLICY_SCHEMA: POLICY_SCHEMA,
    TREE_SCHEMA: TREE_SCHEMA,
    SIJILL_FORMAT: SIJILL_FORMAT,
    EFFECT_NODE_SCHEMA: EFFECT_NODE_SCHEMA,
    TRANSACTION_NODE_SCHEMA: TRANSACTION_NODE_SCHEMA,
    DECISION_NODE_SCHEMA: DECISION_NODE_SCHEMA,
    DOMAINS: DOMAINS,
    CHECK_TITLES: CHECK_TITLES,
    CHECK_LAYERS: CHECK_LAYERS,
    TAMPER_KINDS: TAMPER_KINDS,
    canonicalJson: canonicalJson,
    compareCodePoints: compareCodePoints,
    sha256Hex: sha256Hex,
    sha256BytesHex: sha256BytesHex,
    sha256Prefixed: sha256Prefixed,
    receiptId: receiptId,
    policyHash: policyHash,
    treeRoot: treeRoot,
    effectRoot: effectRoot,
    treeDiff: treeDiff,
    effectFacts: effectFacts,
    matchesGlob: matchesGlob,
    evaluateEffects: evaluateEffects,
    verifyCommitConsistency: verifyCommitConsistency,
    verifyBundle: verifyBundle,
    applyTamper: applyTamper,
    effectForWire: effectForWire,
    receiptForWire: receiptForWire,
    authorizationForWire: authorizationForWire,
    authorizationBindingProblem: authorizationBindingProblem,
    treeForWire: treeForWire,
    assertSafeJsonIntegers: assertSafeJsonIntegers,
    shortHex: shortHex,
    deepClone: deepClone
  };
});
