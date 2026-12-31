/*
 * QAT — receipt verifier (signed .qat-proof + qat.redacted-proof/1 projections).
 *
 * Browser-native, zero backend, zero third-party libraries. This file:
 *   - verifies a signed .qat-proof by running the real qat-verify-wasm binary
 *     (docs/wasm/qat_verify.wasm) through docs/wasm/verify_shim.js;
 *   - verifies a qat.redacted-proof/1 projection in the browser: BLAKE3 field
 *     commitments, openings, manifest/markers, metadata consistency, and — when
 *     the original .qat-proof is supplied — every reference, commitment and
 *     opening against the verified original, plus exact projection equality;
 *   - mirrors the checks of `qat proof verify-redacted` (crates/qat-cli/src/redact.rs)
 *     with one deliberate difference: it does not need a CLI. Like the CLI, a
 *     full pass (verified-against-original) requires the original AND an
 *     out-of-band pinned ledger public key. Without the original it reports
 *     self-consistent-only; without the pin it reports anchored-unpinned. Neither
 *     is a pass, because an unpinned or unanchored check is not an identity claim.
 *
 * Crypto:
 *   - BLAKE3 is implemented here in pure JS (one-shot, full Merkle tree) and is
 *     validated against the official BLAKE3 test vectors (see tests/).
 *   - SHA-256 is implemented in pure JS so proof_sha256 works over file:// too.
 *   - Ed25519 signatures, the BLAKE3 record chain, parent DAG and bundle seal are
 *     NOT reimplemented here: they are verified by qat_verify.wasm.
 *
 * Honest limits (also on the page and in docs/VERIFY_RECEIPT.md):
 *   - The redacted projection is NOT signed and the original signature never
 *     covers it. verified-against-original only means the browser checked the
 *     original and recomputed the projection against it.
 *   - Canonical JSON number formatting mirrors serde_json for JSON integers
 *     within IEEE-754's safe range and for non-integer numbers that round-trip
 *     exactly (JS Number -> JSON). Values outside that range are refused as
 *     "unsupported" for commitment recomputation instead of being guessed at.
 *   - Low-entropy hidden values can be guessed from the public salt+commitment.
 *   - This is a local verifier, not an audit.
 *
 * Exposes window.QatReceipt { blake3Bytes, blake3Hex, sha256Hex, canonicalJson,
 *   fieldCommitment, evaluateRedacted, ... } for tests and other local pages.
 */
(function (root) {
  'use strict';

  var hasOwn = Object.prototype.hasOwnProperty;
  var textEncoder = new TextEncoder();

  function utf8(text) { return textEncoder.encode(String(text)); }

  function toHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? '0' + h : h;
    }
    return out;
  }

  function hexToBytes(hex) {
    if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new Error('invalid hex string');
    }
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function concatBytes(parts) {
    var length = 0;
    for (var i = 0; i < parts.length; i++) length += parts[i].length;
    var out = new Uint8Array(length);
    var offset = 0;
    for (var j = 0; j < parts.length; j++) { out.set(parts[j], offset); offset += parts[j].length; }
    return out;
  }

  function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  /* ------------------------------------------------------------------ */
  /* BLAKE3 (one-shot, full binary tree; official test vectors tested)   */
  /* ------------------------------------------------------------------ */

  var B3_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
  var B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
  var B3_CHUNK_START = 1, B3_CHUNK_END = 2, B3_PARENT = 4, B3_ROOT = 8;

  function rotr32(x, n) { return (x >>> n) | (x << (32 - n)); }

  function b3G(s, a, b, c, d, mx, my) {
    s[a] = (s[a] + s[b] + mx) >>> 0; s[d] = rotr32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotr32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + my) >>> 0; s[d] = rotr32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotr32(s[b] ^ s[c], 7);
  }

  function b3Round(s, m) {
    b3G(s, 0, 4, 8, 12, m[0], m[1]); b3G(s, 1, 5, 9, 13, m[2], m[3]);
    b3G(s, 2, 6, 10, 14, m[4], m[5]); b3G(s, 3, 7, 11, 15, m[6], m[7]);
    b3G(s, 0, 5, 10, 15, m[8], m[9]); b3G(s, 1, 6, 11, 12, m[10], m[11]);
    b3G(s, 2, 7, 8, 13, m[12], m[13]); b3G(s, 3, 4, 9, 14, m[14], m[15]);
  }

  function b3Compress(cv, blockWords, counter, blockLen, flags) {
    var s = new Uint32Array(16);
    for (var i = 0; i < 8; i++) s[i] = cv[i];
    s[8] = B3_IV[0]; s[9] = B3_IV[1]; s[10] = B3_IV[2]; s[11] = B3_IV[3];
    s[12] = counter >>> 0;
    s[13] = Math.floor(counter / 0x100000000) >>> 0;
    s[14] = blockLen;
    s[15] = flags;
    var m = blockWords;
    for (var r = 0; r < 7; r++) {
      b3Round(s, m);
      if (r < 6) {
        var next = new Uint32Array(16);
        for (var j = 0; j < 16; j++) next[j] = m[B3_PERM[j]];
        m = next;
      }
    }
    var out = new Uint32Array(16);
    for (var k = 0; k < 8; k++) { out[k] = s[k] ^ s[k + 8]; out[k + 8] = s[k + 8] ^ cv[k]; }
    return out;
  }

  function b3WordsFromBytes(bytes, start, length) {
    var words = new Uint32Array(16);
    for (var i = 0; i < length; i++) {
      words[i >> 2] = (words[i >> 2] | (bytes[start + i] << ((i & 3) * 8))) >>> 0;
    }
    return words;
  }

  // Returns the Output object for one chunk: the parent/root construction needs
  // the input chaining value, block, counter, length and flags of the last block.
  function b3ChunkOutput(bytes, start, length, chunkCounter) {
    var blockCount = Math.max(1, Math.ceil(length / 64));
    var cv = B3_IV;
    for (var b = 0; b < blockCount; b++) {
      var blockStart = start + b * 64;
      var blockLen = Math.min(64, length - b * 64);
      var words = b3WordsFromBytes(bytes, blockStart, blockLen);
      var flags = (b === 0 ? B3_CHUNK_START : 0) | (b === blockCount - 1 ? B3_CHUNK_END : 0);
      var out = b3Compress(cv, words, chunkCounter, blockLen, flags);
      if (b === blockCount - 1) {
        return { inputCv: cv, blockWords: words, counter: chunkCounter, blockLen: blockLen, flags: flags };
      }
      cv = out.slice(0, 8);
    }
    throw new Error('unreachable: empty chunk');
  }

  function b3ChainingValue(output) {
    return b3Compress(output.inputCv, output.blockWords, output.counter, output.blockLen, output.flags).slice(0, 8);
  }

  function b3ParentOutput(leftCv, rightCv) {
    var words = new Uint32Array(16);
    words.set(leftCv, 0);
    words.set(rightCv, 8);
    return { inputCv: B3_IV, blockWords: words, counter: 0, blockLen: 64, flags: B3_PARENT };
  }

  function blake3Bytes(input) {
    var bytes = input instanceof Uint8Array ? input : (input instanceof ArrayBuffer ? new Uint8Array(input) : utf8(input));
    var chunkCount = Math.max(1, Math.ceil(bytes.length / 1024));
    var stack = [];
    for (var i = 0; i < chunkCount - 1; i++) {
      var chunk = bytes.subarray(i * 1024, (i + 1) * 1024);
      var cv = b3ChainingValue(b3ChunkOutput(chunk, 0, chunk.length, i));
      var total = i + 1;
      while (total % 2 === 0) {
        var left = stack.pop();
        cv = b3ChainingValue(b3ParentOutput(left, cv));
        total >>= 1;
      }
      stack.push(cv);
    }
    var lastStart = (chunkCount - 1) * 1024;
    var last = bytes.subarray(lastStart);
    var output = b3ChunkOutput(last, 0, last.length, chunkCount - 1);
    while (stack.length) {
      var leftCv = stack.pop();
      output = b3ParentOutput(leftCv, b3ChainingValue(output));
    }
    var root = b3Compress(output.inputCv, output.blockWords, output.counter, output.blockLen, output.flags | B3_ROOT);
    var result = new Uint8Array(32);
    var view = new DataView(result.buffer);
    for (var w = 0; w < 8; w++) view.setUint32(w * 4, root[w], true);
    return result;
  }

  function blake3Hex(input) { return toHex(blake3Bytes(input)); }

  /* ------------------------------------------------------------------ */
  /* SHA-256 (pure JS; exact bytes -> proof_sha256)                      */
  /* ------------------------------------------------------------------ */

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function sha256Bytes(input) {
    var bytes = input instanceof Uint8Array ? input : (input instanceof ArrayBuffer ? new Uint8Array(input) : utf8(input));
    var bitLen = bytes.length * 8;
    var padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    var view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);
    view.setUint32(padded.length - 4, (bitLen >>> 0), false);
    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);
    for (var off = 0; off < padded.length; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
      for (i = 16; i < 64; i++) {
        var s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (i = 0; i < 64; i++) {
        var S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        var ch = (e & f) ^ ((~e) & g);
        var temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        var S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var outView = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach(function (value, index) { outView.setUint32(index * 4, value, false); });
    return out;
  }

  function sha256Hex(input) { return toHex(sha256Bytes(input)); }

  /* ------------------------------------------------------------------ */
  /* Canonical JSON — mirrors crates/qat-verify-wasm/src/canonical.rs    */
  /* ------------------------------------------------------------------ */

  function compareCodePoints(left, right) {
    var a = Array.from(left), b = Array.from(right);
    var n = Math.min(a.length, b.length);
    for (var i = 0; i < n; i++) {
      var ca = a[i].codePointAt(0), cb = b[i].codePointAt(0);
      if (ca !== cb) return ca < cb ? -1 : 1;
    }
    return a.length - b.length;
  }

  // Returns { text, issues }. `issues` lists JSON numbers whose exact serde_json
  // decimal form cannot be guaranteed by JS's Number formatting. Callers must
  // treat a non-empty issues list as "unsupported", never as a mismatch.
  function canonicalJson(value) {
    var issues = [];
    function encode(v) {
      if (v === null) return 'null';
      if (v === true) return 'true';
      if (v === false) return 'false';
      if (typeof v === 'number') {
        if (Object.is(v, -0) || !Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v)) ||
            (!Number.isInteger(v) && Number(String(v)) !== v)) {
          issues.push(String(v));
        }
        return JSON.stringify(v);
      }
      if (typeof v === 'string') return JSON.stringify(v);
      if (Array.isArray(v)) {
        var parts = [];
        for (var i = 0; i < v.length; i++) parts.push(encode(v[i]));
        return '[' + parts.join(',') + ']';
      }
      if (typeof v === 'object') {
        var keys = Object.keys(v).sort(compareCodePoints);
        var fields = [];
        for (var k = 0; k < keys.length; k++) fields.push(JSON.stringify(keys[k]) + ':' + encode(v[keys[k]]));
        return '{' + fields.join(',') + '}';
      }
      throw new Error('value is not JSON-serialisable');
    }
    var text = encode(value);
    return { text: text, issues: issues };
  }

  /* ------------------------------------------------------------------ */
  /* Redaction constants and helpers (qat.redacted-proof/1)              */
  /* ------------------------------------------------------------------ */

  var REDACTED_FORMAT = 'qat.redacted-proof/1';
  var SIJILL_FORMAT = 'qat-sijill/1';
  var REDACTED_KIND = 'redacted-projection';
  var REDACTOR = 'qat-redact/1';
  var MARKER_KEY = '$qat_redacted';
  var COMMITMENT_DOMAIN = 'qat.redacted-proof/v1/field';
  var COMMITMENT_SCHEME = 'blake3-salted/1';
  var COMMITMENT_DESCRIPTOR = 'canonical_json({"path": JSON Pointer of the redacted value, "value": redacted JSON value})';
  var COMMITMENT_PREIMAGE = 'domain || 0x00 || salt[32] || 0x00 || descriptor';

  var NOTICE = 'REDACTED PROJECTION - NOT A SIGNED QAT PROOF. Ed25519 and BLAKE3 signature/chain verification applies to the original unredacted .qat-proof only. This projection has been modified, so the original signature does NOT cover it. Verify with: qat proof verify-redacted <THIS FILE> --original <ORIGINAL.qat-proof> [--public-key <LEDGER_HEX>].';

  // Exact fixed recipe from crates/qat-cli/src/redact.rs (RECIPE). A document
  // whose recipe differs is rejected, so its recipe cannot describe checks that
  // this verifier does not actually perform.
  var RECIPE = [
    '1. Require format=qat.redacted-proof/1, kind=redacted-projection, verifier=qat-redact/1, the fixed notice, and this exact recipe.',
    '2. Require every redaction path to be a unique JSON Pointer with no redaction nested inside another; require the value at that path in projection to be {"$qat_redacted": commitment}; require salt and commitment to be 64 lowercase hex.',
    '3. For every opening, require a matching revealed redaction with the same salt and value_type; recompute commitment = hex(BLAKE3(\'qat.redacted-proof/v1/field\' || 0x00 || salt[32] || 0x00 || canonical_json({path, value}))) and require equality with the manifest commitment.',
    '4. Require every revealed redaction to have exactly one opening and every hidden redaction to have none.',
    '5. Compare unredacted projection fields format, issued_at_us, ledger_public_key, bundle_hash and snapshot.head with the original reference; a mismatch is rejected. A match is only a consistency check, not proof of origin.',
    '6. WITHOUT --original, or WITHOUT --public-key, the result is rejected. Internal consistency is not a pass. A pass requires the signed original and a pinned ledger public key.',
    '7. WITH --original and --public-key: verify the original .qat-proof end to end (BLAKE3 chain, record and bundle Ed25519 signatures), require --public-key to equal the ledger key, and require sha256(exact original bytes) = original.proof_sha256.',
    '8. WITH --original: require original head, ledger_public_key, bundle_hash, format, issued_at_us and record count to equal the original reference; recompute every redaction commitment from the original value at its path and the manifest salt; require every opening value to equal the original value.',
    '9. WITH --original: replace every redaction path in a copy of the original with its marker and require the result to equal projection exactly (all unredacted content is bound to the signed original). Report verified-against-original only when steps 7-9 pass; otherwise rejected.',
    '10. The redacted projection itself is never signed and is never covered by the original signature. The original file is not modified or erased.'
  ];

  var REDACTED_KEYS = ['format', 'kind', 'notice', 'verifier', 'created_at_us', 'original', 'commitment', 'redactions', 'openings', 'projection', 'recipe'];
  var ORIGINAL_KEYS = ['format', 'head', 'ledger_public_key', 'bundle_hash', 'issued_at_us', 'record_count', 'proof_sha256'];
  var COMMITMENT_KEYS = ['scheme', 'hash', 'domain', 'descriptor', 'preimage', 'salt_bytes', 'encoding'];
  var REDACTION_KEYS = ['path', 'commitment', 'salt', 'value_type', 'revealed'];
  var OPENING_KEYS = ['path', 'salt', 'value'];
  var VALUE_TYPES = { 'null': 1, 'boolean': 1, 'number': 1, 'string': 1, 'array': 1, 'object': 1 };

  function isPlainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

  function isLowerHex(text, bytes) {
    return typeof text === 'string' && text.length === bytes * 2 && /^[0-9a-f]+$/.test(text);
  }

  function hasExactKeys(obj, keys) {
    if (!isPlainObject(obj)) return 'must be an object';
    var actual = Object.keys(obj);
    for (var i = 0; i < actual.length; i++) {
      if (keys.indexOf(actual[i]) < 0) return 'has unknown field "' + actual[i] + '"';
    }
    for (var j = 0; j < keys.length; j++) {
      if (!hasOwn.call(obj, keys[j])) return 'is missing field "' + keys[j] + '"';
    }
    return null;
  }

  function valueType(value) {
    if (value === null) return 'null';
    if (Array.isArray(value)) return 'array';
    return typeof value;
  }

  function deepEqual(a, b) {
    if (a === b) return true;
    if (typeof a !== typeof b) return false;
    if (a === null || b === null || typeof a !== 'object') return false;
    var aArray = Array.isArray(a), bArray = Array.isArray(b);
    if (aArray !== bArray) return false;
    if (aArray) {
      if (a.length !== b.length) return false;
      for (var i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
      return true;
    }
    var aKeys = Object.keys(a), bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) return false;
    for (var k = 0; k < aKeys.length; k++) {
      if (!hasOwn.call(b, aKeys[k])) return false;
      if (!deepEqual(a[aKeys[k]], b[aKeys[k]])) return false;
    }
    return true;
  }

  function cloneJson(value) {
    if (value === null || typeof value !== 'object') return value;
    if (Array.isArray(value)) { var arr = []; for (var i = 0; i < value.length; i++) arr.push(cloneJson(value[i])); return arr; }
    var out = {};
    var keys = Object.keys(value);
    for (var k = 0; k < keys.length; k++) out[keys[k]] = cloneJson(value[keys[k]]);
    return out;
  }

  // RFC 6901. Throws on malformed pointers.
  function parsePointer(pointer) {
    if (typeof pointer !== 'string') throw new Error('JSON Pointer must be a string');
    if (pointer === '') return [];
    if (pointer.charAt(0) !== '/') throw new Error('JSON Pointer must start with "/"');
    var rawTokens = pointer.split('/').slice(1);
    var tokens = [];
    for (var i = 0; i < rawTokens.length; i++) {
      var raw = rawTokens[i];
      var token = '';
      for (var j = 0; j < raw.length; j++) {
        var ch = raw.charAt(j);
        if (ch === '~') {
          var next = raw.charAt(j + 1);
          if (next === '0') { token += '~'; j++; }
          else if (next === '1') { token += '/'; j++; }
          else throw new Error('invalid "~" escape in JSON Pointer');
        } else token += ch;
      }
      tokens.push(token);
    }
    return tokens;
  }

  function encodePointer(tokens) {
    if (!tokens.length) return '';
    var out = '';
    for (var i = 0; i < tokens.length; i++) {
      out += '/' + String(tokens[i]).replace(/~/g, '~0').replace(/\//g, '~1');
    }
    return out;
  }

  function arrayIndex(token) {
    if (!/^(0|[1-9][0-9]*)$/.test(token)) return -1;
    var index = Number(token);
    return Number.isSafeInteger(index) ? index : -1;
  }

  // Returns { found, value }.
  function lookupPointer(rootValue, tokens) {
    var current = rootValue;
    for (var i = 0; i < tokens.length; i++) {
      var token = tokens[i];
      if (Array.isArray(current)) {
        var index = arrayIndex(token);
        if (index < 0 || index >= current.length) return { found: false, value: undefined };
        current = current[index];
      } else if (isPlainObject(current)) {
        if (!hasOwn.call(current, token)) return { found: false, value: undefined };
        current = current[token];
      } else {
        return { found: false, value: undefined };
      }
    }
    return { found: true, value: current };
  }

  function replacePointer(rootValue, tokens, replacement) {
    if (!tokens.length) throw new Error('cannot replace the document root');
    var parent = rootValue;
    for (var i = 0; i < tokens.length - 1; i++) {
      var token = tokens[i];
      if (Array.isArray(parent)) {
        var index = arrayIndex(token);
        if (index < 0 || index >= parent.length) throw new Error('path does not exist');
        parent = parent[index];
      } else if (isPlainObject(parent)) {
        if (!hasOwn.call(parent, token)) throw new Error('path does not exist');
        parent = parent[token];
      } else throw new Error('path does not exist');
    }
    var last = tokens[tokens.length - 1];
    if (Array.isArray(parent)) {
      var lastIndex = arrayIndex(last);
      if (lastIndex < 0 || lastIndex >= parent.length) throw new Error('path does not exist');
      parent[lastIndex] = replacement;
    } else if (isPlainObject(parent)) {
      if (!hasOwn.call(parent, last)) throw new Error('path does not exist');
      parent[last] = replacement;
    } else throw new Error('path does not exist');
  }

  // hex(BLAKE3(domain || 0x00 || salt[32] || 0x00 || canonical_json({path, value})))
  function fieldCommitment(path, saltHex, value) {
    var salt = hexToBytes(saltHex);
    if (salt.length !== 32) throw new Error('salt must be 32 bytes');
    var descriptor = canonicalJson({ path: path, value: value });
    var preimage = concatBytes([
      utf8(COMMITMENT_DOMAIN), Uint8Array.of(0), salt, Uint8Array.of(0), utf8(descriptor.text)
    ]);
    return { hex: blake3Hex(preimage), canonical: descriptor.text, issues: descriptor.issues };
  }

  /* ------------------------------------------------------------------ */
  /* Schema + verification (mirrors qat-cli/src/redact.rs)               */
  /* ------------------------------------------------------------------ */

  function checkRedactedSchema(doc) {
    if (!isPlainObject(doc)) return 'document must be a JSON object';
    var issue = hasExactKeys(doc, REDACTED_KEYS);
    if (issue) return 'document ' + issue;
    if (typeof doc.format !== 'string' || typeof doc.kind !== 'string' || typeof doc.notice !== 'string' || typeof doc.verifier !== 'string') {
      return 'format, kind, notice and verifier must be strings';
    }
    if (!Number.isInteger(doc.created_at_us) || !Number.isSafeInteger(doc.created_at_us)) return 'created_at_us must be an integer';
    issue = hasExactKeys(doc.original, ORIGINAL_KEYS);
    if (issue) return 'original ' + issue;
    if (typeof doc.original.format !== 'string' || typeof doc.original.head !== 'string' ||
        typeof doc.original.ledger_public_key !== 'string' || typeof doc.original.bundle_hash !== 'string' ||
        typeof doc.original.proof_sha256 !== 'string') return 'original reference fields must be strings';
    if (!Number.isInteger(doc.original.issued_at_us) || !Number.isSafeInteger(doc.original.issued_at_us)) return 'original.issued_at_us must be an integer';
    if (!Number.isInteger(doc.original.record_count) || doc.original.record_count < 0) return 'original.record_count must be a non-negative integer';
    issue = hasExactKeys(doc.commitment, COMMITMENT_KEYS);
    if (issue) return 'commitment ' + issue;
    for (var c = 0; c < COMMITMENT_KEYS.length; c++) {
      var ck = COMMITMENT_KEYS[c];
      if (ck === 'salt_bytes') {
        if (!Number.isInteger(doc.commitment[ck])) return 'commitment.salt_bytes must be an integer';
      } else if (typeof doc.commitment[ck] !== 'string') return 'commitment.' + ck + ' must be a string';
    }
    if (!Array.isArray(doc.redactions)) return 'redactions must be an array';
    if (!Array.isArray(doc.openings)) return 'openings must be an array';
    if (!Array.isArray(doc.recipe) || doc.recipe.some(function (line) { return typeof line !== 'string'; })) return 'recipe must be an array of strings';
    for (var i = 0; i < doc.redactions.length; i++) {
      var r = doc.redactions[i];
      issue = hasExactKeys(r, REDACTION_KEYS);
      if (issue) return 'redactions[' + i + '] ' + issue;
      if (typeof r.path !== 'string' || typeof r.commitment !== 'string' || typeof r.salt !== 'string' || typeof r.value_type !== 'string') {
        return 'redactions[' + i + '] path, commitment, salt and value_type must be strings';
      }
      if (typeof r.revealed !== 'boolean') return 'redactions[' + i + '].revealed must be a boolean';
    }
    for (var j = 0; j < doc.openings.length; j++) {
      var o = doc.openings[j];
      issue = hasExactKeys(o, OPENING_KEYS);
      if (issue) return 'openings[' + j + '] ' + issue;
      if (typeof o.path !== 'string' || typeof o.salt !== 'string') return 'openings[' + j + '] path and salt must be strings';
    }
    if (!hasOwn.call(doc, 'projection')) return 'document is missing field "projection"';
    return null;
  }

  function nowMs() {
    if (typeof performance !== 'undefined' && performance.now) return performance.now();
    return Date.now();
  }

  /*
   * evaluateRedacted(doc, options) -> evaluation
   *
   * options:
   *   originalText  - UTF-8 text of the original .qat-proof, or null
   *   originalBytes - exact original file bytes (Uint8Array), or null
   *   wasm          - { report, ms, exitCode } from qat_verify.wasm, or null
   *   wasmError     - string if the WASM verifier could not run, or null
   *   wasmWallMs    - measured wall time of the WASM run, or null
   *   pinnedKey     - out-of-band ledger public key hex, or null/empty
 *   (timings.evaluateMs is filled in by the caller after evaluateRedacted returns)
   *
   * Pure and synchronous; the caller runs the WASM verifier (if an original is
   * available) and passes its report in. Returns checks, verdict, errors,
   * warnings, per-opening results and reference rows for the page.
   */
  function evaluateRedacted(doc, options) {
    options = options || {};
    var originalText = options.originalText == null ? null : options.originalText;
    var originalBytes = options.originalBytes == null ? null : options.originalBytes;
    var wasm = options.wasm || null;
    var wasmError = options.wasmError || null;
    var pinnedKey = (options.pinnedKey || '').trim().toLowerCase();
    var originalSupplied = originalText != null;
    var tStart = nowMs();

    var checks = [];
    var errors = [];
    var warnings = [];
    var openingResults = {};
    var redMap = {};
    var redTokens = {};
    var openingMap = {};
    var timings = { openingsMs: 0, anchorMs: 0, wasmMs: options.wasmWallMs == null ? null : options.wasmWallMs, blake3Ms: 0, evaluateMs: null };

    function addCheck(id, group, label, ok, detail) {
      checks.push({ id: id, group: group, label: label, ok: !!ok, detail: detail });
    }

    var schemaIssue = checkRedactedSchema(doc);
    if (schemaIssue) {
      addCheck('document_schema', 'document', 'Document schema', false, schemaIssue);
      return {
        verdict: 'rejected', ok: false, anchored: false, pinned: !!pinnedKey,
        originalSupplied: originalSupplied, originalVerified: false,
        checks: checks, errors: ['document_schema: ' + schemaIssue], warnings: warnings,
        openingResults: openingResults, redactions: [], counts: { redactions: 0, openings: 0, hidden: 0 },
        referenceRows: [], timings: timings, originalRef: null, wasm: wasm && wasm.report ? wasm.report : null,
        wasmError: wasmError, schemaIssue: schemaIssue
      };
    }

    /* -- document header & commitment scheme --------------------------- */
    var headerOk = doc.format === REDACTED_FORMAT && doc.kind === REDACTED_KIND && doc.verifier === REDACTOR &&
      doc.notice === NOTICE && doc.recipe.length === RECIPE.length &&
      doc.recipe.every(function (line, index) { return line === RECIPE[index]; });
    addCheck('document_header', 'document', 'Document header & fixed recipe', headerOk, headerOk
      ? 'format, kind, verifier, notice and verifier recipe match the fixed qat.redacted-proof/1 values'
      : 'format, kind, verifier, notice or recipe do not match the fixed qat.redacted-proof/1 values (a tampered recipe or disclaimer is rejected)');

    var spec = doc.commitment;
    var specOk = spec.scheme === COMMITMENT_SCHEME && spec.hash === 'BLAKE3-256' && spec.domain === COMMITMENT_DOMAIN &&
      spec.descriptor === COMMITMENT_DESCRIPTOR && spec.preimage === COMMITMENT_PREIMAGE &&
      spec.salt_bytes === 32 && spec.encoding === 'lowercase hex';
    addCheck('commitment_spec', 'document', 'Commitment scheme descriptor', specOk, specOk
      ? 'salted BLAKE3 field commitments (blake3-salted/1); domain "' + COMMITMENT_DOMAIN + '"'
      : 'commitment scheme description does not match the fixed blake3-salted/1 field commitment');

    /* -- original reference block (shape) ------------------------------- */
    var referenceIssues = [];
    if (doc.original.format !== SIJILL_FORMAT) referenceIssues.push('original.format is ' + JSON.stringify(doc.original.format) + ', expected "qat-sijill/1"');
    if (doc.original.head !== '' && !isLowerHex(doc.original.head, 32)) referenceIssues.push('original.head is not 64 lowercase hex (or empty)');
    if (!isLowerHex(doc.original.ledger_public_key, 32)) referenceIssues.push('original.ledger_public_key is not 64 lowercase hex');
    if (!isLowerHex(doc.original.bundle_hash, 32)) referenceIssues.push('original.bundle_hash is not 64 lowercase hex');
    if (!isLowerHex(doc.original.proof_sha256, 32)) referenceIssues.push('original.proof_sha256 is not 64 lowercase hex');
    addCheck('original_reference', 'document', 'Original reference block shape', referenceIssues.length === 0, referenceIssues.length === 0
      ? 'original reference: head ' + (doc.original.head || '(empty)') + ', ledger key ' + doc.original.ledger_public_key + ', bundle ' + doc.original.bundle_hash + ', ' + doc.original.record_count + ' record(s), sha256 ' + doc.original.proof_sha256
      : referenceIssues.join('; '));

    /* -- redaction manifest + markers ---------------------------------- */
    var manifestIssues = [];
    doc.redactions.forEach(function (redaction, index) {
      var tokens;
      try {
        tokens = parsePointer(redaction.path);
        if (!tokens.length) { manifestIssues.push('redaction path ' + JSON.stringify(redaction.path) + ' is the whole document root; that is not allowed'); return; }
      } catch (error) {
        manifestIssues.push('redaction path ' + JSON.stringify(redaction.path) + ': ' + error.message);
        return;
      }
      if (hasOwn.call(redMap, redaction.path)) {
        manifestIssues.push('duplicate redaction path ' + JSON.stringify(redaction.path));
        return;
      }
      if (!isLowerHex(redaction.commitment, 32)) manifestIssues.push('redaction ' + redaction.path + ': commitment is not 64 lowercase hex');
      if (!isLowerHex(redaction.salt, 32)) manifestIssues.push('redaction ' + redaction.path + ': salt is not 64 lowercase hex');
      if (!hasOwn.call(VALUE_TYPES, redaction.value_type)) manifestIssues.push('redaction ' + redaction.path + ': unknown value_type ' + JSON.stringify(redaction.value_type));
      var atPath = lookupPointer(doc.projection, tokens);
      if (!atPath.found) {
        manifestIssues.push('projection has no value at redaction path ' + redaction.path);
      } else if (!(isPlainObject(atPath.value) && Object.keys(atPath.value).length === 1 &&
                   atPath.value[MARKER_KEY] === redaction.commitment)) {
        manifestIssues.push('projection at ' + redaction.path + ' is not the {"$qat_redacted": commitment} marker');
      }
      redMap[redaction.path] = redaction;
      redTokens[redaction.path] = tokens;
    });
    Object.keys(redTokens).forEach(function (path) {
      var tokens = redTokens[path];
      for (var length = 1; length < tokens.length; length++) {
        var prefix = encodePointer(tokens.slice(0, length));
        if (hasOwn.call(redMap, prefix)) {
          manifestIssues.push('redaction path ' + path + ' is nested inside redaction path ' + prefix + '; paths must not overlap');
          break;
        }
      }
    });
    if (doc.redactions.length === 0) warnings.push('document contains no redactions: it is a copy of the proof without commitments');
    addCheck('redaction_manifest', 'document', 'Redaction manifest & projection markers', manifestIssues.length === 0, manifestIssues.length === 0
      ? doc.redactions.length + ' redaction(s) with unique non-overlapping paths, valid salts/commitments and matching projection markers'
      : manifestIssues.join('; '));

    /* -- openings: BLAKE3 commitment recomputation --------------------- */
    var openingIssues = [];
    var openingStarted = nowMs();
    doc.openings.forEach(function (opening, index) {
      if (hasOwn.call(openingMap, opening.path)) openingIssues.push('duplicate opening for ' + opening.path);
      openingMap[opening.path] = opening;
      var redaction = redMap[opening.path];
      if (!redaction) { openingIssues.push('opening for ' + opening.path + ' has no matching redaction'); return; }
      if (!redaction.revealed) openingIssues.push('opening for ' + opening.path + ' but its redaction is marked revealed=false');
      if (redaction.salt !== opening.salt) openingIssues.push('opening salt for ' + opening.path + ' differs from the redaction salt');
      var actualType = valueType(opening.value);
      if (actualType !== redaction.value_type) {
        openingIssues.push('opening value for ' + opening.path + ' has type ' + actualType + ', the manifest says ' + redaction.value_type);
      }
      var computed;
      try {
        computed = fieldCommitment(opening.path, opening.salt, opening.value);
      } catch (error) {
        openingIssues.push('opening for ' + opening.path + ': ' + error.message);
        openingResults[opening.path] = { ok: false, computed: null, manifest: redaction.commitment, unsupported: false, detail: error.message };
        return;
      }
      if (computed.issues.length) {
        var unsupported = 'opening value for ' + opening.path + ' uses JSON number(s) this browser cannot canonicalise byte-exactly (' + computed.issues.slice(0, 3).join(', ') + '); verify with the CLI';
        openingIssues.push(unsupported);
        openingResults[opening.path] = { ok: false, computed: computed.hex, manifest: redaction.commitment, unsupported: true, detail: unsupported };
        return;
      }
      if (computed.hex === redaction.commitment) {
        openingResults[opening.path] = { ok: true, computed: computed.hex, manifest: redaction.commitment, unsupported: false, detail: 'recomputed commitment matches the manifest' };
      } else {
        var mismatch = 'opening value for ' + opening.path + ' does not match its commitment (computed ' + computed.hex + ', manifest has ' + redaction.commitment + ')';
        openingIssues.push(mismatch);
        openingResults[opening.path] = { ok: false, computed: computed.hex, manifest: redaction.commitment, unsupported: false, detail: mismatch };
      }
    });
    doc.redactions.forEach(function (redaction) {
      var hasOpening = hasOwn.call(openingMap, redaction.path);
      if (redaction.revealed && !hasOpening) openingIssues.push('redaction ' + redaction.path + ' is marked revealed but has no opening');
      if (!redaction.revealed && hasOpening) openingIssues.push('redaction ' + redaction.path + ' is hidden but has an opening');
    });
    timings.openingsMs = nowMs() - openingStarted;
    timings.blake3Ms += timings.openingsMs;
    addCheck('openings', 'document', 'Openings recompute (BLAKE3)', openingIssues.length === 0, openingIssues.length === 0
      ? doc.openings.length + ' opening(s) recompute to their manifest commitments; every revealed redaction has exactly one opening and every hidden one has none'
      : openingIssues.join('; '));

    /* -- metadata consistency (not an anchor) -------------------------- */
    var metadataIssues = [];
    var expectedMetadata = [
      ['/format', doc.original.format],
      ['/issued_at_us', doc.original.issued_at_us],
      ['/ledger_public_key', doc.original.ledger_public_key],
      ['/bundle_hash', doc.original.bundle_hash],
      ['/snapshot/head', doc.original.head]
    ];
    function coveredByRedaction(tokens) {
      return Object.keys(redTokens).some(function (path) {
        var red = redTokens[path];
        if (red.length > tokens.length) return false;
        for (var i = 0; i < red.length; i++) if (red[i] !== tokens[i]) return false;
        return true;
      });
    }
    expectedMetadata.forEach(function (pair) {
      var tokens = parsePointer(pair[0]);
      if (coveredByRedaction(tokens)) return;
      var actual = lookupPointer(doc.projection, tokens);
      if (!actual.found) metadataIssues.push('projection is missing ' + pair[0]);
      else if (!deepEqual(actual.value, pair[1])) metadataIssues.push('projection' + pair[0] + ' is ' + JSON.stringify(actual.value) + ' but the original reference says ' + JSON.stringify(pair[1]));
    });
    if (pinnedKey && pinnedKey !== doc.original.ledger_public_key) {
      metadataIssues.push('pinned public key ' + pinnedKey + ' does not equal the ledger_public_key named by the document (' + doc.original.ledger_public_key + ')');
    }
    addCheck('metadata_consistency', 'document', 'Unredacted metadata consistency', metadataIssues.length === 0, metadataIssues.length === 0
      ? 'unredacted projection metadata agrees with the original reference (consistency only; not proof of origin without the original)'
      : metadataIssues.join('; '));

    /* -- original proof: WASM + exact bytes + reference + anchoring ---- */
    var referenceRows = [];
    var originalValue = null;
    var originalVerified = false;
    var computedSha = null;
    var wasmReport = wasm && wasm.report ? wasm.report : null;

    function addReferenceRow(key, label, expected, actual, supported) {
      var ok = null;
      if (actual !== undefined) ok = deepEqual(actual, expected);
      referenceRows.push({ key: key, label: label, expected: expected, actual: actual === undefined ? null : actual, ok: ok, supported: supported !== false });
    }
    function setReferenceActual(key, actual) {
      for (var i = 0; i < referenceRows.length; i++) {
        if (referenceRows[i].key === key) {
          referenceRows[i].actual = actual === undefined ? null : actual;
          referenceRows[i].ok = actual === undefined ? null : deepEqual(actual, referenceRows[i].expected);
          return;
        }
      }
    }
    addReferenceRow('format', 'format', doc.original.format, undefined);
    addReferenceRow('head', 'snapshot.head', doc.original.head, undefined);
    addReferenceRow('ledger_public_key', 'ledger_public_key', doc.original.ledger_public_key, undefined);
    addReferenceRow('bundle_hash', 'bundle_hash', doc.original.bundle_hash, undefined);
    addReferenceRow('issued_at_us', 'issued_at_us', doc.original.issued_at_us, undefined);
    addReferenceRow('record_count', 'record_count', doc.original.record_count, undefined);
    addReferenceRow('proof_sha256', 'proof_sha256 (exact file bytes)', doc.original.proof_sha256, undefined);

    if (originalSupplied) {
      var proofIssues = [];
      var parsedIssue = null;
      if (typeof originalText === 'string') {
        try {
          originalValue = JSON.parse(originalText.replace(/^\uFEFF/, ''));
        } catch (error) {
          parsedIssue = 'the supplied original could not be parsed as JSON (' + error.message + '); signature verification may still have passed';
        }
      }
      if (wasmError) {
        proofIssues.push('qat_verify.wasm could not run: ' + wasmError);
      } else if (!wasmReport) {
        proofIssues.push('qat_verify.wasm did not return a report' + (wasm && wasm.stderr ? ' (' + String(wasm.stderr).slice(0, 200) + ')' : ''));
      } else if (wasmReport.ok !== true) {
        var first = wasmReport.first_invalid && wasmReport.first_invalid.reason ? wasmReport.first_invalid.reason : (wasmReport.error || (wasmReport.errors && wasmReport.errors.join('; ')) || 'verification failed');
        proofIssues.push('original proof failed offline verification (BLAKE3 chain + Ed25519 signatures): ' + first);
      }
      if (originalBytes == null) proofIssues.push('exact original bytes were not available for sha256');
      else {
        computedSha = sha256Hex(originalBytes);
        setReferenceActual('proof_sha256', computedSha);
        if (computedSha !== doc.original.proof_sha256) {
          proofIssues.push('sha256 of the exact original bytes is ' + computedSha + ', but original.proof_sha256 is ' + doc.original.proof_sha256);
        }
      }
      if (pinnedKey && wasmReport && wasmReport.ledger_public_key && pinnedKey !== wasmReport.ledger_public_key) {
        proofIssues.push('pinned public key ' + pinnedKey + ' does not equal the ledger key verified in the original proof (' + wasmReport.ledger_public_key + ')');
      }
      originalVerified = proofIssues.length === 0;
      addCheck('original_proof', 'original', 'Original proof verified offline (qat_verify.wasm)', originalVerified, originalVerified
        ? 'original proof verified end to end offline (BLAKE3 chain, record + bundle Ed25519 signatures, parent DAG, bundle seal); sha256 of the exact original bytes matches' + (pinnedKey ? '; pinned ledger public key matches' : '')
        : proofIssues.join('; '));

      var refIssues = [];
      if (parsedIssue) refIssues.push(parsedIssue);
      if (originalValue != null) {
        setReferenceActual('format', originalValue.format);
        setReferenceActual('ledger_public_key', originalValue.ledger_public_key);
        setReferenceActual('bundle_hash', originalValue.bundle_hash);
        setReferenceActual('issued_at_us', originalValue.issued_at_us);
        var originalHead = lookupPointer(originalValue, ['snapshot', 'head']);
        setReferenceActual('head', originalHead.found ? originalHead.value : undefined);
        var originalRecords = lookupPointer(originalValue, ['snapshot', 'records']);
        var recordCount = originalRecords.found && Array.isArray(originalRecords.value) ? originalRecords.value.length : undefined;
        setReferenceActual('record_count', recordCount);
        if (originalValue.format !== doc.original.format) refIssues.push('original.format is ' + JSON.stringify(originalValue.format) + ', the document says ' + JSON.stringify(doc.original.format));
        if (originalValue.issued_at_us !== doc.original.issued_at_us) refIssues.push('original.issued_at_us is ' + JSON.stringify(originalValue.issued_at_us) + ', the document says ' + doc.original.issued_at_us);
        if (originalValue.ledger_public_key !== doc.original.ledger_public_key) refIssues.push('original.ledger_public_key is ' + JSON.stringify(originalValue.ledger_public_key) + ', the document says ' + JSON.stringify(doc.original.ledger_public_key));
        if (originalValue.bundle_hash !== doc.original.bundle_hash) refIssues.push('original.bundle_hash is ' + JSON.stringify(originalValue.bundle_hash) + ', the document says ' + JSON.stringify(doc.original.bundle_hash));
        if ((originalHead.found ? originalHead.value : undefined) !== doc.original.head) refIssues.push('original snapshot.head is ' + JSON.stringify(originalHead.found ? originalHead.value : null) + ', the document says ' + JSON.stringify(doc.original.head));
        if (recordCount !== doc.original.record_count) refIssues.push('original has ' + (recordCount === undefined ? 'no' : recordCount) + ' record(s), the document says ' + doc.original.record_count);
      }
      if (wasmReport) {
        if (typeof wasmReport.records === 'number' && wasmReport.records !== doc.original.record_count) refIssues.push('qat_verify.wasm verified ' + wasmReport.records + ' record(s), the document says ' + doc.original.record_count);
        if (wasmReport.ledger_public_key && wasmReport.ledger_public_key !== doc.original.ledger_public_key) refIssues.push('qat_verify.wasm reports ledger key ' + wasmReport.ledger_public_key + ', the document says ' + doc.original.ledger_public_key);
        if (wasmReport.bundle_hash && wasmReport.bundle_hash !== doc.original.bundle_hash) refIssues.push('qat_verify.wasm reports bundle hash ' + wasmReport.bundle_hash + ', the document says ' + doc.original.bundle_hash);
        if (wasmReport.head && wasmReport.head !== doc.original.head) refIssues.push('qat_verify.wasm reports head ' + wasmReport.head + ', the document says ' + doc.original.head);
        if (typeof wasmReport.issued_at_us === 'number' && wasmReport.issued_at_us !== doc.original.issued_at_us) refIssues.push('qat_verify.wasm reports issued_at_us ' + wasmReport.issued_at_us + ', the document says ' + doc.original.issued_at_us);
      }
      if (computedSha != null && computedSha !== doc.original.proof_sha256) {
        if (refIssues.indexOf('sha256 of the exact original bytes is ' + computedSha + ', but original.proof_sha256 is ' + doc.original.proof_sha256) < 0) {
          refIssues.push('sha256 of the exact original bytes is ' + computedSha + ', but original.proof_sha256 is ' + doc.original.proof_sha256);
        }
      }
      addCheck('original_reference_match', 'anchor', 'Original matches the reference block', refIssues.length === 0, refIssues.length === 0
        ? 'original head, ledger key, bundle hash, format, issued_at_us, record count and proof sha256 all match the original reference'
        : refIssues.join('; '));

      /* -- commitments recomputed from the signed original values ------ */
      var commitmentIssues = [];
      var anchorStarted = nowMs();
      if (originalValue == null) {
        commitmentIssues.push('original JSON could not be parsed');
      } else {
        doc.redactions.forEach(function (redaction) {
          var tokens = redTokens[redaction.path];
          if (!tokens) return;
          var atPath = lookupPointer(originalValue, tokens);
          if (!atPath.found) {
            commitmentIssues.push('redaction path ' + redaction.path + ' does not exist in the original proof');
            return;
          }
          var originalField = atPath.value;
          if (valueType(originalField) !== redaction.value_type) {
            commitmentIssues.push('original value at ' + redaction.path + ' has type ' + valueType(originalField) + ', the manifest says ' + redaction.value_type);
          }
          var recomputed;
          try {
            recomputed = fieldCommitment(redaction.path, redaction.salt, originalField);
          } catch (error) {
            commitmentIssues.push('commitment for ' + redaction.path + ' could not be recomputed: ' + error.message);
            return;
          }
          if (recomputed.issues.length) {
            commitmentIssues.push('commitment for ' + redaction.path + ' uses JSON number(s) this browser cannot canonicalise byte-exactly (' + recomputed.issues.slice(0, 3).join(', ') + '); verify with the CLI');
          } else if (recomputed.hex !== redaction.commitment) {
            commitmentIssues.push('commitment for ' + redaction.path + ' does not match the original value (recomputed ' + recomputed.hex + ', manifest has ' + redaction.commitment + ')');
          }
          if (redaction.revealed) {
            var opening = openingMap[redaction.path];
            if (opening && !deepEqual(opening.value, originalField)) {
              commitmentIssues.push('revealed value for ' + redaction.path + ' differs from the original value');
            }
          }
        });
      }
      timings.anchorMs = nowMs() - anchorStarted;
      timings.blake3Ms += timings.anchorMs;
      addCheck('commitments_against_original', 'anchor', 'Commitments recomputed from the original values', commitmentIssues.length === 0, commitmentIssues.length === 0
        ? 'every one of the ' + doc.redactions.length + ' commitments and ' + doc.openings.length + ' opening(s) was recomputed from the original proof value at its path and matched'
        : commitmentIssues.join('; '));

      /* -- projection equals original with only the markers replaced --- */
      var projectionIssues = [];
      if (originalValue == null) {
        projectionIssues.push('original JSON could not be parsed');
      } else {
        var expected = cloneJson(originalValue);
        doc.redactions.forEach(function (redaction) {
          var tokens = redTokens[redaction.path];
          if (!tokens) return;
          try {
            replacePointer(expected, tokens, { $qat_redacted: redaction.commitment });
          } catch (error) {
            projectionIssues.push('cannot rebuild projection at ' + redaction.path + ': ' + error.message);
          }
        });
        if (!deepEqual(expected, doc.projection)) {
          projectionIssues.push('projection is not exactly the original proof with the listed redactions replaced by their commitment markers (unredacted content was modified, extra content was added, or a redaction path is wrong)');
        }
      }
      addCheck('projection_matches_original', 'anchor', 'Projection equals original plus markers', projectionIssues.length === 0, projectionIssues.length === 0
        ? 'projection equals the original proof with exactly the listed redactions replaced by their commitment markers; every unredacted value is bound to the signed original'
        : projectionIssues.join('; '));
    } else {
      warnings.push('No original proof supplied: only internal consistency was checked. No Ed25519 signature or BLAKE3 chain was verified, and nothing proves the commitments or unredacted values came from the signed original. Drop the matching .qat-proof for a verified-against-original result.');
    }

    var redactionsCount = doc.redactions.length;
    var openingsCount = doc.openings.length;
    var hiddenCount = Math.max(0, redactionsCount - openingsCount);
    if (hiddenCount > 0) {
      warnings.push('Hidden values are salted BLAKE3 commitments whose salts and commitments are public in this document. Low-entropy hidden values can be guessed by hashing candidates; commitments are not encryption.');
    }

    var allChecksOk = checks.every(function (check) { return check.ok; });
    checks.forEach(function (check) { if (!check.ok) errors.push(check.id + ': ' + check.detail); });

    var anchored = allChecksOk && originalSupplied && originalVerified && !!pinnedKey;
    var ok = false;
    var verdict;
    if (!allChecksOk || (originalSupplied && !originalVerified)) {
      verdict = 'rejected';
      if (originalSupplied && !originalVerified) errors.push('original proof was not verified: the projection is not anchored');
    } else if (!originalSupplied) {
      verdict = 'self-consistent-only';
      errors.push('no original proof was supplied: internal consistency is not a pass');
    } else if (!pinnedKey) {
      verdict = 'anchored-unpinned';
      errors.push('ledger public key was not pinned: an unpinned verification is not a pass');
    } else {
      verdict = 'verified-against-original';
      ok = true;
    }

    return {
      verdict: verdict,
      ok: ok,
      anchored: anchored,
      pinned: !!pinnedKey,
      originalSupplied: originalSupplied,
      originalVerified: originalVerified,
      checks: checks,
      errors: errors,
      warnings: warnings,
      openingResults: openingResults,
      redactions: doc.redactions,
      openings: doc.openings,
      openingMap: openingMap,
      counts: { redactions: redactionsCount, openings: openingsCount, hidden: hiddenCount },
      referenceRows: referenceRows,
      originalRef: doc.original,
      wasm: wasmReport,
      wasmError: wasmError,
      wasmWallMs: timings.wasmMs,
      timings: timings,
      schemaIssue: null
    };
  }

  /* ------------------------------------------------------------------ */
  /* Browser UI                                                          */
  /* ------------------------------------------------------------------ */

  var api = {
    blake3Bytes: blake3Bytes,
    blake3Hex: blake3Hex,
    sha256Bytes: sha256Bytes,
    sha256Hex: sha256Hex,
    canonicalJson: canonicalJson,
    fieldCommitment: fieldCommitment,
    parsePointer: parsePointer,
    encodePointer: encodePointer,
    lookupPointer: lookupPointer,
    evaluateRedacted: evaluateRedacted,
    checkRedactedSchema: checkRedactedSchema,
    NOTICE: NOTICE,
    RECIPE: RECIPE,
    REDACTED_FORMAT: REDACTED_FORMAT
  };
  root.QatReceipt = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;

  if (typeof document === 'undefined') return; // Node tests import the crypto/verifier only.

  var WASM_URL = 'wasm/qat_verify.wasm';
  var MAX_FILE_BYTES = 32 * 1024 * 1024;
  var state = {
    wasmReady: false,
    wasmError: null,
    original: null,
    redacted: null,
    hidden: new Set(),
    liveResults: new Map(),
    evaluation: null,
    wasmResult: null,
    seq: 0,
    pinTimer: null,
    appliedPin: '',
    redactedSeq: 0,
    openingsViewKey: null
  };

  function $(id) { return document.getElementById(id); }

  function setBody(key, value) { document.body.dataset[key] = value; }

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function fmtMs(ms) {
    if (ms == null || !Number.isFinite(ms)) return '—';
    if (ms >= 100) return ms.toFixed(0) + ' ms';
    return ms.toFixed(2) + ' ms';
  }

  function shortHex(hex, head, tail) {
    if (typeof hex !== 'string' || hex.length <= (head || 10) + (tail || 8) + 1) return hex || '—';
    return hex.slice(0, head || 10) + '…' + hex.slice(-(tail || 8));
  }

  function stripBom(text) { return text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text; }

  function showError(message) {
    var node = $('globalError');
    if (!message) { node.hidden = true; node.textContent = ''; return; }
    node.hidden = false;
    node.textContent = message;
  }

  function setStatus(message, ok) {
    var node = $('fileStatus');
    node.textContent = message;
    node.className = 'file-status' + (ok ? ' ok' : '');
  }

  function getPin() {
    var input = $('pinKey');
    return input ? input.value.trim().toLowerCase() : '';
  }

  function resetAll() {
    state.seq += 1;
    state.original = null;
    state.redacted = null;
    state.evaluation = null;
    state.wasmResult = null;
    state.hidden = new Set();
    state.liveResults = new Map();
    $('result').hidden = true;
    setBody('state', 'idle');
    delete document.body.dataset.verdict;
    showError('');
    setStatus('Waiting for a receipt. Files are read in this tab and never uploaded.', false);
    $('fileInput').value = '';
  }

  /* -- input ---------------------------------------------------------- */

  function classifyDocument(text, name) {
    var stripped = stripBom(text);
    var doc;
    try { doc = JSON.parse(stripped); }
    catch (error) { throw new Error('is not valid JSON (' + error.message + ')'); }
    if (isPlainObject(doc) && doc.format === REDACTED_FORMAT) return { kind: 'redacted', doc: doc, json: stripped };
    if (isPlainObject(doc) && (doc.format === SIJILL_FORMAT || (hasOwn.call(doc, 'snapshot') && hasOwn.call(doc, 'bundle_hash')))) return { kind: 'proof', doc: doc, json: stripped };
    throw new Error('is neither a qat.redacted-proof/1 projection nor a signed qat-sijill/1 .qat-proof');
  }

  async function handleFileList(fileList) {
    var files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;
    showError('');
    var problems = [];
    var loaded = [];
    for (var i = 0; i < files.length; i++) {
      var file = files[i];
      try {
        if (file.size > MAX_FILE_BYTES) throw new Error('is larger than 32 MB; the verifier is for portable receipt bundles');
        var buffer = await file.arrayBuffer();
        var bytes = new Uint8Array(buffer);
        // ignoreBOM:true keeps a leading U+FEFF in the string, matching Rust's
        // read_to_string; exact bytes are hashed separately for proof_sha256.
        var text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
        var classified = classifyDocument(text, file.name);
        if (classified.kind === 'redacted') {
          state.redacted = { name: file.name, bytes: bytes, text: text, doc: classified.doc };
          state.hidden = new Set();
          state.liveResults = new Map();
          state.redactedSeq += 1;
          loaded.push('projection ' + file.name);
        } else {
          state.original = { name: file.name, bytes: bytes, text: text };
          state.wasmResult = null;
          loaded.push('signed original ' + file.name);
        }
      } catch (error) {
        problems.push((file.name || 'file') + ' ' + (error && error.message ? error.message : String(error)));
      }
    }
    if (problems.length) showError('Could not read ' + problems.join('; '));
    if (state.redacted) {
      if (state.original) setStatus('Loaded ' + loaded.join(' + ') + '.', true);
      else setStatus('Loaded ' + loaded.join(' + ') + '. Drop the original .qat-proof too to anchor the projection.', false);
    } else if (state.original) {
      setStatus('Loaded ' + loaded.join(' + ') + '.', true);
    }
    await rerun();
  }

  async function loadSample(which) {
    var samples = root.QAT_RECEIPT_SAMPLES;
    if (!samples) { showError('Sample files were not embedded (assets/verify-receipt/samples.js is missing).'); return; }
    showError('');
    state.original = {
      name: samples.original.name,
      bytes: utf8(samples.original.text),
      text: samples.original.text
    };
    var chosen = which === 'tampered' ? samples.tamperedRedacted : samples.redacted;
    state.redacted = {
      name: chosen.name,
      bytes: utf8(chosen.text),
      text: chosen.text,
      doc: JSON.parse(chosen.text)
    };
    state.hidden = new Set();
    state.liveResults = new Map();
    state.wasmResult = null;
    state.redactedSeq += 1;
    setStatus('Loaded sample ' + state.redacted.name + ' + ' + state.original.name + (which === 'tampered' ? ' (one opening value was altered on purpose).' : '.'), which !== 'tampered');
    await rerun();
  }

  /* -- WASM ----------------------------------------------------------- */

  async function runWasm(text) {
    if (!root.QatVerifyWasm || typeof root.QatVerifyWasm.run !== 'function') {
      throw new Error('verify_shim.js did not expose QatVerifyWasm.run');
    }
    var started = nowMs();
    var result = await root.QatVerifyWasm.run(WASM_URL, text);
    result.wallMs = nowMs() - started;
    return result;
  }

  async function preloadWasm() {
    try {
      await runWasm('');
      state.wasmReady = true;
      setBody('wasm', 'ready');
      var node = $('wasmStatus');
      if (node) node.textContent = 'qat_verify.wasm compiled and ready · real Rust verifier, runs in this tab';
    } catch (error) {
      state.wasmReady = false;
      state.wasmError = String(error && error.message ? error.message : error);
      setBody('wasm', 'failed');
      var failed = $('wasmStatus');
      if (failed) failed.textContent = 'qat_verify.wasm could not be loaded (' + state.wasmError + '). Serve this folder over HTTP(S); browsers block fetch of wasm from file://. Projection-only checks still work.';
    }
  }

  /* -- run flows ------------------------------------------------------ */

  async function rerun() {
    var seq = ++state.seq;
    if (state.redacted) return rerunRedacted(seq);
    if (state.original) return rerunPlain(seq);
    return null;
  }

  async function rerunRedacted(seq) {
    setBody('state', 'working');
    var pin = getPin();
    state.appliedPin = pin;
    var wasmResult = null;
    var wasmError = null;
    if (state.original) {
      try {
        wasmResult = await runWasm(state.original.text);
        state.wasmResult = wasmResult;
      } catch (error) {
        wasmError = String(error && error.message ? error.message : error);
        state.wasmResult = null;
      }
    }
    if (seq !== state.seq) return;
    var started = nowMs();
    var evaluation = evaluateRedacted(state.redacted.doc, {
      originalText: state.original ? state.original.text : null,
      originalBytes: state.original ? state.original.bytes : null,
      wasm: wasmResult,
      wasmError: wasmError,
      wasmWallMs: wasmResult ? wasmResult.wallMs : null,
      pinnedKey: pin
    });
    // Wall time of evaluateRedacted() including all BLAKE3 work; measured here.
    evaluation.timings.evaluateMs = nowMs() - started;
    state.evaluation = evaluation;
    state.wasmResult = wasmResult;
    renderRedacted(evaluation, wasmError, wasmResult);
  }

  async function rerunPlain(seq) {
    setBody('state', 'working');
    try {
      var result = await runWasm(state.original.text);
      if (seq !== state.seq) return;
      state.wasmResult = result;
      renderPlain(result, null);
    } catch (error) {
      if (seq !== state.seq) return;
      state.wasmResult = null;
      renderPlain(null, String(error && error.message ? error.message : error));
    }
  }

  /* -- shared render helpers ------------------------------------------ */

  function renderVerdict(verdict, title, detail, chip, tone) {
    var node = $('verdict');
    node.dataset.verdict = verdict;
    node.dataset.tone = tone;
    $('verdictTitle').textContent = title;
    $('verdictDetail').textContent = detail;
    $('verdictChip').textContent = chip;
    setBody('verdict', verdict);
    setBody('state', 'ready');
    $('result').hidden = false;
  }

  function renderScoreboard(cards) {
    var host = $('scoreboard');
    host.textContent = '';
    cards.forEach(function (card) {
      var node = make('div', 'stat' + (card.tone ? ' ' + card.tone : ''));
      node.dataset.metric = card.metric;
      node.appendChild(make('span', 'stat-label', card.label));
      node.appendChild(make('strong', 'stat-value', card.value));
      node.appendChild(make('span', 'stat-sub', card.sub || ''));
      host.appendChild(node);
    });
  }

  function renderCheckList(host, checks) {
    host.textContent = '';
    if (!checks || !checks.length) {
      host.appendChild(make('li', 'check empty', 'No checks available.'));
      return;
    }
    checks.forEach(function (check) {
      var ok = check.ok != null ? check.ok : (check.status === 'pass' || check.ok === true);
      var li = make('li', 'check ' + (ok ? 'ok' : 'fail'));
      li.dataset.check = check.id || check.name || 'check';
      li.appendChild(make('span', 'check-mark', ok ? '✓' : '✗'));
      var body = make('div', 'check-body');
      body.appendChild(make('strong', 'check-label', check.label || check.name || check.id || 'check'));
      body.appendChild(make('span', 'check-detail', check.detail || ''));
      li.appendChild(body);
      host.appendChild(li);
    });
  }

  function renderChips(host, notices, kind) {
    host.textContent = '';
    notices.forEach(function (text) {
      host.appendChild(make('li', 'notice ' + kind, text));
    });
    host.hidden = notices.length === 0;
  }

  function kvRow(host, key, value, status) {
    var row = make('div', 'kv');
    row.appendChild(make('span', 'kv-key', key));
    var val = make('span', 'kv-value', value); val.title = value;
    row.appendChild(val);
    if (status) row.appendChild(make('span', 'kv-state ' + status.tone, status.text));
    host.appendChild(row);
  }

  function renderReferenceTable(evaluation) {
    var host = $('referenceTable');
    host.textContent = '';
    evaluation.referenceRows.forEach(function (row) {
      var expected = typeof row.expected === 'string' ? row.expected : JSON.stringify(row.expected);
      var actual = row.actual == null ? null : (typeof row.actual === 'string' ? row.actual : JSON.stringify(row.actual));
      var status;
      if (row.ok === true) status = { tone: 'ok', text: 'MATCH' };
      else if (row.ok === false) status = { tone: 'bad', text: 'MISMATCH' };
      else status = { tone: 'muted', text: 'UNVERIFIED' };
      var rowNode = make('div', 'ref-row');
      rowNode.dataset.ref = row.key;
      var head = make('div', 'ref-head');
      head.appendChild(make('span', 'kv-key', row.label));
      head.appendChild(make('span', 'kv-state ' + status.tone, status.text));
      rowNode.appendChild(head);
      var docVal = make('div', 'ref-line');
      docVal.appendChild(make('span', 'ref-tag', 'document'));
      var expectedNode = make('code', 'ref-val', expected || '(empty)');
      expectedNode.title = expected;
      docVal.appendChild(expectedNode);
      rowNode.appendChild(docVal);
      if (row.ok !== null) {
        var act = make('div', 'ref-line');
        act.appendChild(make('span', 'ref-tag', 'original'));
        var actualNode = make('code', 'ref-val', actual == null ? '(not available)' : actual);
        actualNode.title = actual || '';
        act.appendChild(actualNode);
        rowNode.appendChild(act);
      }
      host.appendChild(rowNode);
    });
  }

  function renderProofMeta(host, report) {
    host.textContent = '';
    kvRow(host, 'format', report.format || '—', { tone: 'muted', text: 'reported' });
    kvRow(host, 'records', String(report.records != null ? report.records : '—'), { tone: 'muted', text: 'verified' });
    kvRow(host, 'head', report.head || '—', null);
    kvRow(host, 'bundle_hash', report.bundle_hash || '—', null);
    kvRow(host, 'ledger_public_key', report.ledger_public_key || '—', null);
    if (report.issued_at_us != null) kvRow(host, 'issued_at_us', String(report.issued_at_us), null);
  }

  function wasmChecks(report) {
    if (!report || !Array.isArray(report.checks)) return [];
    return report.checks.map(function (check) {
      return {
        id: check.id || check.name,
        label: check.label || check.id || check.name,
        ok: check.ok === true || check.status === 'pass',
        detail: check.detail
      };
    });
  }

  /* -- plain signed proof --------------------------------------------- */

  function renderPlain(result, errorMessage) {
    var report = result && result.report ? result.report : null;
    var wasmMs = result ? (result.wallMs != null ? result.wallMs : result.ms) : null;
    $('openingsPanel').hidden = true;
    $('openingsPanel').dataset.mode = 'proof';
    $('projectionPanel').hidden = false;
    $('anchorPanel').hidden = false;
    $('checksProjectionCol').hidden = true;
    $('checksWasmCol').hidden = false;
    $('anchorBadge').textContent = 'NOT APPLICABLE';
    $('anchorBadge').className = 'badge muted';
    $('anchorBody').hidden = true;
    $('anchorBodyEmpty').hidden = false;
    $('anchorBodyEmpty').textContent = 'Anchoring applies to a redacted projection. This file is the signed original itself; its metadata is shown in panel A.';

    // Signed original panel
    $('signedMeta').textContent = '';
    var checksHost = $('checksWasm');
    var wasmList = wasmChecks(report);
    renderCheckList(checksHost, wasmList);

    if (errorMessage) {
      renderVerdict('proof-error', 'Verifier could not run.', errorMessage, 'ERROR', 'bad');
      $('signedBadge').textContent = 'ERROR';
      $('signedBadge').className = 'badge bad';
      $('signedSummary').textContent = 'qat_verify.wasm could not be loaded or run in this tab. ' + (state.wasmError ? 'Serve the folder over HTTP(S); fetch of wasm is blocked on file://.' : '');
      renderScoreboard([
        { metric: 'wasm', label: 'Signed original', value: 'ERROR', sub: 'qat_verify.wasm did not run', tone: 'bad' },
        { metric: 'records', label: 'Records verified', value: '—', sub: 'no report', tone: 'muted' },
        { metric: 'timing', label: 'Measured this tab', value: '—', sub: 'nothing was measured', tone: 'muted' }
      ]);
      $('signedPanel').hidden = false;
      $('checksPanel').hidden = false;
      $('checksPanelTitle').textContent = 'Verifier checks — qat_verify.wasm';
      $('checksWasm').hidden = false;
      $('checksProjection').hidden = true;
      $('checksNote').textContent = 'No report was produced.';
      $('projectionBody').hidden = true;
      $('projectionBodyEmpty').hidden = false;
      return;
    }

    if (!report) {
      renderVerdict('proof-invalid', 'Not a readable receipt.', 'qat_verify.wasm did not return a JSON verification report (exit ' + (result ? result.exitCode : '?') + ').', 'UNREADABLE', 'bad');
      $('signedBadge').textContent = 'UNREADABLE';
      $('signedBadge').className = 'badge bad';
      $('signedSummary').textContent = 'The file could not be verified as a signed proof.';
      renderScoreboard([
        { metric: 'wasm', label: 'Signed original', value: 'UNREADABLE', sub: 'no JSON report', tone: 'bad' },
        { metric: 'records', label: 'Records verified', value: '—', sub: '—', tone: 'muted' },
        { metric: 'timing', label: 'Measured this tab', value: fmtMs(wasmMs), sub: 'WASM only', tone: 'muted' }
      ]);
      renderCheckList(checksHost, []);
      $('signedPanel').hidden = false;
      $('projectionBody').hidden = true;
      $('projectionBodyEmpty').hidden = false;
      $('checksPanel').hidden = false;
      $('checksPanelTitle').textContent = 'Verifier checks — qat_verify.wasm';
      $('checksWasm').hidden = false;
      $('checksProjection').hidden = true;
      $('checksNote').textContent = result && result.stderr ? String(result.stderr).slice(0, 400) : 'No report was produced.';
      return;
    }

    var valid = report.ok === true;
    var pin = getPin();
    var pinNote = '';
    if (pin) pinNote = pin === report.ledger_public_key ? ' Ledger key pin matches this proof.' : ' Ledger key pin does NOT match this proof.';
    var reason = '';
    if (!valid) {
      if (report.first_invalid && report.first_invalid.reason) {
        reason = report.first_invalid.reason + (report.first_invalid.position != null ? ' (record position ' + report.first_invalid.position + ')' : '');
      } else if (report.error) reason = report.error;
      else if (report.errors && report.errors.length) reason = report.errors.join('; ');
      else reason = 'the verifier reported the proof as invalid';
    }
    if (valid) {
      renderVerdict('proof-verified', 'Signed proof verified.', 'qat_verify.wasm recomputed the BLAKE3 hash chain, record and bundle Ed25519 signatures, parent links and the bundle seal offline.' + pinNote, 'VALID · WASM', 'ok');
    } else if (pin && pin !== report.ledger_public_key) {
      renderVerdict('proof-invalid', 'Ledger pin does not match.', 'The proof reported ledger key ' + report.ledger_public_key + ', which differs from the pin you supplied. ' + reason, 'PIN MISMATCH', 'bad');
    } else {
      renderVerdict('proof-invalid', 'Invalid proof.', reason + pinNote, 'INVALID', 'bad');
    }

    $('signedBadge').textContent = valid ? (pin ? 'VALID · PINNED' : 'VALID') : 'INVALID';
    $('signedBadge').className = 'badge ' + (valid ? (pin ? 'ok' : 'ok') : 'bad');
    $('signedSummary').textContent = valid
      ? 'The original proof passed the real qat_verify.wasm verifier. This is the signed artifact; there is no redacted projection in this view.'
      : 'The proof failed qat_verify.wasm verification.';
    renderProofMeta($('signedMeta'), report);

    renderScoreboard([
      { metric: 'wasm', label: 'Signed original', value: valid ? 'VALID' : 'INVALID', sub: 'qat_verify.wasm · ' + fmtMs(wasmMs), tone: valid ? 'ok' : 'bad' },
      { metric: 'records', label: 'Records verified', value: valid ? String(report.records != null ? report.records : '—') : '—', sub: valid ? 'hash chain + signatures' : 'verification failed', tone: valid ? 'ok' : 'bad' },
      { metric: 'hash', label: 'Head', value: shortHex(report.head, 10, 6), sub: 'snapshot head', tone: 'muted' },
      { metric: 'hash2', label: 'Bundle hash', value: shortHex(report.bundle_hash, 10, 6), sub: 'BLAKE3 of signed payload', tone: 'muted' },
      { metric: 'timing', label: 'Measured this tab', value: fmtMs(wasmMs), sub: 'WASM verifier wall time', tone: 'muted' }
    ]);

    // Projection panel carries the "not loaded" state.
    $('signedPanel').hidden = false;
    $('projectionPanel').hidden = false;
    $('anchorPanel').hidden = false;
    $('projectionBody').hidden = true;
    $('projectionBodyEmpty').hidden = false;
    $('anchorBody').hidden = true;
    $('anchorBodyEmpty').hidden = false;
    $('projectionBodyEmpty').textContent = 'No redacted projection loaded. Drop a qat.redacted-proof/1 document (with or without its original .qat-proof) to recompute salted BLAKE3 commitments, verify openings, and toggle them live.';
    $('anchorBodyEmpty').textContent = 'Anchoring applies to a redacted projection. This file is the signed original itself; its metadata is shown in panel A.';
    $('checksPanel').hidden = false;
    $('checksPanelTitle').textContent = 'Verifier checks — qat_verify.wasm';
    $('checksWasm').hidden = false;
    $('checksProjection').hidden = true;
    $('checksNote').textContent = 'Checks reported by the real qat-verify-wasm Rust verifier (' + (report.verifier || 'qat_verify') + ').';
  }

  /* -- redacted projection -------------------------------------------- */

  function renderRedacted(evaluation, wasmError, wasmResult) {
    var report = evaluation.wasm;
    var counts = evaluation.counts;
    var wasmMs = evaluation.timings.wasmMs;
    var b3Ms = evaluation.timings.blake3Ms;
    var evaluateMs = evaluation.timings.evaluateMs;
    var originals = evaluation.originalSupplied;
    var wasmValid = originals && report && report.ok === true;
    var wasmInvalid = originals && !wasmError && report && report.ok !== true;
    var wasmMissing = originals && wasmError;

    $('openingsPanel').hidden = false;
    $('openingsPanel').dataset.mode = 'redacted';
    $('projectionPanel').hidden = false;
    $('anchorPanel').hidden = false;
    $('checksProjectionCol').hidden = false;
    $('checksWasmCol').hidden = !(originals && !wasmError && report);

    /* verdict */
    if (evaluation.verdict === 'verified-against-original') {
      renderVerdict('verified-against-original', 'Verified against the original.',
        'The original proof verified end to end offline; every reference, BLAKE3 commitment, opening and unredacted value matches it; the ledger key was pinned. The redacted projection itself is not signed — the signature covers the original only.',
        'SIGNED ORIGINAL ✓ · COMMITMENTS ✓ · KEY PINNED', 'ok');
    } else if (evaluation.verdict === 'anchored-unpinned') {
      renderVerdict('anchored-unpinned', 'Anchored to the original. Key not pinned.',
        'Every reference, commitment, opening and unredacted value recreates against the verified original proof. No out-of-band ledger key was supplied, so an attacker could substitute a self-consistent original and key; the CLI reports rejected until --public-key pins the key. Not a full pass.',
        'ANCHORED · KEY NOT PINNED', 'warn');
    } else if (evaluation.verdict === 'self-consistent-only') {
      renderVerdict('self-consistent-only', 'Self-consistent only. Not a pass.',
        'The commitments and openings recompute from the document itself, so the projection is internally consistent. No signature or hash chain was verified, and nothing ties these values to a signed original. Drop the original .qat-proof to anchor it.',
        'NO ORIGINAL · NOT A PASS', 'warn');
    } else {
      var first = evaluation.errors.length ? evaluation.errors[0] : 'a check failed';
      renderVerdict('rejected', 'Rejected.', first + (evaluation.errors.length > 1 ? ' — and ' + (evaluation.errors.length - 1) + ' more failed check(s) below.' : ''), 'REJECTED', 'bad');
    }

    /* scoreboard */
    var matchCount = 0;
    var openingTotal = 0;
    Object.keys(evaluation.openingResults).forEach(function (path) {
      openingTotal += 1;
      if (evaluation.openingResults[path].ok) matchCount += 1;
    });
    var anchorGroup = evaluation.checks.filter(function (check) { return check.group === 'original' || check.group === 'anchor'; });
    var anchorPass = anchorGroup.filter(function (check) { return check.ok; }).length;
    var totalMs = (wasmMs || 0) + (evaluateMs || 0);

    var signedValue, signedSub, signedTone;
    if (!originals) { signedValue = '—'; signedSub = 'original not supplied · WASM not run'; signedTone = 'muted'; }
    else if (wasmValid) { signedValue = 'VALID'; signedSub = (report.records != null ? report.records + ' records' : 'verified') + ' · qat_verify.wasm · ' + fmtMs(wasmMs); signedTone = 'ok'; }
    else if (wasmMissing) { signedValue = 'ERROR'; signedSub = 'qat_verify.wasm could not run'; signedTone = 'bad'; }
    else { signedValue = 'INVALID'; signedSub = 'qat_verify.wasm rejected the original'; signedTone = 'bad'; }

    var anchorValue = originals ? anchorPass + '/' + anchorGroup.length : '—';
    var anchorSub = originals ? 'reference · projection · original values' : 'drop the original .qat-proof';
    var anchorTone = originals ? (anchorPass === anchorGroup.length ? 'ok' : 'bad') : 'muted';
    var anchorBadge = $('anchorBadge');
    if (!originals) { anchorBadge.textContent = 'NEEDS ORIGINAL'; anchorBadge.className = 'badge warn'; }
    else if (anchorPass === anchorGroup.length) { anchorBadge.textContent = 'ANCHORED · ' + anchorPass + '/' + anchorGroup.length; anchorBadge.className = 'badge ok'; }
    else { anchorBadge.textContent = 'MISMATCH · ' + anchorPass + '/' + anchorGroup.length; anchorBadge.className = 'badge bad'; }

    renderScoreboard([
      { metric: 'wasm', label: 'Signed original', value: signedValue, sub: signedSub, tone: signedTone },
      { metric: 'commitments', label: 'Openings recompute', value: matchCount + '/' + openingTotal, sub: counts.redactions + ' redactions · ' + counts.hidden + ' never opened', tone: openingTotal === matchCount ? (openingTotal ? 'ok' : 'muted') : 'bad' },
      { metric: 'anchoring', label: 'Anchoring checks', value: anchorValue, sub: anchorSub, tone: anchorTone },
      { metric: 'timing', label: 'Measured this tab', value: fmtMs(totalMs), sub: 'WASM ' + fmtMs(wasmMs) + ' · BLAKE3 ' + fmtMs(b3Ms) + ' · evaluate ' + fmtMs(evaluateMs), tone: 'muted' },
      { metric: 'view', label: 'Openings in view', value: counts.openings + '/' + counts.openings, sub: '0 withheld in this view', tone: 'muted' }
    ]);

    /* panel A — signed original */
    $('signedMeta').textContent = '';
    var wasmList = wasmChecks(report);
    if (originals && !wasmError && report) renderCheckList($('checksWasm'), wasmList);
    var signedBadge = $('signedBadge');
    if (!originals) {
      $('checksWasm').textContent = '';
      signedBadge.textContent = 'NOT SUPPLIED';
      signedBadge.className = 'badge muted';
      $('signedSummary').textContent = 'No original .qat-proof was supplied. Signatures, BLAKE3 chain, parent DAG and bundle seal were NOT verified. The projection can only be checked for internal consistency.';
      $('checksWasm').hidden = true;
    } else if (wasmError) {
      $('checksWasm').textContent = '';
      signedBadge.textContent = 'ERROR';
      signedBadge.className = 'badge bad';
      $('signedSummary').textContent = 'qat_verify.wasm could not run (' + wasmError + '). Serve this folder over HTTP(S); fetch of wasm is blocked on file://.';
      $('checksWasm').hidden = true;
    } else if (!report) {
      $('checksWasm').textContent = '';
      signedBadge.textContent = 'UNREADABLE';
      signedBadge.className = 'badge bad';
      $('signedSummary').textContent = 'qat_verify.wasm did not return a JSON report for the original proof.';
      $('checksWasm').hidden = true;
    } else if (wasmValid) {
      signedBadge.textContent = evaluation.pinned ? 'VALID · KEY PINNED' : 'VALID';
      signedBadge.className = 'badge ok';
      $('signedSummary').textContent = 'The original ' + state.original.name + ' passed the real qat_verify.wasm verifier in this tab (' + fmtMs(wasmMs) + '). The signature covers the original only — never the projection.';
      renderProofMeta($('signedMeta'), report);
      $('checksWasm').hidden = false;
    } else {
      signedBadge.textContent = 'INVALID';
      signedBadge.className = 'badge bad';
      var why = report.first_invalid && report.first_invalid.reason ? report.first_invalid.reason : (report.error || 'verification failed');
      $('signedSummary').textContent = 'The original failed qat_verify.wasm verification: ' + why;
      renderProofMeta($('signedMeta'), report);
      $('checksWasm').hidden = false;
    }

    /* panel B — projection */
    $('projectionBody').hidden = false;
    $('projectionBodyEmpty').hidden = true;
    $('projectionMeta').textContent = '';
    kvRow($('projectionMeta'), 'document', state.redacted.name, null);
    kvRow($('projectionMeta'), 'kind', state.redacted.doc.kind, { tone: 'muted', text: 'not a signed proof' });
    kvRow($('projectionMeta'), 'redactions', String(counts.redactions), null);
    kvRow($('projectionMeta'), 'openings in document', String(counts.openings), null);
    kvRow($('projectionMeta'), 'redactions without opening', String(counts.hidden), null);
    renderCheckList($('checksProjection'), evaluation.checks);
    $('checksProjection').hidden = false;
    $('checksPanel').hidden = false;
    $('checksPanelTitle').textContent = 'Verifier checks — projection + WASM';
    $('checksNote').textContent = 'Left, the browser checks mirrored from qat-redact/1 (qat-cli/src/redact.rs). Right, the checks reported by the real qat_verify.wasm Rust verifier for the original. The projection is not signed; nothing here claims an Ed25519 signature over it.';
    $('projectionErrors').textContent = '';
    (evaluation.errors || []).forEach(function (text) { $('projectionErrors').appendChild(make('li', null, text)); });
    $('projectionErrorsWrap').hidden = !(evaluation.errors && evaluation.errors.length);
    $('projectionWarnings').textContent = '';
    (evaluation.warnings || []).forEach(function (text) { $('projectionWarnings').appendChild(make('li', null, text)); });
    $('projectionWarningsWrap').hidden = !(evaluation.warnings && evaluation.warnings.length);
    $('projectionNotice').textContent = evaluation.schemaIssue ? '' : NOTICE;
    $('projectionNoticeWrap').hidden = !!evaluation.schemaIssue;
    var recipeHost = $('projectionRecipe');
    recipeHost.textContent = '';
    if (!evaluation.schemaIssue && state.redacted.doc.recipe) {
      state.redacted.doc.recipe.forEach(function (line) { recipeHost.appendChild(make('li', null, line)); });
    }
    $('projectionRecipeWrap').hidden = !!evaluation.schemaIssue;

    /* panel C — anchoring */
    renderReferenceTable(evaluation);
    $('anchorBody').hidden = false;
    $('anchorBodyEmpty').hidden = true;
    var pinState = $('anchorPin');
    if (evaluation.pinned) {
      pinState.textContent = 'Pin ' + shortHex(getPin(), 12, 8) + (evaluation.pinned && evaluation.originalSupplied && wasmValid ? ' — matches the verified ledger key.' : ' — compared against the document and the original.');
      pinState.className = 'anchor-pin ' + (evaluation.verdict === 'verified-against-original' || evaluation.verdict === 'anchored-unpinned' ? 'ok' : 'bad');
    } else {
      pinState.textContent = 'No ledger public key supplied. The chain of custody ends at the key embedded in the proof; enter an out-of-band key above to pin it.';
      pinState.className = 'anchor-pin muted';
    }

    if (state.openingsViewKey !== openingsViewKey()) renderOpenings(evaluation);
    updateViewScore(evaluation);
    setBody('state', 'ready');
  }

  /* -- openings live view --------------------------------------------- */

  function openingsViewKey() {
    return state.redactedSeq + '|' + Array.from(state.hidden).sort().join(',');
  }

  function renderOpenings(evaluation) {
    var host = $('openingsList');
    host.textContent = '';
    var doc = state.redacted.doc;
    var openingByPath = {};
    doc.openings.forEach(function (opening) { openingByPath[opening.path] = opening; });
    var hasAny = doc.redactions.length > 0 || doc.openings.length > 0;
    if (!hasAny) {
      host.appendChild(make('p', 'empty', 'This projection contains no redactions and no openings.'));
      return;
    }
    doc.redactions.forEach(function (redaction, index) {
      var path = redaction.path;
      var opening = openingByPath[path];
      var hiddenInView = state.hidden.has(path);
      var card = make('article', 'opening-card' + (opening ? '' : ' static') + (hiddenInView ? ' withheld' : ''));
      card.dataset.path = path;
      card.dataset.revealed = opening ? String(!hiddenInView) : 'false';
      card.dataset.hasOpening = String(!!opening);
      if (!opening) card.dataset.opening = 'none';

      var head = make('header', 'opening-head');
      var id = make('span', 'opening-index', String(index + 1).padStart(2, '0'));
      head.appendChild(id);
      head.appendChild(make('code', 'opening-path', path));
      if (opening) {
        var toggle = make('button', 'opening-toggle' + (hiddenInView ? '' : ' on'), hiddenInView ? 'Reveal opening' : 'Hide opening');
        toggle.type = 'button';
        toggle.setAttribute('role', 'switch');
        toggle.setAttribute('aria-checked', String(!hiddenInView));
        toggle.setAttribute('aria-label', (hiddenInView ? 'Reveal' : 'Hide') + ' opening for ' + path + ' in this view');
        toggle.dataset.action = 'toggle';
        toggle.dataset.path = path;
        toggle.addEventListener('click', function () { toggleOpening(path); });
        head.appendChild(toggle);
        head.appendChild(make('span', 'badge ' + (hiddenInView ? 'muted' : 'ok'), hiddenInView ? 'WITHHELD IN VIEW' : 'REVEALED IN DOCUMENT'));
      } else {
        head.appendChild(make('span', 'badge muted', 'NO OPENING'));
      }
      card.appendChild(head);

      if (opening) {
        var live = state.liveResults.get(path) || null;
        var baseline = evaluation.openingResults[path];
        var grid = make('div', 'opening-grid');
        // value
        var valueBlock = make('div', 'opening-field');
        valueBlock.appendChild(make('span', 'label', 'value'));
        var valueText = opening.value === undefined ? 'undefined' : JSON.stringify(opening.value);
        valueBlock.appendChild(make('code', 'opening-value' + (hiddenInView ? ' masked' : ''), hiddenInView ? '••••••••••••••••••••••••••••••••  withheld in this view' : valueText));
        grid.appendChild(valueBlock);
        // salt
        var saltBlock = make('div', 'opening-field');
        saltBlock.appendChild(make('span', 'label', 'salt (public in manifest)'));
        saltBlock.appendChild(make('code', 'opening-salt', hiddenInView ? '••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••' : opening.salt));
        grid.appendChild(saltBlock);
        // commitment
        var commitBlock = make('div', 'opening-field wide');
        commitBlock.appendChild(make('span', 'label', 'commitment (manifest · always visible)'));
        commitBlock.appendChild(make('code', 'opening-commitment', redaction.commitment));
        grid.appendChild(commitBlock);
        card.appendChild(grid);

        var liveRow = make('div', 'opening-live');
        if (hiddenInView) {
          liveRow.className += ' withheld';
          liveRow.textContent = 'Live check skipped — opening withheld in this view. The commitment is unchanged and the document still contains this opening.';
        } else if (live) {
          liveRow.className += live.ok ? ' ok' : ' bad';
          liveRow.textContent = (live.ok ? 'Live BLAKE3 recompute: match' : 'Live BLAKE3 recompute: MISMATCH') + ' · computed ' + shortHex(live.computed, 14, 10) + ' in ' + fmtMs(live.ms);
        } else if (baseline) {
          liveRow.className += baseline.ok ? ' ok' : ' bad';
          liveRow.textContent = (baseline.ok ? 'BLAKE3 recompute: match' : 'BLAKE3 recompute: MISMATCH') + ' · computed ' + shortHex(baseline.computed, 14, 10) + (baseline.unsupported ? ' · ' + baseline.detail : '');
        } else {
          liveRow.textContent = 'Not checked.';
        }
        card.appendChild(liveRow);

        if (baseline) {
          var baselineRow = make('div', 'opening-baseline' + (baseline.ok ? ' ok' : ' bad'));
          baselineRow.textContent = 'Document check at load: ' + (baseline.ok ? 'opening recomputes to its manifest commitment' : 'FAILED — ' + baseline.detail);
          card.appendChild(baselineRow);
        }
      } else {
        var grid2 = make('div', 'opening-grid');
        var cBlock = make('div', 'opening-field');
        cBlock.appendChild(make('span', 'label', 'commitment (manifest · public)'));
        cBlock.appendChild(make('code', 'opening-commitment', redaction.commitment));
        grid2.appendChild(cBlock);
        var sBlock = make('div', 'opening-field');
        sBlock.appendChild(make('span', 'label', 'salt (public in manifest)'));
        sBlock.appendChild(make('code', 'opening-salt', redaction.salt));
        grid2.appendChild(sBlock);
        card.appendChild(grid2);
        var note = make('div', 'opening-live withheld', 'Committed but not opened in this document: the commitment and public salt are all this projection carries. Low-entropy values can still be guessed by hashing candidates — commitments are not encryption.');
        card.appendChild(note);
      }
      host.appendChild(card);
    });
    state.openingsViewKey = openingsViewKey();
  }

  function updateViewScore(evaluation) {
    if (!evaluation) return;
    var total = evaluation.counts.openings;
    var revealed = 0;
    var liveMatch = 0;
    var liveChecked = 0;
    evaluation.openings.forEach(function (opening) {
      if (state.hidden.has(opening.path)) return;
      revealed += 1;
      var live = state.liveResults.get(opening.path);
      if (live) { liveChecked += 1; if (live.ok) liveMatch += 1; }
      else {
        var baseline = evaluation.openingResults[opening.path];
        if (baseline) { liveChecked += 1; if (baseline.ok) liveMatch += 1; }
      }
    });
    var withheld = total - revealed;
    $('openingsTally').textContent = 'Openings in view: ' + revealed + ' of ' + total + ' revealed, ' + withheld + ' withheld · ' + liveMatch + '/' + liveChecked + ' checked recompute to the manifest';
    var tallyNode = $('openingsTally');
    tallyNode.className = 'openings-tally' + (withheld ? ' warn' : '') + (liveMatch === liveChecked ? '' : ' bad');
    var stat = document.querySelector('[data-metric="view"]');
    if (stat) {
      var strong = stat.querySelector('.stat-value');
      var sub = stat.querySelector('.stat-sub');
      if (strong) strong.textContent = revealed + '/' + total;
      if (sub) sub.textContent = withheld + ' withheld in this view';
      stat.className = 'stat' + (withheld ? ' warn' : ' muted');
    }
    var detail = $('openingsCounts');
    if (detail) detail.textContent = evaluation.counts.redactions + ' redactions · ' + total + ' openings in document · ' + evaluation.counts.hidden + ' redactions have no opening';
  }

  function toggleOpening(path) {
    var evaluation = state.evaluation;
    if (!evaluation) return;
    var opening = evaluation.openingMap ? evaluation.openingMap[path] : null;
    if (!opening) return;
    if (state.hidden.has(path)) {
      state.hidden.delete(path);
      // Real BLAKE3 recomputation at the moment the opening is revealed again.
      var started = nowMs();
      var result;
      try {
        result = fieldCommitment(path, opening.salt, opening.value);
        var redaction = null;
        for (var i = 0; i < evaluation.redactions.length; i++) {
          if (evaluation.redactions[i].path === path) { redaction = evaluation.redactions[i]; break; }
        }
        var ok = result.issues.length === 0 && !!redaction && result.hex === redaction.commitment;
        state.liveResults.set(path, { ok: ok, computed: result.hex, ms: nowMs() - started, unsupported: result.issues.length > 0, issues: result.issues });
      } catch (error) {
        state.liveResults.set(path, { ok: false, computed: '', ms: nowMs() - started, detail: error.message });
      }
    } else {
      state.hidden.add(path);
      state.liveResults.delete(path);
    }
    renderOpenings(evaluation);
    updateViewScore(evaluation);
  }

  /* -- init ----------------------------------------------------------- */

  function wireEvents() {
    var dropzone = $('dropzone');
    var fileInput = $('fileInput');
    var chooseBtn = $('chooseBtn');

    chooseBtn.addEventListener('click', function (event) { event.stopPropagation(); fileInput.click(); });
    dropzone.addEventListener('click', function (event) {
      if (event.target === chooseBtn || chooseBtn.contains(event.target)) return;
      fileInput.click();
    });
    dropzone.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); fileInput.click(); }
    });
    fileInput.addEventListener('change', function () {
      var files = Array.prototype.slice.call(fileInput.files || []);
      handleFileList(files).finally(function () { fileInput.value = ''; });
    });
    ['dragenter', 'dragover'].forEach(function (type) {
      dropzone.addEventListener(type, function (event) { event.preventDefault(); event.stopPropagation(); dropzone.classList.add('dragging'); });
    });
    ['dragleave', 'drop'].forEach(function (type) {
      dropzone.addEventListener(type, function (event) { event.preventDefault(); event.stopPropagation(); if (type === 'dragleave' && dropzone.contains(event.relatedTarget)) return; dropzone.classList.remove('dragging'); });
    });
    dropzone.addEventListener('drop', function (event) {
      var files = event.dataTransfer && event.dataTransfer.files ? Array.prototype.slice.call(event.dataTransfer.files) : [];
      handleFileList(files);
    });
    // Dropping a receipt anywhere on the page routes it to the verifier.
    window.addEventListener('dragover', function (event) { event.preventDefault(); });
    window.addEventListener('drop', function (event) {
      if (dropzone.contains(event.target)) return;
      event.preventDefault();
      var files = event.dataTransfer && event.dataTransfer.files ? Array.prototype.slice.call(event.dataTransfer.files) : [];
      handleFileList(files);
    });
    $('trySample').addEventListener('click', function () { loadSample('clean'); });
    $('tryTampered').addEventListener('click', function () { loadSample('tampered'); });
    $('pinKey').addEventListener('input', function () {
      clearTimeout(state.pinTimer);
      state.pinTimer = setTimeout(function () { rerun(); }, 220);
    });
    $('pinKey').addEventListener('change', function () {
      clearTimeout(state.pinTimer);
      if (getPin() !== state.appliedPin) rerun();
    });
    $('clearPin').addEventListener('click', function () {
      $('pinKey').value = '';
      rerun();
    });
    $('resetBtn').addEventListener('click', function () {
      resetAll();
      $('dropzone').focus();
    });
  }

  function init() {
    setBody('state', 'idle');
    setBody('wasm', 'loading');
    wireEvents();
    preloadWasm();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})(typeof globalThis !== 'undefined' ? globalThis : this);
