/*
 * Minimal WASI preview1 shim for the QAT client-side .qat-proof verifier.
 *
 * Runs the real `qat-verify-wasm` Rust binary compiled to wasm32-wasip1
 * (docs/wasm/qat_verify.wasm). No dependencies, no network after load, no
 * server: the module imports exactly six preview1 calls and this file
 * implements them in vanilla JS.
 *
 * Usage (browser or Node):
 *   await QatVerifyWasm.run('wasm/qat_verify.wasm', proofJsonText)
 *     -> {stdout, stderr, exitCode, ms, report}
 *   await QatVerifyWasm.run(arrayBufferOrBytes, proofJsonText)   // tests
 *   await QatVerifyWasm.verify(wasmSourceOrBytes, proofJsonText) // -> report
 *
 * The wasm binary reads the proof JSON from stdin, writes one
 * `qat-verify-report/1` JSON document to stdout and exits 0 (valid),
 * 1 (invalid) or 2 (malformed input / error). `report` is that document
 * parsed, or null if stdout was not JSON. The compiled module is cached per
 * URL string; every run instantiates fresh WASI memory, so proofs never share
 * state.
 */
(function (root) {
  'use strict';

  var moduleCache = new Map();

  function concatBytes(chunks) {
    var length = 0;
    for (var i = 0; i < chunks.length; i++) length += chunks[i].length;
    var out = new Uint8Array(length);
    var offset = 0;
    for (var j = 0; j < chunks.length; j++) {
      out.set(chunks[j], offset);
      offset += chunks[j].length;
    }
    return out;
  }

  async function fetchBytes(source) {
    var response = await fetch(source);
    if (!response.ok) throw new Error('could not fetch wasm: HTTP ' + response.status);
    return new Uint8Array(await response.arrayBuffer());
  }

  async function compile(source) {
    // URL strings are cached (as a promise, so concurrent calls share work).
    if (typeof source === 'string') {
      var pending = moduleCache.get(source);
      if (!pending) {
        pending = fetchBytes(source).then(function (bytes) {
          return WebAssembly.compile(bytes).then(function (module) {
            return { module: module, bytes: bytes.length };
          });
        });
        moduleCache.set(source, pending);
        pending.catch(function () { moduleCache.delete(source); });
      }
      return pending;
    }
    var bytes;
    if (source instanceof ArrayBuffer) {
      bytes = new Uint8Array(source);
    } else if (ArrayBuffer.isView(source)) {
      bytes = new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    } else {
      throw new TypeError('wasm source must be a URL string, ArrayBuffer or typed array');
    }
    return { module: await WebAssembly.compile(bytes), bytes: bytes.length };
  }

  async function run(wasmSource, inputText, options) {
    var prepared = await compile(wasmSource);
    var encoder = new TextEncoder();
    var decoder = new TextDecoder('utf-8');
    var input = encoder.encode(inputText == null ? '' : String(inputText));
    var publicKey = options && options.publicKey ? String(options.publicKey) : '';
    var envEntries = publicKey ? [encoder.encode('QAT_PUBLIC_KEY=' + publicKey + '\0')] : [];
    var inPos = 0;
    var memory = null;
    var outChunks = [];
    var errChunks = [];
    var exitCode = null;
    var EXIT = { __qatWasiExit: true };

    function view() { return new DataView(memory.buffer); }
    function u32(pointer) { return view().getUint32(pointer, true); }
    function w32(pointer, value) { view().setUint32(pointer, value >>> 0, true); }

    var wasi = {
      fd_write: function (fd, iovs, iovsLen, nwritten) {
        var total = 0;
        for (var i = 0; i < iovsLen; i++) {
          var ptr = u32(iovs + i * 8);
          var len = u32(iovs + i * 8 + 4);
          var chunk = new Uint8Array(memory.buffer, ptr, len).slice();
          if (fd === 1) outChunks.push(chunk); else errChunks.push(chunk);
          total += len;
        }
        w32(nwritten, total);
        return 0;
      },
      fd_read: function (fd, iovs, iovsLen, nread) {
        var total = 0;
        if (fd === 0) {
          for (var i = 0; i < iovsLen; i++) {
            var ptr = u32(iovs + i * 8);
            var len = u32(iovs + i * 8 + 4);
            var remaining = input.length - inPos;
            var n = Math.min(len, remaining);
            if (n > 0) {
              new Uint8Array(memory.buffer, ptr, n).set(input.subarray(inPos, inPos + n));
              inPos += n;
              total += n;
            }
            if (n < len) break; // EOF
          }
        }
        w32(nread, total);
        return 0;
      },
      environ_sizes_get: function (countPtr, sizePtr) {
        var size = 0;
        for (var e = 0; e < envEntries.length; e++) size += envEntries[e].length;
        w32(countPtr, envEntries.length);
        w32(sizePtr, size);
        return 0;
      },
      environ_get: function (environPtr, bufPtr) {
        var buf = bufPtr;
        for (var i = 0; i < envEntries.length; i++) {
          w32(environPtr + i * 4, buf);
          new Uint8Array(memory.buffer, buf, envEntries[i].length).set(envEntries[i]);
          buf += envEntries[i].length;
        }
        return 0;
      },
      clock_time_get: function (_id, _precision, ptr) {
        var now = (typeof performance !== 'undefined' && performance.now)
          ? performance.now()
          : Date.now();
        view().setBigUint64(ptr, BigInt(Math.floor(now)) * 1000000n, true);
        return 0;
      },
      proc_exit: function (code) { exitCode = code; throw EXIT; }
    };

    var started = (typeof performance !== 'undefined' && performance.now)
      ? performance.now()
      : Date.now();
    var instance = await WebAssembly.instantiate(prepared.module, {
      wasi_snapshot_preview1: wasi
    });
    memory = instance.exports.memory;

    var thrown = null;
    try {
      instance.exports._start();
    } catch (error) {
      if (error !== EXIT) thrown = error;
    }
    var stopped = (typeof performance !== 'undefined' && performance.now)
      ? performance.now()
      : Date.now();
    if (thrown) throw thrown;

    var stdout = decoder.decode(concatBytes(outChunks));
    var stderr = decoder.decode(concatBytes(errChunks));
    var report = null;
    try { report = JSON.parse(stdout); } catch (_error) { report = null; }
    return {
      stdout: stdout,
      stderr: stderr,
      exitCode: exitCode === null ? 0 : exitCode,
      ms: stopped - started,
      report: report,
      wasmBytes: prepared.bytes
    };
  }

  async function verify(wasmSource, inputText, options) {
    var result = await run(wasmSource, inputText, options);
    if (!result.report) {
      throw new Error(
        'qat_verify.wasm did not return a JSON report (exit ' +
        result.exitCode + '): ' + (result.stderr || result.stdout).slice(0, 300)
      );
    }
    return result.report;
  }

  var api = { run: run, verify: verify };
  root.QatVerifyWasm = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
