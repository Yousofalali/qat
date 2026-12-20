/*
 * Minimal WASI preview1 shim for the QAT browser playground.
 *
 * Runs the real `qat-brain` T0 Rust core compiled to wasm32-wasip1
 * (docs/wasm/qat_brain.wasm). No dependencies, no network, no server:
 * the wasm imports only six preview1 calls (environ_get, environ_sizes_get,
 * clock_time_get, fd_read, fd_write, proc_exit) and this file implements them
 * in ~100 lines of vanilla JS.
 *
 * Usage (browser or Node):
 *   QatBrainWasm.run('wasm/qat_brain.wasm', requestJsonText)
 *     -> {stdout, stderr, exitCode, ms}
 *   QatBrainWasm.run(arrayBufferOrBytes, requestJsonText)  // for tests
 */
(function (root) {
  'use strict';

  function concatBytes(chunks) {
    let n = 0;
    for (const c of chunks) n += c.length;
    const out = new Uint8Array(n);
    let p = 0;
    for (const c of chunks) { out.set(c, p); p += c.length; }
    return out;
  }

  async function run(wasmSource, inputText, options) {
    let bytes;
    if (wasmSource instanceof ArrayBuffer) bytes = new Uint8Array(wasmSource);
    else if (ArrayBuffer.isView(wasmSource)) bytes = new Uint8Array(wasmSource.buffer, wasmSource.byteOffset, wasmSource.byteLength);
    else {
      const r = await fetch(wasmSource);
      if (!r.ok) throw new Error('could not fetch wasm: HTTP ' + r.status);
      bytes = new Uint8Array(await r.arrayBuffer());
    }

    const enc = new TextEncoder();
    const dec = new TextDecoder('utf-8');
    const input = enc.encode(inputText == null ? '' : String(inputText));
    const publicKey = options && options.publicKey ? String(options.publicKey) : '';
    const envEntries = publicKey ? [enc.encode('QAT_PUBLIC_KEY=' + publicKey + '\0')] : [];
    let inPos = 0;
    let mem = null;
    const outChunks = [];
    const errChunks = [];
    let exitCode = null;
    const EXIT = { __qatWasiExit: true };

    const view = () => new DataView(mem.buffer);
    const u32 = (p) => view().getUint32(p, true);
    const w32 = (p, v) => view().setUint32(p, v >>> 0, true);

    const wasi = {
      fd_write(fd, iovs, iovsLen, nwritten) {
        let total = 0;
        for (let i = 0; i < iovsLen; i++) {
          const ptr = u32(iovs + i * 8);
          const len = u32(iovs + i * 8 + 4);
          const chunk = new Uint8Array(mem.buffer, ptr, len).slice();
          if (fd === 1) outChunks.push(chunk); else errChunks.push(chunk);
          total += len;
        }
        w32(nwritten, total);
        return 0;
      },
      fd_read(fd, iovs, iovsLen, nread) {
        let total = 0;
        if (fd === 0) {
          for (let i = 0; i < iovsLen; i++) {
            const ptr = u32(iovs + i * 8);
            const len = u32(iovs + i * 8 + 4);
            const remain = input.length - inPos;
            const n = Math.min(len, remain);
            if (n > 0) {
              new Uint8Array(mem.buffer, ptr, n).set(input.subarray(inPos, inPos + n));
              inPos += n; total += n;
            }
            if (n < len) break; // EOF
          }
        }
        w32(nread, total);
        return 0;
      },
      environ_sizes_get(countPtr, sizePtr) {
        let size = 0;
        for (const entry of envEntries) size += entry.length;
        w32(countPtr, envEntries.length);
        w32(sizePtr, size);
        return 0;
      },
      environ_get(environPtr, bufPtr) {
        let buf = bufPtr;
        for (let i = 0; i < envEntries.length; i++) {
          w32(environPtr + i * 4, buf);
          new Uint8Array(mem.buffer, buf, envEntries[i].length).set(envEntries[i]);
          buf += envEntries[i].length;
        }
        return 0;
      },
      clock_time_get(_id, _precision, ptr) {
        const now = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
        const ns = BigInt(Math.floor(now)) * 1000000n;
        view().setBigUint64(ptr, ns, true);
        return 0;
      },
      proc_exit(code) { exitCode = code; throw EXIT; },
    };

    const t0 = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    const { instance } = await WebAssembly.instantiate(bytes, { wasi_snapshot_preview1: wasi });
    mem = instance.exports.memory;
    let thrown = null;
    try {
      instance.exports._start();
    } catch (e) {
      if (e !== EXIT) thrown = e;
    }
    const t1 = (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    if (thrown) throw thrown;

    return {
      stdout: dec.decode(concatBytes(outChunks)),
      stderr: dec.decode(concatBytes(errChunks)),
      exitCode: exitCode === null ? 0 : exitCode,
      ms: t1 - t0,
    };
  }

  root.QatBrainWasm = { run: run };
})(typeof window !== 'undefined' ? window : globalThis);
