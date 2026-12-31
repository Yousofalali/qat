// @steadywrk/qat library entry point.
//
// The Aegis Node SDK is vendored byte-for-byte from sdks/node/qat-aegis.mjs
// (see SYNC.json and README.md). This module re-exports it and adds the
// packaging-only proof/demo/doctor helpers. Verification still happens in the
// signed qat binary.

export * from "./qat-aegis.mjs";
export { doctor, runDemo, verifyProof } from "./extras.mjs";

