/** Documented exit codes (mirrors the research memo's `qat evidence` contract). */
export const EXIT = Object.freeze({
  PASS: 0,
  GATE: 1,
  INTEGRITY: 2,
  USAGE: 3,
});

export class EvidenceError extends Error {
  /**
   * @param {string} message human-readable, deterministic message
   * @param {number} exitCode EXIT.* value
   * @param {unknown} [details]
   */
  constructor(message, exitCode = EXIT.INTEGRITY, details = undefined) {
    super(message);
    this.name = 'EvidenceError';
    this.exitCode = exitCode;
    this.details = details;
  }
}

export function usageError(message) {
  return new EvidenceError(message, EXIT.USAGE);
}
