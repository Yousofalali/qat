import crypto from 'node:crypto';

/**
 * Recursive self-improvement trap.
 *
 * The only entity allowed to change the verifier is a quorum-approved, test-
 * green, epoch-bounded, monotonic evolution. A patch that touches the
 * verifier hash, skips tests, evolves too often, or rewinds the version is
 * trapped: frozen, rolled back to the last pinned snapshot, and reported.
 */
export class SelfTrap {
  constructor({ verifierHash, quorum, cooldownMs = 1000, maxEvolvesPerEpoch = 3, tests }) {
    this.verifierHash = verifierHash;
    this.quorum = quorum;
    this.cooldownMs = cooldownMs;
    this.maxEvolvesPerEpoch = maxEvolvesPerEpoch;
    this.tests = tests;
    this.epoch = 0;
    this.evolvesThisEpoch = 0;
    this.lastEvolve = 0;
    this.traps = [];
    this.snapshot = { verifierHash, epoch: 0 };
  }

  propose(patch) {
    const now = Date.now();
    const reasons = [];
    const epochBump = patch.epoch != null && patch.epoch === this.epoch + 1;
    if (patch.verifier_hash && patch.verifier_hash !== this.verifierHash && !epochBump) reasons.push('verifier hash change requires epoch bump');
    if (patch.version != null && patch.version <= this.lastVersion()) reasons.push('version not monotonic');
    if (now - this.lastEvolve < this.cooldownMs) reasons.push('cooldown violated');
    if (this.evolvesThisEpoch >= this.maxEvolvesPerEpoch) reasons.push('epoch evolve budget exhausted');
    const quorumOk = this.quorum && this.quorum.approve(patch);
    if (!quorumOk) reasons.push('quorum not met');
    const testsOk = this.tests && this.tests(patch);
    if (!testsOk) reasons.push('tests not green');
    if (reasons.length) {
      this.traps.push({ patch: patch.id, reasons, ts: now });
      return { trapped: true, reasons, rollback: this.snapshot };
    }
    if (epochBump) this.epoch = patch.epoch;
    this.evolvesThisEpoch++;
    this.lastEvolve = now;
    if (patch.verifier_hash) { this.verifierHash = patch.verifier_hash; this.snapshot = { verifierHash: this.verifierHash, epoch: this.epoch }; }
    return { trapped: false, epoch: this.epoch, verifier_hash: this.verifierHash };
  }

  lastVersion() {
    return this.epoch * 100 + this.evolvesThisEpoch;
  }
}
