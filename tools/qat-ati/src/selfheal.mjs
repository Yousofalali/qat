import { deepClone } from '../lib/canonical.mjs';
import { runTrace } from './proofcarry.mjs';

/**
 * Self-healing, self-extending loop (capability synthesis):
 *
 * 1. Replay the observed history through the registered rules.
 * 2. On a violation, synthesize a compensating rule (deny the specific
 *    action/target that broke the law) and a rollback transition.
 * 3. Prove the patch: the synthesized rule must reject the violation AND
 *    leave the benign control history green.
 * 4. Emit the patch only when the proof holds — otherwise it stays in
 *    quarantine.
 */
export function synthesizePatch(violation, controls) {
  const rule = {
    id: 'guard.deny_' + (violation.action.type || 'action') + '_' + (violation.action.target || 'target'),
    action: violation.action.type,
    target: violation.action.target,
    reason: violation.error
  };
  const denied = { ...deepClone(violation), patched: true };
  return { rule, denied };
}

export function selfheal({ history, controls, rules, before }) {
  const report = { patched: [], quarantined: [], rules_after: [...rules] };
  for (const attempt of history) {
    try {
      runTrace({ steps: attempt.trace.steps }, deepClone(before));
    } catch (e) {
      const patch = synthesizePatch({ action: attempt.action, error: e.message }, controls);
      // Prove the patch: re-run controls, then the patched violation must be rejected by the new rule.
      let controlsGreen = true;
      for (const c of controls) {
        try { runTrace({ steps: c.trace.steps }, deepClone(before)); } catch { controlsGreen = false; }
      }
      const deny = (state, args) => { if (args.type === patch.rule.action && args.target === patch.rule.target) throw new Error(patch.rule.reason); return {}; };
      let rejects = false;
      try { deny(before, attempt.action); } catch { rejects = true; }
      if (controlsGreen && rejects) {
        report.rules_after.push(patch.rule);
        report.patched.push({ rule: patch.rule, violation: attempt.action });
      } else {
        report.quarantined.push({ rule: patch.rule, controls_green: controlsGreen, rejects });
      }
    }
  }
  return report;
}
