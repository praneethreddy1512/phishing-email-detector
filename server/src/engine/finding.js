import { POINTS, severityFor } from './config.js';

/**
 * Create a finding. Points come from config POINTS unless `points` overrides
 * (used for graded rules, e.g. a weaker variant of a check).
 */
export function finding(id, title, detail, { points, evidence } = {}) {
  const p = points ?? POINTS[id] ?? 0;
  return { id, title, detail, points: p, severity: severityFor(p), evidence: evidence || [] };
}
