import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmail } from '../src/analyzer.js';
import { samples } from '../src/samples.js';
import { cases } from './fixtures.js';

const inputFor = (c) => (c.sample ? { raw: samples.find((s) => s.id === c.sample).raw } : c.input);

for (const c of cases) {
  test(`calibration: ${c.name} → ${c.expect}`, () => {
    const r = analyzeEmail(inputFor(c));
    const fired = [...r.combinations.map((x) => x.id), ...r.signals.filter((s) => s.category !== 'combination').map((s) => s.id)];
    assert.equal(r.riskLevel.key, c.expect, `score ${r.score}; rules: ${fired.join(', ') || 'none'}`);
  });
}
