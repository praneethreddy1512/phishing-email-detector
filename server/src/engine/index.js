// Weighted, modular rule-based risk engine.
//
//   parsed email ─► context ─► 6 analyzer modules ─► per-module capped scores
//                                      │
//                                      └─► combination rules ─► bonus + floors
//
// score = min(100, Σ module scores + combination bonus), raised to the highest
// floor of any combination rule that fired.
import { MODULE_LIMITS, COMBINATION_LIMIT, DIMINISHING_FACTOR, RISK_LEVELS } from './config.js';
import { buildContext } from './context.js';
import { evaluateCombinations } from './combinations.js';
import { SenderRiskAnalyzer } from './analyzers/SenderRiskAnalyzer.js';
import { ContentRiskAnalyzer } from './analyzers/ContentRiskAnalyzer.js';
import { SocialEngineeringAnalyzer } from './analyzers/SocialEngineeringAnalyzer.js';
import { URLRiskAnalyzer } from './analyzers/URLRiskAnalyzer.js';
import { ImpersonationAnalyzer } from './analyzers/ImpersonationAnalyzer.js';
import { AttachmentRiskAnalyzer } from './analyzers/AttachmentRiskAnalyzer.js';

// Execution order matters: later analyzers read earlier analyzers' facts.
const PIPELINE = [SenderRiskAnalyzer, ContentRiskAnalyzer, SocialEngineeringAnalyzer, URLRiskAnalyzer, ImpersonationAnalyzer, AttachmentRiskAnalyzer];
// Display order.
const DISPLAY = ['sender', 'url', 'content', 'impersonation', 'socialEngineering', 'attachments'];

const round1 = (n) => Math.round(n * 10) / 10;

/** Diminishing sum capped at the module limit; records each finding's contribution. */
function scoreModule(analyzer, findings) {
  const max = MODULE_LIMITS[analyzer.key];
  const scored = findings.filter((f) => f.points > 0).sort((a, b) => b.points - a.points);
  let total = 0;
  scored.forEach((f, i) => {
    const effective = f.points * DIMINISHING_FACTOR ** i;
    const contribution = Math.max(0, Math.min(effective, max - total));
    f.contribution = round1(contribution);
    total += contribution;
  });
  for (const f of findings) if (f.points <= 0) f.contribution = 0;
  return {
    key: analyzer.key,
    label: analyzer.label,
    score: round1(total),
    max,
    findings: [...scored, ...findings.filter((f) => f.points <= 0)],
  };
}

export function levelFor(score) {
  return RISK_LEVELS.find((l) => score >= l.min);
}

export function runEngine(email) {
  const ctx = buildContext(email);
  const modules = PIPELINE.map((a) => scoreModule(a, a.analyze(ctx)));
  modules.sort((a, b) => DISPLAY.indexOf(a.key) - DISPLAY.indexOf(b.key));

  const combinations = evaluateCombinations(ctx).sort((a, b) => b.points - a.points);
  let comboTotal = 0;
  for (const c of combinations) {
    c.contribution = Math.max(0, Math.min(c.points, COMBINATION_LIMIT - comboTotal));
    comboTotal += c.contribution;
  }

  const moduleTotal = modules.reduce((sum, m) => sum + m.score, 0);
  let score = Math.min(100, Math.round(moduleTotal + comboTotal));
  const calculatedScore = score;

  let floorApplied = null;
  const top = combinations.reduce((best, c) => (!best || c.floor > best.floor ? c : best), null);
  if (top && top.floor > score) {
    floorApplied = { rule: top.id, title: top.title, floor: top.floor, from: score };
    score = top.floor;
  }

  return {
    score,
    calculatedScore,
    level: levelFor(score),
    moduleTotal: round1(moduleTotal),
    combinationTotal: comboTotal,
    modules,
    combinations,
    floorApplied,
    phrases: ctx.phrases,
    urls: (ctx.urlReports || []).map((r) => ({
      href: r.href, text: r.text, host: r.host, trusted: r.trusted, related: r.related,
      risk: r.findings.reduce((s, f) => s + f.points, 0),
      findings: r.findings.map((f) => f.id),
    })),
    sender: {
      from: ctx.sender?.raw || null,
      displayName: ctx.sender?.displayName || null,
      address: ctx.sender?.address || null,
      domain: ctx.sender?.domain || null,
      replyTo: ctx.replyTo?.address || null,
      to: ctx.recipient?.address || null,
      freeMail: Boolean(ctx.sender?.freeMail),
      auth: { spf: ctx.auth.spf, dkim: ctx.auth.dkim, dmarc: ctx.auth.dmarc },
      claims: ctx.claims,
    },
  };
}
