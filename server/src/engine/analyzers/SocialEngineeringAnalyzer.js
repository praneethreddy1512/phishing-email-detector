import { finding } from '../finding.js';
import { notePhrases } from '../context.js';
import * as L from '../lexicon.js';

const quote = (m) => m.slice(0, 4).map((x) => `"${x}"`).join(', ');

const CHECKS = [
  ['urgency', L.URGENCY, 'se-urgency', 'Urgent or pressuring language'],
  ['deadline', L.DEADLINE, 'se-deadline', 'Artificial deadline'],
  ['threat', L.THREAT, 'se-threat', 'Threat of account loss or security incident'],
  ['payrollThreat', L.PAYROLL_THREAT, 'se-payroll-threat', 'Threatens salary or payroll delays'],
  ['secrecy', L.SECRECY, 'se-secrecy', 'Secrecy or isolation tactics'],
  ['authority', L.AUTHORITY, 'se-authority', 'Pressure from authority / compliance'],
  ['reward', L.REWARD, 'se-reward', 'Too-good-to-be-true reward'],
  ['unexpectedComp', L.UNEXPECTED_COMP, 'se-unexpected-comp', 'Unexpected compensation or bonus notice'],
];

export const SocialEngineeringAnalyzer = {
  key: 'socialEngineering',
  label: 'Social engineering',

  analyze(ctx) {
    const out = [];
    const facts = (ctx.facts.socialEngineering = {});
    for (const [fact, re, id, title] of CHECKS) {
      const m = L.findMatches(ctx.text, re);
      facts[fact] = m.length > 0;
      if (m.length) {
        out.push(finding(id, title, quote(m), { evidence: m }));
        notePhrases(ctx, id, m);
      }
    }
    const greeting = L.findMatches(ctx.text, L.GENERIC_GREETING);
    facts.genericGreeting = greeting.length > 0;
    if (greeting.length) {
      out.push(finding('se-generic-greeting', 'Generic greeting', `Uses ${quote(greeting)} instead of your name.`, { evidence: greeting }));
      notePhrases(ctx, 'se-generic-greeting', greeting);
    }
    const capsWords = (ctx.subject.match(/\b[A-Z]{3,}\b/g) || []).length;
    if (capsWords >= 3 || /!{2,}/.test(ctx.subject)) out.push(finding('se-shouting', 'Shouting subject line', `"${ctx.subject}"`));
    return out;
  },
};
