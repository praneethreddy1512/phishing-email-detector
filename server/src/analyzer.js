import { parseEmail } from './parser.js';
import { runEngine } from './engine/index.js';

// Back-compatible three-way verdict for existing API consumers.
const VERDICT = { high: 'phishing', suspicious: 'suspicious', review: 'suspicious', low: 'safe' };

const ADVICE = {
  high: [
    'Do not click any links or open attachments in this email.',
    'Do not reply or provide any personal, financial or login information.',
    'Report it to your IT/security team or use your mail client\'s "Report phishing" button, then delete it.',
    'If you already entered a password or code, change it immediately and enable two-factor authentication.',
  ],
  suspicious: [
    'Treat this email as unsafe until verified.',
    'Contact the sender through a separate, trusted channel (a known phone number or a new email) — not by replying.',
    'Navigate to the website yourself instead of using the links in the email.',
    'Do not open unexpected attachments.',
  ],
  review: [
    'Some warning signs were found — take a moment before acting.',
    'Hover over links to check the real destination, or open the site manually.',
    'For HR, payroll or payment requests, confirm with the department directly.',
  ],
  low: ['No strong phishing indicators found. Stay alert — no automated check is perfect.'],
};

export function analyzeEmail(input) {
  const email = parseEmail(input);
  const r = runEngine(email);

  // Flat list of every scored indicator (modules + combination rules), strongest first.
  const signals = [
    ...r.combinations.map((c) => ({ id: c.id, category: 'combination', severity: c.floor >= 75 ? 'high' : 'medium', weight: c.points / 100, points: c.points, title: c.title, detail: c.detail })),
    ...r.modules.flatMap((m) => m.findings.filter((f) => f.points > 0).map((f) => ({ id: f.id, category: m.key, severity: f.severity, weight: f.points / 100, points: f.points, title: f.title, detail: f.detail }))),
  ];

  return {
    verdict: VERDICT[r.level.key],
    riskLevel: r.level,
    score: r.score,
    calculatedScore: r.calculatedScore,
    floorApplied: r.floorApplied,
    breakdown: {
      modules: r.moduleTotal,
      combinations: r.combinationTotal,
    },
    modules: r.modules,
    combinations: r.combinations,
    signals,
    suspiciousPhrases: r.phrases,
    sender: r.sender,
    urls: r.urls,
    advice: ADVICE[r.level.key],
    email: {
      from: email.from?.raw || null,
      replyTo: email.replyTo?.raw || null,
      to: email.to?.raw || null,
      subject: email.subject,
      links: r.urls,
      attachments: email.attachments,
      bodyPreview: email.bodyText.slice(0, 600),
    },
  };
}
