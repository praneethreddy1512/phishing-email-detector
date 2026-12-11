// Central, tunable configuration for the rule-based risk engine.
// All numbers are points on a 0–100 scale. Calibrated against test/calibration.test.js.

// Maximum points each analyzer module can contribute (sums to 100).
export const MODULE_LIMITS = {
  sender: 20, //          SenderRiskAnalyzer        – suspicious sender
  url: 25, //             URLRiskAnalyzer           – suspicious URLs
  content: 20, //         ContentRiskAnalyzer       – credential harvesting / sensitive requests
  impersonation: 15, //   ImpersonationAnalyzer     – brand / HR / IT / executive impersonation
  socialEngineering: 10, // SocialEngineeringAnalyzer – urgency & manipulation
  attachments: 10, //     AttachmentRiskAnalyzer    – risky attachments
};

// Combination rules add bonus points on top of the module totals (capped),
// and may raise the score to a minimum "floor" for their risk level.
export const COMBINATION_LIMIT = 30;

// Within one module, related findings are diminished to avoid double-counting:
// strongest finding counts 100%, next 50%, next 25%, ...
export const DIMINISHING_FACTOR = 0.5;

// Classification bands (checked top-down).
export const RISK_LEVELS = [
  { key: 'high', label: 'High Risk', min: 75 },
  { key: 'suspicious', label: 'Suspicious', min: 50 },
  { key: 'review', label: 'Needs Review', min: 30 },
  { key: 'low', label: 'Low Risk', min: 0 },
];

// Per-rule points. A rule's severity is derived from its points (see severityFor).
export const POINTS = {
  // Sender
  'sender-lookalike': 20,
  'sender-lookalike-recipient': 20,
  'sender-display-email': 15,
  'sender-reply-to-freemail': 15,
  'sender-reply-to-mismatch': 12,
  'sender-auth-dmarc-fail': 20,
  'sender-auth-spf-fail': 12,
  'sender-auth-dkim-fail': 10,
  'sender-auth-pass': 0,
  'sender-keyword-domain': 10,
  'sender-freemail-org': 12,
  'sender-risky-tld': 8,
  'sender-random-local': 5,
  'sender-self-addressed': 6,
  'sender-return-path-mismatch': 4,

  // URL
  'url-script-scheme': 25,
  'url-ip': 25,
  'url-ip-obfuscated': 25,
  'url-lookalike': 25,
  'url-brand-embedded': 22,
  'url-text-mismatch': 22,
  'url-userinfo': 20,
  'url-punycode': 18,
  'url-encoded-host': 18,
  'url-keyword-domain': 12,
  'url-redirect': 12,
  'url-insecure-login': 10,
  'url-shortener': 10,
  'url-free-hosting': 10,
  'url-encoding': 10,
  'url-suspicious-path': 8,
  'url-risky-tld': 8,
  'url-port': 8,
  'url-unrelated-domain': 6,
  'url-subdomains': 6,
  'url-long-host': 5,
  'url-malformed': 5,
  'url-http': 3,
  'url-missing-link': 0,

  // Content (credential harvesting & sensitive requests)
  'content-credential-request': 20,
  'content-otp-request': 20,
  'content-form': 20,
  'content-pii-request': 15,
  'content-confidential-request': 15,
  'content-payment-change': 15,
  'content-salary-account-update': 15,
  'content-gift-card': 15,
  'content-account-verification': 12,
  'content-employee-verify': 10,
  'content-crypto': 10,
  'content-wire-request': 8,
  'content-login-request': 6,
  'content-cta': 6,
  'content-doc-lure': 5,
  'content-topic': 0,

  // Social engineering
  'se-secrecy': 8,
  'se-threat': 7,
  'se-payroll-threat': 7,
  'se-reward': 6,
  'se-urgency': 5,
  'se-deadline': 5,
  'se-unexpected-comp': 5,
  'se-authority': 4,
  'se-generic-greeting': 3,
  'se-shouting': 3,

  // Impersonation
  'imp-brand-mismatch': 15,
  'imp-brand-offbrand-links': 12,
  'imp-hr-freemail': 15,
  'imp-hr-external': 12,
  'imp-it-freemail': 15,
  'imp-it-external': 12,
  'imp-exec-freemail': 15,
  'imp-exec-external': 12,
  'imp-exec-reply-to': 12,
  'imp-role-internal': 0,

  // Attachments
  'att-double-ext': 10,
  'att-executable': 10,
  'att-html': 10,
  'att-disk-image': 10,
  'att-macro': 8,
  'att-protected-archive': 8,
  'att-archive': 4,
};

// Combination rules: bonus points and the minimum score they enforce.
export const COMBINATIONS = {
  'combo-hr-payroll-phish': { points: 20, floor: 75, softFloor: 50 },
  'combo-payroll-diversion': { points: 20, floor: 75 },
  'combo-payroll-pressure': { points: 12, floor: 30 },
  'combo-account-verification': { points: 20, floor: 75 },
  'combo-verification-pressure': { points: 20, floor: 65, softFloor: 50 },
  'combo-invoice-fraud': { points: 20, floor: 75, softFloor: 50 },
  'combo-brand-credential': { points: 20, floor: 75 },
  'combo-executive-bec': { points: 20, floor: 75 },
  'combo-it-credential': { points: 20, floor: 75 },
  'combo-document-lure': { points: 15, floor: 75, softFloor: 50 },
  'combo-threat-sensitive': { points: 10, floor: 50 },
  'combo-confidential-data': { points: 15, floor: 50 },
  'combo-compensation-lure': { points: 15, floor: 50 },
  'combo-malicious-attachment': { points: 10, floor: 75, softFloor: 50 },
  'combo-spoofed-identity': { points: 15, floor: 75 },
};

export function severityFor(points) {
  if (points >= 15) return 'high';
  if (points >= 8) return 'medium';
  if (points > 0) return 'low';
  return 'info';
}
