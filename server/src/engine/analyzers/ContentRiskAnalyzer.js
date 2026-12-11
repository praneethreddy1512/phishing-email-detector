import { finding } from '../finding.js';
import { notePhrases } from '../context.js';
import * as L from '../lexicon.js';

const quote = (m) => m.slice(0, 4).map((x) => `"${x}"`).join(', ');

// Credential harvesting and sensitive-data requests, plus topic detection
// (salary, invoice, portal...) that is context only and never scored alone.
export const ContentRiskAnalyzer = {
  key: 'content',
  label: 'Content analysis',

  analyze(ctx) {
    const out = [];
    const text = ctx.text;
    const html = ctx.email.html.join('\n');
    const facts = (ctx.facts.content = {});

    const check = (fact, re, id, title, describe, opts = {}) => {
      const m = L.findMatches(text, re, opts);
      facts[fact] = m.length > 0;
      if (m.length && id) {
        out.push(finding(id, title, describe(m), { evidence: m }));
        notePhrases(ctx, id, m);
      }
      return m;
    };

    check('credentialRequest', L.CREDENTIAL_REQUEST, 'content-credential-request', 'Asks for your password or login credentials', (m) => `${quote(m)}. Legitimate organizations never ask for your password by email.`, { negatable: true });
    check('otpRequest', L.OTP_REQUEST, 'content-otp-request', 'Asks you to share a one-time / verification code', (m) => `${quote(m)}. Sharing an OTP lets an attacker take over your account.`, { negatable: true });
    check('piiRequest', L.PII_REQUEST, 'content-pii-request', 'Requests sensitive personal or financial data', (m) => `${quote(m)}.`, { negatable: true });
    check('confidentialRequest', L.CONFIDENTIAL_REQUEST, 'content-confidential-request', 'Requests confidential employee or company data', (m) => `${quote(m)}. Classic W-2 / data-theft request.`);
    check('accountVerification', L.ACCOUNT_VERIFICATION, 'content-account-verification', 'Asks you to verify or unlock an account', (m) => `${quote(m)}.`, { negatable: true });
    check('employeeVerify', L.EMPLOYEE_VERIFY, 'content-employee-verify', 'Asks you to verify employee, payroll or bank details', (m) => `${quote(m)}.`);
    check('salaryAccountUpdate', L.SALARY_ACCOUNT_UPDATE, 'content-salary-account-update', 'Salary / direct-deposit account change', (m) => `${quote(m)}. Payroll-diversion fraud redirects salaries to attacker accounts.`);
    check('paymentChange', L.PAYMENT_CHANGE, 'content-payment-change', 'Payment instructions or bank details have "changed"', (m) => `${quote(m)}. Always confirm bank-detail changes by phone using a known number.`);
    check('giftCard', L.GIFT_CARD, 'content-gift-card', 'Gift-card request', (m) => `${quote(m)}. Gift cards are a favorite untraceable payment for scammers.`);
    check('crypto', L.CRYPTO, 'content-crypto', 'Cryptocurrency payment', (m) => `${quote(m)}.`);
    check('wireRequest', L.WIRE_REQUEST, 'content-wire-request', 'Wire / bank transfer request', (m) => `${quote(m)}.`);
    check('loginRequested', L.LOGIN_REQUEST, 'content-login-request', 'Directs you to log in or open a link', (m) => `${quote(m)}.`);
    check('docLure', L.DOC_LURE, 'content-doc-lure', 'Shared-document / voicemail lure', (m) => `${quote(m)}. Fake "view document" pages are a common way to steal logins.`);

    // Call-to-action buttons: plain-text "[Verify Your Account]" or a link whose text asks for an account action.
    const buttons = [
      ...L.findMatches(ctx.body, L.CTA_BUTTON),
      ...ctx.email.links.map((l) => (l.text || '').trim()).filter((t) => L.CTA_TEXT.test(t)).map((t) => t.toLowerCase()),
    ];
    facts.cta = buttons.length > 0;
    facts.ctaText = buttons[0] || null;
    if (facts.cta) {
      const shown = [...new Set(buttons.map((b) => b.replace(/^[\s>*_[(<▶►→➔»]+|[\s*_\])>]+$/g, '')))];
      out.push(finding('content-cta', 'Action button pushing you to act', `${quote(shown)} — a button is the usual way phishing emails get you to a fake page.`, { evidence: shown }));
      notePhrases(ctx, 'content-cta', shown);
      facts.loginRequested = true;
    }

    facts.form = /<form\b/i.test(html) || /<input[^>]+type\s*=\s*["']?password/i.test(html);
    if (facts.form) out.push(finding('content-form', 'Email contains an embedded login form', 'Legitimate services never ask you to type credentials into an email.'));

    // Topics: context for combination rules, zero points on their own.
    const topics = [];
    const topic = (fact, re, label) => {
      facts[fact] = re.test(text);
      if (facts[fact]) topics.push(label);
    };
    topic('salaryTopic', L.SALARY_TOPIC, 'salary / payroll');
    topic('portal', L.PORTAL, 'employee portal');
    topic('hrPolicy', L.HR_POLICY, 'HR policy');
    topic('invoice', L.INVOICE, 'invoice / payment');
    topic('itTopic', L.IT_TOPIC, 'IT / mailbox account');
    if (topics.length) {
      out.push(finding('content-topic', `Topic: ${topics.join(', ')}`, 'Normal business topics — not suspicious by themselves. Used only in combination with other indicators.'));
    }
    return out;
  },
};
