// Combination rules: escalate risk only when several *related* indicators
// appear together. Each rule lists the conditions that made it fire, so the
// result stays explainable. Points and floors live in config.COMBINATIONS.
import { COMBINATIONS } from './config.js';

const any = (...xs) => xs.some(Boolean);

export function evaluateCombinations(ctx) {
  const s = ctx.facts.sender;
  const c = ctx.facts.content;
  const se = ctx.facts.socialEngineering;
  const u = ctx.facts.url;
  const imp = ctx.facts.impersonation;
  const att = ctx.facts.attachments;

  // A link counts as "off-domain" if it is unrelated to the sender, or, when we
  // have no sender info at all, if it is simply not a known/trusted domain.
  const offDomainLink = u.unrelated || (!s.known && u.untrusted);
  const badLink = u.suspicious || offDomainLink;
  // Unverified internal-role sender whose links leave your organization.
  const roleLinkOut = u.outsideOrg && (imp.hrSuspicious || imp.itSuspicious);
  const hrTopic = any(c.salaryTopic, c.portal, c.employeeVerify, c.hrPolicy, c.salaryAccountUpdate);
  const senderAnomaly = any(s.suspicious, s.authFail, s.replyToMismatch);

  const fired = [];
  const rule = (id, title, detail, conditions, strong = true) => {
    const cfg = COMBINATIONS[id];
    const floor = strong ? cfg.floor : cfg.softFloor ?? cfg.floor;
    fired.push({ id, title, detail, conditions, points: cfg.points, floor });
  };

  // Rule A — HR / payroll impersonation.
  if (hrTopic && (imp.hrClaim || c.portal || c.salaryTopic) && (badLink || roleLinkOut) && any(c.loginRequested, c.credentialRequest, c.employeeVerify, c.portal)
      && any(imp.hrSuspicious, senderAnomaly, u.suspicious, se.payrollThreat, c.credentialRequest)) {
    const strong = any(imp.hrSuspicious, senderAnomaly, u.suspicious);
    rule('combo-hr-payroll-phish', 'HR / payroll phishing',
      'A salary, payroll or employee-portal message asks you to log in through a link that does not belong to the sender or your organization.',
      [imp.hrClaim && 'claims to be HR/payroll', c.salaryTopic && 'salary/payroll topic', c.portal && 'employee portal', u.suspicious ? 'suspicious link' : 'link to unrelated domain', imp.hrSuspicious && 'HR sender not from your organization', se.payrollThreat && 'threatens payroll delays', s.suspicious && 'suspicious sender'],
      strong);
  }

  // Payroll diversion — request to change where salary is paid.
  if ((c.salaryAccountUpdate || (c.paymentChange && c.salaryTopic)) && any(s.freeMail, s.external, s.replyToMismatch, s.suspicious, imp.hrSuspicious, offDomainLink && c.loginRequested)) {
    rule('combo-payroll-diversion', 'Possible payroll diversion fraud',
      'Asks to change salary / direct-deposit bank details, from a sender that cannot be verified as internal.',
      ['salary account change', s.freeMail && 'personal webmail sender', s.external && 'external sender', s.replyToMismatch && 'reply-to mismatch', s.suspicious && 'suspicious sender', offDomainLink && 'off-domain link']);
  }

  // Payroll pressure — salary notice that threatens delays and pushes to a portal.
  if (c.salaryTopic && se.payrollThreat && any(c.portal, c.loginRequested, c.employeeVerify)) {
    rule('combo-payroll-pressure', 'Payroll notice with pressure tactics',
      'Real payroll notices rarely threaten delays to push you into logging in. Verify with HR directly before using any link.',
      ['salary/payroll topic', 'threatens payroll delays', c.portal ? 'employee portal access' : 'asks you to log in / review details']);
  }

  // Rule B — account verification + urgency + suspicious destination.
  if (any(c.accountVerification, c.credentialRequest) && any(se.urgency, se.deadline, se.threat) && any(badLink, c.form, s.suspicious)) {
    rule('combo-account-verification', 'Account-verification phishing',
      'Asks you to verify your account under time pressure, via a suspicious destination.',
      [c.accountVerification ? 'account verification request' : 'credential request', se.urgency && 'urgency', se.deadline && 'deadline', se.threat && 'threat of suspension', u.suspicious ? 'suspicious link' : offDomainLink && 'link to unrelated domain', c.form && 'embedded form', s.suspicious && 'suspicious sender']);
  } else if (any(c.accountVerification, c.credentialRequest) && se.threat && any(se.urgency, se.deadline) && any(c.cta, c.loginRequested, u.count > 0)) {
    // Same pattern as Rule B, but the destination could not be checked (e.g. the
    // button's link was lost when the text was copied, or it points to a domain
    // we have no evidence against). Pressure tactics alone justify "Suspicious".
    const pressure = [se.threat, se.urgency, se.deadline, se.genericGreeting, imp.itClaim].filter(Boolean).length;
    rule('combo-verification-pressure', 'Account-verification pressure tactics',
      'Warns of a problem with your account, threatens suspension and sets a deadline to make you click a verify button. This is the classic account-verification phishing script. The link destination could not be checked, so open the full email source to confirm where it goes.',
      ['account verification request', 'threat of suspension / restriction', se.deadline && 'deadline', se.urgency && 'urgency', se.genericGreeting && 'generic greeting', imp.itClaim && 'generic security-team signature', c.cta ? 'verify button' : 'asks you to log in / click'],
      pressure >= 3);
  }

  // Rule C — invoice + changed bank details + suspicious sender.
  if (any(c.invoice, c.wireRequest) && c.paymentChange) {
    const strong = any(s.suspicious, s.replyToMismatch, s.freeMail, s.external, s.authFail);
    if (strong || !s.known) {
      rule('combo-invoice-fraud', 'Possible invoice / payment fraud (BEC)',
        'An invoice or payment request with "changed" bank details. Confirm by phone using a number you already have.',
        [c.invoice ? 'invoice/payment topic' : 'wire request', 'changed bank details', s.suspicious && 'suspicious sender', s.replyToMismatch && 'reply-to mismatch', s.freeMail && 'personal webmail sender', s.external && 'external sender', !s.known && 'sender unknown'],
        strong);
    }
  }

  // Rule D — credentials + trusted brand + sender not that brand.
  const sensitiveAsk = any(c.credentialRequest, c.accountVerification, c.otpRequest, c.piiRequest, c.loginRequested && (u.offBrand || u.suspicious));
  if (sensitiveAsk && imp.brand && imp.brandMismatch) {
    rule('combo-brand-credential', `Brand impersonation: ${imp.brand}`,
      `Uses the ${imp.brand} name to ask for account or login details, but does not come from ${imp.brand}.`,
      [`claims to be ${imp.brand}`, 'asks for credentials / verification', 'sender or links do not match the brand']);
  }

  // Executive / gift-card BEC.
  const moneyAsk = any(c.giftCard, c.wireRequest, c.paymentChange, c.confidentialRequest, c.crypto);
  if ((imp.execClaim && moneyAsk && any(se.secrecy, se.urgency, s.freeMail, imp.execSuspicious, s.replyToMismatch)) || (c.giftCard && any(se.secrecy, se.urgency))) {
    rule('combo-executive-bec', 'Business email compromise (CEO / gift-card scam)',
      'A money or data request combined with secrecy or urgency, typical of executive-impersonation scams.',
      [imp.execClaim && 'claims to be an executive', c.giftCard && 'gift cards', c.wireRequest && 'wire transfer', c.paymentChange && 'bank-detail change', c.confidentialRequest && 'confidential data', se.secrecy && 'secrecy', se.urgency && 'urgency', s.freeMail && 'personal webmail sender']);
  }

  // IT help-desk credential phishing.
  if (any(imp.itClaim, c.itTopic) && any(c.credentialRequest, c.accountVerification, c.loginRequested, c.otpRequest) && any(badLink, c.form, s.suspicious, imp.itSuspicious)) {
    rule('combo-it-credential', 'IT / help-desk credential phishing',
      'Mailbox, password or account "maintenance" message that sends you to log in somewhere suspicious.',
      [imp.itClaim && 'claims to be IT/help desk', c.itTopic && 'mailbox/password topic', 'asks you to log in or verify', u.suspicious ? 'suspicious link' : offDomainLink && 'link to unrelated domain', c.form && 'embedded form', imp.itSuspicious && 'IT sender not from your organization']);
  }

  // Shared document / voicemail lure.
  if (c.docLure && any(c.loginRequested, c.credentialRequest) && badLink) {
    rule('combo-document-lure', 'Fake shared-document / voicemail login',
      'A "view document" message whose link goes to an unverified site — a common credential-harvesting trick.',
      ['document/voicemail lure', 'asks you to log in / open', u.suspicious ? 'suspicious link' : 'link to unrelated domain'],
      any(s.suspicious, imp.brandMismatch, u.suspicious));
  }

  // Threat + sensitive data request.
  if (any(se.threat, se.payrollThreat) && any(c.credentialRequest, c.otpRequest, c.piiRequest)) {
    rule('combo-threat-sensitive', 'Threat used to extract sensitive data',
      'Threatens consequences unless you hand over credentials or personal data.',
      ['threat', 'sensitive data request']);
  }

  // Confidential data request from unverified sender.
  if (c.confidentialRequest && any(s.freeMail, s.external, s.replyToMismatch, imp.hrSuspicious, se.secrecy, se.urgency, !s.known)) {
    rule('combo-confidential-data', 'Confidential data request from unverified sender',
      'Requests employee, payroll or customer data. Verify the requester in person or by phone.',
      ['confidential data request', s.freeMail && 'personal webmail', s.external && 'external sender', s.replyToMismatch && 'reply-to mismatch', se.secrecy && 'secrecy', se.urgency && 'urgency']);
  }

  // Unexpected compensation lure.
  if (se.unexpectedComp && any(c.loginRequested, c.credentialRequest, c.employeeVerify, att.dangerous) && any(badLink, att.dangerous, imp.hrSuspicious)) {
    rule('combo-compensation-lure', 'Unexpected bonus / raise lure',
      'Promises a raise or bonus to get you to log in or open a file.',
      ['unexpected compensation', u.suspicious ? 'suspicious link' : offDomainLink && 'off-domain link', att.dangerous && 'risky attachment', imp.hrSuspicious && 'HR sender not verified'],
      any(imp.hrSuspicious, s.suspicious, u.suspicious, att.dangerous));
  }

  // Dangerous attachment with a pretext.
  if (att.dangerous) {
    const pretext = any(c.invoice, c.docLure, c.salaryTopic, c.wireRequest, se.urgency, se.threat, se.deadline, se.unexpectedComp);
    rule('combo-malicious-attachment', 'Risky attachment with a pretext',
      'A file type that can run code or fake a login page, sent with a reason to open it.',
      ['dangerous attachment type', pretext && 'invoice/document/payroll/urgency pretext'],
      pretext);
  }

  // Spoofed identity — authentication failure while claiming an identity.
  if (s.authHardFail && any(imp.brand, imp.hrClaim, imp.itClaim, imp.execClaim)) {
    rule('combo-spoofed-identity', 'Spoofed sender identity',
      'The email fails sender authentication while claiming to be a brand or internal department.',
      ['SPF/DMARC failure', imp.brand && `claims ${imp.brand}`, imp.hrClaim && 'claims HR', imp.itClaim && 'claims IT', imp.execClaim && 'claims executive']);
  }

  for (const f of fired) f.conditions = f.conditions.filter(Boolean);
  return fired;
}
