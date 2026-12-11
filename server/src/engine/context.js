// Builds the shared analysis context: normalized sender/recipient info,
// authentication results, identity claims, and a `facts` bag analyzers fill in
// for the combination rules.
import { BRAND_ALIASES, FREE_MAIL, baseDomain } from './domains.js';
import { HR_ROLE, IT_ROLE, EXEC_ROLE, HR_LOCALPARTS, IT_LOCALPARTS } from './lexicon.js';

function addressInfo(addr) {
  if (!addr?.address) return null;
  const local = addr.address.split('@')[0] || '';
  return {
    raw: addr.raw,
    displayName: addr.displayName || '',
    address: addr.address,
    local,
    domain: addr.domain,
    base: baseDomain(addr.domain),
    freeMail: FREE_MAIL.includes(baseDomain(addr.domain)) || FREE_MAIL.includes(addr.domain),
  };
}

function parseAuth(headers) {
  const text = [headers['authentication-results'], headers['arc-authentication-results']].flat().filter(Boolean).join(' ').toLowerCase();
  const spfHeader = [headers['received-spf']].flat().filter(Boolean).join(' ').toLowerCase();
  const result = (mech) => text.match(new RegExp(`\\b${mech}\\s*=\\s*([a-z]+)`))?.[1] || null;
  const auth = { spf: result('spf'), dkim: result('dkim'), dmarc: result('dmarc') };
  if (!auth.spf && spfHeader) auth.spf = spfHeader.trim().split(/\s+/)[0] || null;
  auth.present = Boolean(auth.spf || auth.dkim || auth.dmarc);
  return auth;
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const BRAND_PATTERNS = Object.entries(BRAND_ALIASES).map(([brand, aliases]) => ({
  brand,
  name: new RegExp(`\\b(?:${aliases.map(escape).join('|')})\\b`, 'i'),
  // In the body, only treat a brand as "claimed" in identity-like phrases.
  body: new RegExp(
    `\\b(?:the\\s+)?(?:${aliases.map(escape).join('|')})\\s+(?:team|support|security|account team|customer (?:service|support|care)|billing|help ?desk|services|notifications?|accounts?)\\b|\\byour\\s+(?:${aliases.map(escape).join('|')})\\s+(?:account|id|password|membership|subscription|order|wallet|profile|login|mailbox|storage|card)\\b|\\bdear\\s+(?:${aliases.map(escape).join('|')})\\s+(?:customer|user|member)\\b`,
    'i',
  ),
}));

// Aliases that are also common words or first names need an org word next to them.
const AMBIGUOUS = new Set(['chase', 'apple', 'zoom', 'ups', 'citi', 'meta', 'prime', 'teams', 'outlook', 'aws']);
const ORG_SUFFIX = '(?:team|support|security|service|services|account|accounts|billing|notification|notifications|alert|alerts|inc|bank|online|customer|help|id|official|no-?reply)';

function displayNameClaims(displayName, brand) {
  return BRAND_ALIASES[brand].some((alias) => {
    const a = escape(alias);
    if (AMBIGUOUS.has(alias)) {
      return new RegExp(`^\\s*${a}\\s*$|\\b${a}\\s+${ORG_SUFFIX}\\b`, 'i').test(displayName);
    }
    return new RegExp(`\\b${a}\\b`, 'i').test(displayName);
  });
}

function detectBrandClaims(sender, subject, body) {
  const claims = [];
  for (const { brand, body: bodyRe } of BRAND_PATTERNS) {
    const sources = [];
    if (sender?.displayName && displayNameClaims(sender.displayName, brand)) sources.push('display name');
    const subjectPrefix = BRAND_ALIASES[brand].some((alias) => new RegExp(`^\\s*(?:\\[[^\\]]*\\]\\s*)?${escape(alias)}\\s*[:|-]`, 'i').test(subject));
    if (subject && (bodyRe.test(subject) || subjectPrefix)) sources.push('subject');
    if (bodyRe.test(body)) sources.push('body');
    if (sources.length) claims.push({ brand, sources });
  }
  return claims;
}

function detectRoleClaim(sender, body, roleRe, localParts) {
  const sources = [];
  if (sender?.displayName && roleRe.test(sender.displayName)) sources.push('display name');
  if (sender?.local && sender.local.toLowerCase().split(/[._+]/).some((t) => localParts.includes(t))) sources.push('sender address');
  // Signature: last ~400 characters of the body.
  if (roleRe.test(body.slice(-400))) sources.push('signature');
  return sources;
}

export function buildContext(email) {
  const sender = addressInfo(email.from);
  const replyTo = addressInfo(email.replyTo);
  const returnPath = addressInfo(email.returnPath);
  const recipient = addressInfo(email.to);
  const body = email.bodyText || '';
  const subject = email.subject || '';

  const execSources = detectRoleClaim(sender, '', EXEC_ROLE, []);
  if (EXEC_ROLE.test(body.slice(-200))) execSources.push('signature');

  return {
    email,
    subject,
    body,
    text: `${subject}\n${body}`,
    sender,
    replyTo,
    returnPath,
    recipient,
    // Recipient's organization is only meaningful for non-webmail addresses.
    orgDomain: recipient && !recipient.freeMail ? recipient.base : null,
    auth: parseAuth(email.headers || {}),
    claims: {
      brands: detectBrandClaims(sender, subject, body),
      hr: detectRoleClaim(sender, body, HR_ROLE, HR_LOCALPARTS),
      it: detectRoleClaim(sender, body, IT_ROLE, IT_LOCALPARTS),
      exec: execSources,
    },
    facts: {},
    phrases: [],
  };
}

/** Record suspicious phrases for the UI's "Suspicious phrases" panel. */
export function notePhrases(ctx, ruleId, matches) {
  for (const text of matches) {
    if (!ctx.phrases.some((p) => p.text === text)) ctx.phrases.push({ text, rule: ruleId });
  }
}
