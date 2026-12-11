// Domain knowledge and safe URL helpers. URLs are only parsed, never fetched.

export const BRANDS = {
  paypal: ['paypal.com', 'paypal-communication.com', 'paypal.me'],
  apple: ['apple.com', 'icloud.com', 'me.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'sharepoint.com', 'outlook.com', 'live.com', 'office.com', 'office365.com', 'onedrive.com', 'msn.com', 'azure.com'],
  google: ['google.com', 'gmail.com', 'googleapis.com', 'googleusercontent.com', 'youtube.com', 'gstatic.com'],
  amazon: ['amazon.com', 'amazonaws.com', 'amazonses.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'amazon.ca'],
  netflix: ['netflix.com'],
  facebook: ['facebook.com', 'facebookmail.com', 'meta.com', 'fb.com'],
  instagram: ['instagram.com'],
  linkedin: ['linkedin.com'],
  dropbox: ['dropbox.com', 'dropboxmail.com'],
  docusign: ['docusign.com', 'docusign.net'],
  adobe: ['adobe.com', 'adobesign.com'],
  wetransfer: ['wetransfer.com'],
  zoom: ['zoom.us', 'zoom.com'],
  chase: ['chase.com', 'jpmorgan.com'],
  wellsfargo: ['wellsfargo.com'],
  bankofamerica: ['bankofamerica.com', 'bofa.com'],
  citibank: ['citi.com', 'citibank.com'],
  hsbc: ['hsbc.com', 'hsbc.co.uk'],
  dhl: ['dhl.com'],
  fedex: ['fedex.com'],
  ups: ['ups.com'],
  usps: ['usps.com'],
  irs: ['irs.gov'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com'],
};

// Human-readable aliases that indicate a brand claim.
export const BRAND_ALIASES = {
  paypal: ['paypal'],
  apple: ['apple', 'apple id', 'icloud', 'itunes'],
  microsoft: ['microsoft', 'office 365', 'office365', 'microsoft 365', 'outlook', 'onedrive', 'sharepoint', 'microsoft teams'],
  google: ['google', 'gmail', 'google drive', 'google workspace'],
  amazon: ['amazon', 'aws', 'prime'],
  netflix: ['netflix'],
  facebook: ['facebook', 'meta'],
  instagram: ['instagram'],
  linkedin: ['linkedin'],
  dropbox: ['dropbox'],
  docusign: ['docusign'],
  adobe: ['adobe', 'adobe sign'],
  wetransfer: ['wetransfer'],
  zoom: ['zoom'],
  chase: ['chase', 'jpmorgan'],
  wellsfargo: ['wells fargo', 'wellsfargo'],
  bankofamerica: ['bank of america', 'bankofamerica'],
  citibank: ['citibank', 'citi'],
  hsbc: ['hsbc'],
  dhl: ['dhl'],
  fedex: ['fedex'],
  ups: ['ups'],
  usps: ['usps', 'postal service'],
  irs: ['irs', 'internal revenue service'],
  coinbase: ['coinbase'],
  binance: ['binance'],
};

// Legitimate SaaS used for HR/payroll, e-signature and mail delivery.
export const TRUSTED_SERVICES = [
  // HR & payroll
  'workday.com', 'myworkday.com', 'myworkdayjobs.com', 'adp.com', 'paychex.com', 'gusto.com', 'bamboohr.com',
  'successfactors.com', 'sapsf.com', 'rippling.com', 'paylocity.com', 'ukg.com', 'ultipro.com', 'deel.com',
  'greythr.com', 'keka.com', 'zoho.com', 'namely.com', 'justworks.com', 'trinet.com', 'darwinbox.com',
  'oraclecloud.com', 'personio.com', 'hibob.com', 'paycom.com', 'paycor.com', 'remote.com',
  // Email delivery / tracking used by legitimate senders
  'sendgrid.net', 'mailchimp.com', 'list-manage.com', 'mcsv.net', 'mandrillapp.com', 'hubspotemail.net', 'hs-sites.com',
  'safelinks.protection.outlook.com',
];

export const FREE_MAIL = [
  'gmail.com', 'googlemail.com', 'yahoo.com', 'ymail.com', 'hotmail.com', 'outlook.com', 'live.com', 'msn.com', 'aol.com',
  'mail.com', 'protonmail.com', 'proton.me', 'gmx.com', 'gmx.net', 'yandex.com', 'yandex.ru', 'icloud.com', 'me.com',
  'zoho.com', 'zohomail.com', 'tutanota.com', 'mail.ru', 'rediffmail.com', 'qq.com', '163.com',
];

export const SHORTENERS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
  'tiny.cc', 'rb.gy', 'shorte.st', 'adf.ly', 'bl.ink', 'lnkd.in', 's.id', 't.ly', 'v.gd', 'qr.ae', 'tr.im', 'x.co',
];

// Free hosting / app platforms frequently abused for credential-harvesting pages.
export const FREE_HOSTING = [
  'firebaseapp.com', 'web.app', 'ngrok.io', 'ngrok-free.app', 'glitch.me', 'herokuapp.com', '000webhostapp.com',
  'weebly.com', 'wixsite.com', 'github.io', 'pages.dev', 'workers.dev', 'blogspot.com', 'ipfs.io', 'r2.dev',
  'vercel.app', 'netlify.app', 'square.site', 'duckdns.org', 'azurewebsites.net', 'web.core.windows.net',
  'storage.googleapis.com', 'sites.google.com', 'forms.gle', 'jimdosite.com', 'webflow.io', 'replit.app', 'surge.sh',
];

// Known open-redirect endpoints (host + path prefix).
export const REDIRECTORS = [
  ['google.com', '/url'], ['www.google.com', '/url'], ['bing.com', '/ck/'], ['l.facebook.com', '/l.php'],
  ['lm.facebook.com', '/l.php'], ['linkedin.com', '/redir'], ['www.linkedin.com', '/redir'], ['slack-redir.net', '/'],
  ['youtube.com', '/redirect'], ['www.youtube.com', '/redirect'], ['t.umblr.com', '/redirect'],
];

export const RISKY_TLDS = [
  'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'link', 'country', 'kim', 'support', 'rest',
  'cam', 'icu', 'buzz', 'monster', 'cyou', 'sbs', 'cfd', 'quest', 'bond', 'lol', 'online', 'site', 'live', 'shop', 'info', 'ru',
];

// Words commonly stuffed into phishing domains (e.g. secure-login-verify.com, company-hrportal.com).
export const DOMAIN_LURE_WORDS = [
  'secure', 'security', 'login', 'signin', 'logon', 'verify', 'verification', 'validate', 'account', 'accounts', 'update',
  'support', 'service', 'services', 'portal', 'auth', 'authentication', 'webscr', 'confirm', 'billing', 'wallet', 'recovery',
  'unlock', 'payroll', 'hr', 'hrportal', 'employee', 'employees', 'staff', 'helpdesk', 'office365', 'webmail', 'mail',
  'alert', 'notice', 'center', 'centre', 'online', 'access', 'id', 'safety', 'protect', 'payment', 'pay', 'salary', 'benefits',
];

const TWO_PART_SUFFIX = /^(co|com|org|net|gov|ac|edu|ltd|plc|nic|gob)\.[a-z]{2}$/;

export function baseDomain(host) {
  if (!host) return '';
  host = host.toLowerCase().replace(/\.$/, '');
  if (isIPv4(host) || host.startsWith('[')) return host;
  const parts = host.split('.');
  const n = parts.length >= 3 && TWO_PART_SUFFIX.test(parts.slice(-2).join('.')) ? 3 : 2;
  return parts.slice(-n).join('.');
}

export function isIPv4(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

export function tldOf(host) {
  return (host || '').split('.').pop();
}

export function domainMatches(host, list) {
  const h = (host || '').toLowerCase();
  return list.some((d) => h === d || h.endsWith(`.${d}`));
}

export function isBrandDomain(host, brand) {
  const lists = brand ? [BRANDS[brand] || []] : Object.values(BRANDS);
  return lists.some((ds) => domainMatches(host, ds));
}

export function isTrustedDomain(host) {
  return isBrandDomain(host) || domainMatches(host, TRUSTED_SERVICES);
}

export function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}

// Normalize common homoglyph substitutions: paypa1 -> paypal, rn -> m, 0 -> o.
export function deHomoglyph(s) {
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/\$/g, 's');
}

// Brand domain labels that are also ordinary words; too noisy to match on their own.
const GENERIC_LABELS = new Set(['live', 'meta', 'office', 'outlook', 'zoom', 'chase', 'citi', 'azure', 'remote', 'amazonaws', 'amazonses', 'googleapis', 'gstatic']);

/**
 * Does `host` imitate a known brand without belonging to it?
 * Returns { brand, kind: 'typosquat' | 'homoglyph' | 'embedded' } or null.
 */
export function impersonatedBrand(host) {
  if (!host || isTrustedDomain(host) || isIPv4(host)) return null;
  const base = baseDomain(host);
  const label = base.split('.')[0];
  const tokens = host.split(/[.-]/).filter(Boolean);
  for (const [brand, legit] of Object.entries(BRANDS)) {
    const legitLabels = [...new Set([brand, ...legit.map((d) => d.split('.')[0])])].filter((l) => l.length >= 4 && !GENERIC_LABELS.has(l));
    if (legitLabels.some((l) => l.length >= 5 && label !== l && levenshtein(label, l) === 1)) return { brand, kind: 'typosquat' };
    if (label !== deHomoglyph(label) && legitLabels.includes(deHomoglyph(label))) return { brand, kind: 'homoglyph' };
    if (tokens.some((t) => legitLabels.includes(deHomoglyph(t)))) return { brand, kind: 'embedded' };
  }
  return null;
}

/** Domain tokens (split on hyphens/dots) that are lure words, e.g. "secure-verify-account.com". */
export function lureWordsIn(host) {
  const base = baseDomain(host);
  const label = base.split('.')[0];
  const tokens = label.split('-');
  const hits = tokens.filter((t) => DOMAIN_LURE_WORDS.includes(t));
  // Also catch concatenations such as "hrportal" or "securelogin".
  if (tokens.length === 1) {
    const glued = DOMAIN_LURE_WORDS.filter((w) => w.length >= 4 && label.includes(w) && label !== w);
    if (glued.length >= 2) return glued;
  }
  return hits;
}

/**
 * Is hostA's registrable domain imitating hostB's? Returns 'typo' for near
 * misspellings (examp1e.com vs example.com), 'cousin' when B's name is embedded
 * in a different domain (example-hr.com, example.payroll-portal.net), else null.
 */
export function isLookalikeOf(hostA, hostB) {
  const a = baseDomain(hostA);
  const b = baseDomain(hostB);
  if (!a || !b || a === b) return null;
  const la = a.split('.')[0];
  const lb = b.split('.')[0];
  if (lb.length < 4) return null;
  if (levenshtein(la, lb) <= (lb.length >= 8 ? 2 : 1) || deHomoglyph(la) === lb) return 'typo';
  if (hostA.toLowerCase().split(/[.-]/).includes(lb) || (la.startsWith(lb) && la.length - lb.length <= 8)) return 'cousin';
  return null;
}

/**
 * Safely parse a link with the WHATWG URL API. Returns null for unparseable input.
 * Also returns the host exactly as written, to detect encoding/obfuscation tricks
 * that the URL parser silently normalizes (e.g. decimal IPs, unicode hosts).
 */
export function safeParseUrl(href) {
  const trimmed = (href || '').trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    return null;
  }
  const rawAuthority = (withScheme.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i) || [])[1] || '';
  const rawHost = rawAuthority.replace(/^.*@/, '').replace(/:\d+$/, '').toLowerCase();
  return { url, rawHost, rawAuthority };
}

export function hostnameOf(href) {
  const parsed = safeParseUrl(href);
  return parsed && /^https?:$/.test(parsed.url.protocol) ? parsed.url.hostname.toLowerCase() : '';
}
