import { finding } from '../finding.js';
import { POINTS } from '../config.js';
import {
  safeParseUrl, baseDomain, isIPv4, isTrustedDomain, isBrandDomain, impersonatedBrand, domainMatches, lureWordsIn, isLookalikeOf,
  SHORTENERS, FREE_HOSTING, REDIRECTORS, RISKY_TLDS, tldOf, BRANDS,
} from '../domains.js';

const SENSITIVE_PATH = /(log-?in|sign-?in|logon|verify|verification|validate|account|update|secure|webscr|password|passwd|credential|auth|wp-admin|wp-includes|wp-content|unlock|recover|payroll|payslip|salary|employee|portal|owa|office365|sharepoint|invoice|billing|\.php\b)/i;
const DOMAIN_IN_TEXT = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|\s|$)/i;

const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
const decodeEntities = (s) => s.replace(/&amp;/gi, '&').replace(/&#x2f;|&#47;/gi, '/').replace(/&#x3a;|&#58;/gi, ':');

function analyzeLink(link, rel) {
  const href = decodeEntities(link.href.trim());
  const hits = [];
  const hit = (id, detail, points) => hits.push({ id, detail, points: points ?? POINTS[id] });
  const report = { href, text: link.text, host: '', base: '', trusted: false, related: false, findings: hits };

  if (/^(javascript|data|vbscript):/i.test(href)) {
    hit('url-script-scheme', `Link uses a "${href.split(':')[0]}:" URI that can run code or render a fake page.`);
    return report;
  }
  const parsed = safeParseUrl(href);
  if (!parsed) {
    hit('url-malformed', `"${href}" is malformed — sometimes done to evade filters.`);
    return report;
  }
  const { url, rawHost } = parsed;
  if (!/^https?:$/.test(url.protocol)) return report;

  const host = url.hostname.toLowerCase();
  const base = baseDomain(host);
  const trusted = isTrustedDomain(host);
  const related = rel.related.has(base);
  Object.assign(report, { host, base, trusted, related });
  const pathAndQuery = `${url.pathname}${url.search}`;

  // Host obfuscation
  if (isIPv4(host) || host.startsWith('[')) {
    if (rawHost && rawHost !== host && !rawHost.startsWith('[')) hit('url-ip-obfuscated', `"${rawHost}" is an encoded IP address (really ${host}).`);
    else hit('url-ip', `Points to the raw IP address ${host} instead of a domain.`);
  }
  if (url.username || url.password) hit('url-userinfo', `Text before "@" ("${safeDecode(url.username)}") is ignored by browsers — the real site is ${host}.`);
  if (url.port && !['80', '443'].includes(url.port)) hit('url-port', `Uses unusual port ${url.port}.`);
  if (host.includes('xn--') || /[^\x00-\x7f]/.test(rawHost)) hit('url-punycode', `"${rawHost || host}" uses international characters that can mimic real letters (${host}).`);
  if (rawHost.includes('%')) hit('url-encoded-host', `Host name is percent-encoded ("${rawHost}") to hide the destination.`);
  const encodedCount = (pathAndQuery.match(/%[0-9a-f]{2}/gi) || []).length;
  if (encodedCount >= 6 || /%25[0-9a-f]{2}/i.test(pathAndQuery)) hit('url-encoding', `Heavily or double-encoded URL (${encodedCount} encoded characters).`);

  // Brand impersonation
  const brand = impersonatedBrand(host);
  if (brand?.kind === 'embedded') hit('url-brand-embedded', `"${host}" puts "${brand.brand}" inside an unrelated domain (${base}).`);
  else if (brand) hit('url-lookalike', `"${base}" is a misspelling of ${brand.brand}.`);
  else if (rel.orgDomain && !trusted && isLookalikeOf(host, rel.orgDomain)) hit('url-lookalike', `"${base}" imitates your organization's domain "${rel.orgDomain}".`);

  // Domain reputation heuristics
  if (domainMatches(host, SHORTENERS)) hit('url-shortener', `${base} is a URL shortener that hides the real destination.`);
  if (domainMatches(host, FREE_HOSTING)) hit('url-free-hosting', `${host} is on a free hosting platform often abused for fake login pages.`);
  if (!trusted && !related) {
    if (RISKY_TLDS.includes(tldOf(host))) hit('url-risky-tld', `"${host}" ends in ".${tldOf(host)}", a frequently abused domain ending.`);
    const lures = lureWordsIn(host);
    if (lures.length >= 2 || (lures.length === 1 && base.includes('-'))) {
      hit('url-keyword-domain', `"${base}" is built from lure words (${lures.join(', ')}).`, lures.length >= 2 ? undefined : Math.round(POINTS['url-keyword-domain'] * 0.6));
    }
    if (SENSITIVE_PATH.test(url.pathname)) hit('url-suspicious-path', `Path "${url.pathname.slice(0, 60)}" looks like a login / account page on an untrusted domain.`);
  }
  const subLabels = host.split('.').length - base.split('.').length;
  if (subLabels >= 3) hit('url-subdomains', `"${host}" has ${subLabels} levels of subdomains.`);
  if (host.length > 40 || (host.match(/-/g) || []).length >= 4) hit('url-long-host', `Unusually long or hyphenated host name.`);

  if (url.protocol === 'http:') {
    if (SENSITIVE_PATH.test(pathAndQuery) || lureWordsIn(host).length) hit('url-insecure-login', `Unencrypted (http://) link to a login-style page.`);
    else if (!trusted) hit('url-http', 'Link is not encrypted (http://).');
  }

  // Redirects & embedded URLs
  const redirector = REDIRECTORS.find(([h, p]) => host === h && url.pathname.startsWith(p));
  const embedded = [...url.searchParams.values()].find((v) => /^(https?:\/\/|www\.|\/\/)/i.test(v.trim()));
  const pathUrl = /(https?:\/\/|https?%3a%2f%2f)/i.test(url.pathname + decodeEntities(url.hash));
  if (redirector || embedded || pathUrl) {
    const target = embedded ? safeParseUrl(embedded.trim().replace(/^\/\//, 'http://'))?.url.hostname : null;
    hit('url-redirect', `${redirector ? `${host} is an open redirector. ` : ''}Link forwards to ${target ? `"${target}"` : 'another embedded URL'}.`);
  }

  // Shown text vs real destination
  const shown = (link.text || '').match(DOMAIN_IN_TEXT);
  if (shown) {
    const shownHost = shown[1].toLowerCase();
    const shownBase = baseDomain(shownHost);
    const sameBrand = Object.keys(BRANDS).some((b) => isBrandDomain(shownHost, b) && isBrandDomain(host, b));
    if (shownBase !== base && !sameBrand && !domainMatches(host, ['safelinks.protection.outlook.com'])) {
      hit('url-text-mismatch', `Shows "${shownHost}" but actually opens "${host}".`);
    }
  }

  report.untrusted = !trusted && !related;
  return report;
}

export const URLRiskAnalyzer = {
  key: 'url',
  label: 'URL analysis',

  analyze(ctx) {
    const related = new Set([ctx.sender?.base, ctx.orgDomain].filter(Boolean));
    const brandLists = Object.fromEntries(ctx.claims.brands.map((c) => [c.brand, true]));
    const reports = ctx.email.links.map((l) => analyzeLink(l, { related, brandLists, orgDomain: ctx.orgDomain }));
    ctx.urlReports = reports;

    const c = ctx.facts.content || {};
    const sensitiveContext = c.loginRequested || c.credentialRequest || c.accountVerification || c.portal || c.docLure || c.employeeVerify || c.otpRequest;
    const facts = (ctx.facts.url = {
      count: reports.length,
      untrusted: reports.some((r) => r.untrusted),
      unrelated: Boolean(ctx.sender) && reports.some((r) => r.untrusted),
      // Link leaves the recipient's organization for a non-trusted domain.
      outsideOrg: Boolean(ctx.orgDomain) && reports.some((r) => r.host && r.base !== ctx.orgDomain && !r.trusted),
      suspicious: reports.some((r) => r.findings.some((f) => f.points >= 10)),
      offBrand: ctx.claims.brands.length > 0 && reports.some((r) => r.host && !ctx.claims.brands.some((b) => isBrandDomain(r.host, b.brand)) && r.untrusted),
    });

    if (ctx.sender && sensitiveContext) {
      for (const r of reports.filter((x) => x.untrusted && x.host)) {
        r.findings.push({ id: 'url-unrelated-domain', detail: `Login/action link goes to "${r.base}", unrelated to the sender "${ctx.sender.domain}".`, points: POINTS['url-unrelated-domain'] });
      }
    }

    // Merge per-URL hits into one finding per rule (strongest/first), listing every affected URL.
    const byId = new Map();
    for (const r of reports) {
      for (const h of r.findings) {
        const existing = byId.get(h.id);
        if (!existing) byId.set(h.id, { ...h, evidence: [r.href] });
        else if (!existing.evidence.includes(r.href)) existing.evidence.push(r.href);
      }
    }
    const TITLES = {
      'url-script-scheme': 'Script / data URI link', 'url-ip': 'Link to a raw IP address', 'url-ip-obfuscated': 'Obfuscated IP address link',
      'url-lookalike': 'Look-alike domain', 'url-brand-embedded': 'Brand name hidden in an unrelated domain', 'url-text-mismatch': 'Link text does not match destination',
      'url-userinfo': '"@" trick in URL', 'url-punycode': 'Look-alike international characters', 'url-encoded-host': 'Encoded host name',
      'url-keyword-domain': 'Domain built from lure words', 'url-redirect': 'Redirect / embedded URL', 'url-insecure-login': 'Unencrypted login link',
      'url-shortener': 'Shortened link', 'url-free-hosting': 'Free hosting platform', 'url-encoding': 'URL encoding tricks', 'url-suspicious-path': 'Login-style path on untrusted domain',
      'url-risky-tld': 'Abused domain ending', 'url-port': 'Non-standard port', 'url-unrelated-domain': 'Link unrelated to sender', 'url-subdomains': 'Deep subdomain chain',
      'url-long-host': 'Long / hyphenated host', 'url-malformed': 'Malformed link', 'url-http': 'Unencrypted link',
    };
    const out = [...byId.values()].map((h) => {
      const more = h.evidence.length > 1 ? ` (+${h.evidence.length - 1} more link${h.evidence.length > 2 ? 's' : ''})` : '';
      return finding(h.id, TITLES[h.id] || h.id, h.detail + more, { points: h.points, evidence: h.evidence });
    });
    if (c.cta && reports.length === 0) {
      out.push(finding('url-missing-link', 'Button found, but its link address is missing',
        `The email has a "${c.ctaText.replace(/^[\s>*_[(<]+|[\s*_\])>]+$/g, '')}" button, but no web address was included. Copying an email's visible text drops the links. Paste the full source (Gmail: "Show original"; Outlook: "View message source") or upload the .eml to check where it really leads.`));
    }
    return out;
  },
};
