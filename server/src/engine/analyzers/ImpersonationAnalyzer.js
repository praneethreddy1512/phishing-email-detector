import { finding } from '../finding.js';
import { isBrandDomain, domainMatches, TRUSTED_SERVICES } from '../domains.js';

const ROLES = {
  hr: { label: 'HR / payroll', freemail: 'imp-hr-freemail', external: 'imp-hr-external' },
  it: { label: 'IT / help desk', freemail: 'imp-it-freemail', external: 'imp-it-external' },
  exec: { label: 'an executive', freemail: 'imp-exec-freemail', external: 'imp-exec-external' },
};

// Compares who the email *claims* to be (brand, HR, IT, executive) with where it
// actually came from. A claim alone scores nothing — only an unbacked claim does.
export const ImpersonationAnalyzer = {
  key: 'impersonation',
  label: 'Impersonation detection',

  analyze(ctx) {
    const out = [];
    const s = ctx.sender;
    const url = ctx.facts.url || {};
    const facts = (ctx.facts.impersonation = { brand: null, brandMismatch: false });

    // --- Brand impersonation ---
    const claim = ctx.claims.brands[0];
    if (claim) {
      facts.brand = claim.brand;
      const where = claim.sources.join(', ');
      if (s && !isBrandDomain(s.domain, claim.brand) && !domainMatches(s.domain, TRUSTED_SERVICES)) {
        facts.brandMismatch = true;
        out.push(finding('imp-brand-mismatch', `Claims to be ${claim.brand} but isn't sent by ${claim.brand}`, `The ${where} presents the email as ${claim.brand}, but it was sent from "${s.domain}".`, { evidence: [s.domain] }));
      } else if (!s && url.offBrand) {
        facts.brandMismatch = true;
        out.push(finding('imp-brand-offbrand-links', `${claim.brand}-branded email links elsewhere`, `The ${where} presents the email as ${claim.brand}, but its links lead to non-${claim.brand} domains.`));
      }
    }

    // --- Internal role impersonation (HR, IT, executive) ---
    for (const [role, cfg] of Object.entries(ROLES)) {
      const sources = ctx.claims[role];
      facts[`${role}Claim`] = sources.length > 0;
      facts[`${role}Suspicious`] = false;
      if (!sources.length || !s) continue;
      const where = sources.join(', ');
      if (s.freeMail) {
        facts[`${role}Suspicious`] = true;
        out.push(finding(cfg.freemail, `Claims to be ${cfg.label} from a personal webmail account`, `The ${where} claims ${cfg.label}, but the email comes from "${s.address}". Internal departments use company addresses.`, { evidence: [s.address] }));
      } else if (ctx.orgDomain && s.base !== ctx.orgDomain && !domainMatches(s.domain, TRUSTED_SERVICES)) {
        facts[`${role}Suspicious`] = true;
        out.push(finding(cfg.external, `Claims to be ${cfg.label} but sent from outside your organization`, `The ${where} claims ${cfg.label}, but "${s.domain}" is not your organization's domain (${ctx.orgDomain}).`, { evidence: [s.domain] }));
      } else if (role === 'exec' && ctx.facts.sender?.replyToMismatch) {
        facts.execSuspicious = true;
        out.push(finding('imp-exec-reply-to', 'Executive email with redirected replies', `Claims to be from an executive, but replies go to "${ctx.replyTo.address}".`));
      } else if (ctx.orgDomain && s.base === ctx.orgDomain) {
        out.push(finding('imp-role-internal', `${cfg.label[0].toUpperCase()}${cfg.label.slice(1)} sender appears internal`, `Sent from your organization's domain (${s.domain}). Still check that links go where you expect.`));
      }
    }
    return out;
  },
};
