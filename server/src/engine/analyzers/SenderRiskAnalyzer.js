import { finding } from '../finding.js';
import { POINTS } from '../config.js';
import { impersonatedBrand, isLookalikeOf, lureWordsIn, isTrustedDomain, domainMatches, TRUSTED_SERVICES, RISKY_TLDS, tldOf, baseDomain } from '../domains.js';
import { ORG_NAME } from '../lexicon.js';

const FAIL = /^(fail|softfail|permerror)$/;

export const SenderRiskAnalyzer = {
  key: 'sender',
  label: 'Sender analysis',

  analyze(ctx) {
    const out = [];
    const { sender: s, replyTo, returnPath, recipient, auth } = ctx;
    const facts = (ctx.facts.sender = {
      known: Boolean(s),
      freeMail: Boolean(s?.freeMail),
      authFail: false,
      authHardFail: false,
      replyToMismatch: false,
      external: false,
      suspicious: false,
    });

    // --- SPF / DKIM / DMARC (from .eml headers) ---
    if (auth.dmarc && FAIL.test(auth.dmarc)) out.push(finding('sender-auth-dmarc-fail', 'DMARC check failed', "The sender's domain policy rejects this message as not authorized. Strong sign of spoofing."));
    if (auth.spf && FAIL.test(auth.spf)) out.push(finding('sender-auth-spf-fail', `SPF ${auth.spf}`, 'The sending server is not authorized to send mail for this domain.'));
    if (auth.dkim && FAIL.test(auth.dkim)) out.push(finding('sender-auth-dkim-fail', 'DKIM signature failed', 'The message signature is invalid — it may have been altered or forged.'));
    facts.authFail = out.length > 0;
    facts.authHardFail = (auth.dmarc && FAIL.test(auth.dmarc)) || auth.spf === 'fail';
    if (auth.present && !facts.authFail && [auth.spf, auth.dkim, auth.dmarc].includes('pass')) {
      out.push(finding('sender-auth-pass', 'Sender authentication passed', 'SPF/DKIM/DMARC passed. This proves the domain sent the email, not that the domain is trustworthy — attackers authenticate their own look-alike domains too.'));
    }

    if (!s) return out;
    const trusted = isTrustedDomain(s.domain);

    // --- Domain impersonation ---
    const lookalike = impersonatedBrand(s.domain);
    if (lookalike) {
      out.push(finding('sender-lookalike', 'Look-alike sender domain', `"${s.domain}" imitates ${lookalike.brand} (${lookalike.kind === 'embedded' ? 'brand name inside an unrelated domain' : 'misspelled brand'}) but is not an official ${lookalike.brand} domain.`, { evidence: [s.domain] }));
    }
    const orgLookalike = ctx.orgDomain && isLookalikeOf(s.domain, ctx.orgDomain);
    if (orgLookalike) {
      const how = orgLookalike === 'typo' ? `is one or two characters away from your domain "${ctx.orgDomain}"` : `embeds your organization's name but is not your domain "${ctx.orgDomain}" (a "cousin" domain)`;
      out.push(finding('sender-lookalike-recipient', 'Sender domain imitates your organization', `"${s.base}" ${how}.`, { evidence: [s.domain] }));
    }

    // --- Display name tricks ---
    const nameEmail = s.displayName.match(/[\w.+-]+@([\w-]+\.[\w.-]+)/);
    if (nameEmail && baseDomain(nameEmail[1].toLowerCase()) !== s.base) {
      out.push(finding('sender-display-email', 'Display name shows a different address', `Display name contains "${nameEmail[0]}" but the email was really sent from "${s.address}".`, { evidence: [nameEmail[0]] }));
    }
    const hasRoleOrBrand = ctx.claims.brands.length || ctx.claims.hr.length || ctx.claims.it.length || ctx.claims.exec.length;
    if (s.freeMail && ORG_NAME.test(s.displayName) && !hasRoleOrBrand) {
      out.push(finding('sender-freemail-org', 'Organization name sent from free webmail', `"${s.displayName}" presents as an organization but uses a personal ${s.domain} address.`));
    }

    // --- Reply-To / Return-Path ---
    if (replyTo && replyTo.base !== s.base) {
      facts.replyToMismatch = true;
      if (replyTo.freeMail) out.push(finding('sender-reply-to-freemail', 'Replies go to a free webmail address', `Replies are redirected to "${replyTo.address}" instead of "${s.domain}".`, { evidence: [replyTo.address] }));
      else out.push(finding('sender-reply-to-mismatch', 'Reply-To goes to a different domain', `Replies go to "${replyTo.address}", not the sender's domain "${s.domain}".`, { evidence: [replyTo.address] }));
    }
    if (returnPath && returnPath.base !== s.base && !domainMatches(returnPath.domain, TRUSTED_SERVICES)) {
      out.push(finding('sender-return-path-mismatch', 'Return-Path domain differs', `Bounces go to "${returnPath.domain}". Common for bulk mail services, but also used in spoofing.`));
    }

    // --- Suspicious sender patterns ---
    if (!trusted) {
      const lures = lureWordsIn(s.domain);
      const hyphenated = s.base.includes('-');
      if (lures.length >= 2 || (lures.length === 1 && hyphenated)) {
        out.push(finding('sender-keyword-domain', 'Sender domain is stuffed with lure words', `"${s.domain}" contains ${lures.map((w) => `"${w}"`).join(', ')} — typical of throw-away phishing domains.`, { points: lures.length >= 2 ? POINTS['sender-keyword-domain'] : Math.round(POINTS['sender-keyword-domain'] * 0.7), evidence: [s.domain] }));
      }
      if (RISKY_TLDS.includes(tldOf(s.domain))) out.push(finding('sender-risky-tld', 'Sender uses a frequently abused domain ending', `".${tldOf(s.domain)}" domains are cheap and heavily used for spam and phishing.`));
    }
    if (/\d{5,}/.test(s.local) || (/^[a-z0-9]{16,}$/i.test(s.local) && /\d/.test(s.local) && /[a-z]/i.test(s.local))) {
      out.push(finding('sender-random-local', 'Random-looking sender address', `"${s.local}@" looks auto-generated.`));
    }
    if (recipient && recipient.address === s.address) {
      out.push(finding('sender-self-addressed', 'Sent "from" your own address', 'The From address equals the recipient — usually forged.'));
    }

    facts.external = Boolean(ctx.orgDomain && s.base !== ctx.orgDomain);
    facts.suspicious = out.some((f) => f.points >= 10);
    return out;
  },
};
