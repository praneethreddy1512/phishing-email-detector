// Phrase patterns used by the analyzers. Patterns that pair an action with a
// sensitive object (e.g. "enter ... password") are limited to one sentence so
// that unrelated words far apart in the email do not combine.

const W = '[^.!?\\n]{0,60}?'; // same-sentence gap

const rx = (source) => new RegExp(source, 'i');
const pair = (verbs, objects) => rx(`\\b(?:${verbs})\\b${W}\\b(?:${objects})\\b`);

// --- Credential & sensitive data requests --------------------------------
const CRED_VERBS = 'enter|provide|confirm|verify|re-?enter|submit|validate|type|input|share|send|reply with|sign in with|log ?in with|retype';
const CRED_OBJECTS = 'password|passcode|passwd|credentials|login details|login information|log-?in credentials|username and password|user ?id and password|email password|network password|sign-?in details';
const OTP_VERBS = 'share|send|provide|forward|tell|give|read out|reply with|confirm|enter|text';
const OTP_OBJECTS = 'otp|one[- ]time (?:password|pass ?code|code|pin)|verification code|security code|authentication code|auth code|2fa code|mfa code|sms code|\\d[- ]digit code|access code';
const PII_VERBS = 'provide|confirm|verify|update|enter|submit|send|share|reply with|fill in|fill out|re-?enter';
const PII_OBJECTS = "ssn|social security(?: number)?|bank account (?:number|details|information)|account number|routing number|card (?:number|details)|credit card(?: number| details| information)?|debit card(?: number| details)?|cvv|cvc|card pin|atm pin|\\bpin\\b|date of birth|passport(?: number| details)?|tax (?:id|identification)(?: number)?|national id|aadhaar|pan (?:card|number)|mother'?s maiden name|security questions?";

export const CREDENTIAL_REQUEST = pair(CRED_VERBS, CRED_OBJECTS);
export const OTP_REQUEST = pair(OTP_VERBS, OTP_OBJECTS);
export const PII_REQUEST = pair(PII_VERBS, PII_OBJECTS);

// Legit OTP / password emails say "do not share this code" – used to suppress.
export const NEGATED_PREFIX = /\b(?:do not|don't|never|not|won't|will never|we never|no one will)\b[^.!?\n]{0,25}$/i;

export const ACCOUNT_VERIFICATION = rx(
  '\\b(?:verify|confirm|validate|re-?validate|re-?activate|reconfirm|authenticate|unlock|restore)\\s+(?:your\\s+|the\\s+)?(?:[a-z0-9-]+\\s+){0,2}?(?:account|identity|e-?mail(?: address)?|mailbox|profile|information|details|credentials|login|ownership|access)\\b',
);

export const LOGIN_REQUEST = rx(
  `\\b(?:log ?in|sign ?in|login|logging in|signing in|access(?:ing)?|visit(?:ing)?|click(?:ing)?|tap(?:ping)?|open(?:ing)?|go to|follow)\\b${W}\\b(?:portal|account|document|salary|pay ?slip|payslip|details|file|message|voicemail|statement|dashboard|benefits|link|button|page|form|records?)\\b`,
);

export const EMPLOYEE_VERIFY = rx(
  '\\b(?:verify|confirm|update|validate|re-?submit)\\s+(?:your\\s+)?(?:employee|employment|staff|personal|payroll|bank(?:ing)?|direct deposit|salary(?: account)?|tax|hr)\\s+(?:information|details|records|data|account|profile|form)\\b',
);

export const SALARY_ACCOUNT_UPDATE = rx(
  '\\b(?:update|change|switch|modify|replace|new)\\s+(?:your\\s+|my\\s+|the\\s+)?(?:salary|payroll|direct deposit|paycheck|bank)\\s+(?:account|details|information|info)\\b|\\bdirect deposit (?:change|update|form)\\b',
);

export const CONFIDENTIAL_REQUEST = rx(
  "\\b(?:send|share|forward|provide|email|compile|export|upload)\\s+(?:me\\s+)?(?:a\\s+|the\\s+|all\\s+|our\\s+)?(?:copy of\\s+|copies of\\s+|list of\\s+|scan of\\s+)?(?:(?:all\\s+)?(?:employees?'?s?|staff)\\s+)?(?:w-?2s?|tax forms?|payroll (?:records|data|reports?|register|summary)|employee (?:list|records|data|details|information|directory)|personnel (?:files?|records)|salary (?:data|records|sheets?|details|information)|customer (?:list|data|database|records)|confidential (?:documents?|files?|information|data))\\b",
);

// --- Financial fraud -----------------------------------------------------
export const PAYMENT_CHANGE = rx(
  '\\b(?:(?:new|updated|changed?|different|alternate|alternative|revised)\\s+(?:bank(?:ing)?|account|payment|remittance|wire|beneficiary)\\s+(?:details|information|instructions|account|number)|(?:bank(?:ing)?|account|payment|remittance|wire)\\s+(?:details|information|instructions)\\s+(?:have|has)\\s+(?:changed|been (?:changed|updated))|(?:changed|updated|switched|moved)\\s+(?:our|my)\\s+bank(?:ing)?(?:\\s+(?:details|account))?|(?:send|make|remit|transfer|wire|direct)\\s+(?:the\\s+|all\\s+|any\\s+)?(?:future\\s+|outstanding\\s+|pending\\s+)?payments?\\s+to\\s+(?:our|the|this)\\s+new|(?:do not|don\'t)\\s+(?:pay|send|use)\\s+(?:to\\s+)?(?:the\\s+|our\\s+)?(?:old|previous|former)\\s+(?:account|bank))\\b',
);
export const WIRE_REQUEST = rx('\\b(?:wire transfer|wire the (?:funds|money|payment|amount)|process (?:a|an|the) (?:urgent |quick )?(?:wire|payment|transfer)|bank transfer|ach transfer|swift transfer|transfer the funds)\\b');
export const GIFT_CARD = rx('\\b(?:gift ?cards?|itunes cards?|google play cards?|steam cards?|apple cards?|amazon cards?|scratch (?:off|the back)|card codes?)\\b');
export const CRYPTO = rx('\\b(?:bitcoin|btc|crypto(?:currency)? (?:wallet|payment|address|transfer)|usdt|ethereum wallet|wallet address)\\b');

// --- Topics (context only, never risky alone) -----------------------------
export const SALARY_TOPIC = rx('\\b(?:salary|salaries|pay ?slips?|pay ?stubs?|pay statement|payroll|compensation|paycheck|direct deposit|w-?2|form 16|bonus|wages?|remuneration)\\b');
export const PORTAL = rx('\\b(?:employee|staff|hr|payroll|self[- ]service|benefits|personnel|workforce|people|intranet)\\s+(?:portal|dashboard|self[- ]service|site|system|account|login|platform)\\b');
export const HR_POLICY = rx('\\b(?:hr policy|policy update|updated (?:hr |company |leave |employee |remote work |work from home )?(?:policy|policies|handbook)|employee handbook|code of conduct|benefits enrollment|open enrollment|leave policy|annual appraisal|performance (?:review|appraisal)|disciplinary|termination notice)\\b');
export const INVOICE = rx('\\b(?:invoices?|billing statement|purchase order|remittance|payment (?:request|due|reminder|advice)|outstanding (?:balance|invoice|payment)|overdue|amount due|accounts payable|vendor payment)\\b');
export const DOC_LURE = rx(
  '\\b(?:(?:has |have )?shared (?:a |an )?(?:document|file|folder|spreadsheet|pdf)|(?:view|open|review|access|download|sign) (?:the |your |this )?(?:shared |secure |encrypted |attached |pending |important )?(?:document|file|pdf|fax|e-?fax|voicemail|voice message|statement|agreement|contract)|secure (?:document|message|file)|encrypted (?:message|document|email)|new voicemail|you have (?:\\d+|a|one|new) (?:new )?(?:voice ?mails?|voice messages?|fax(?:es)?|documents?|pending documents?)|e-?sign(?:ature)? (?:request|required)|document (?:is )?(?:waiting|pending|awaiting) (?:for )?(?:your )?(?:review|signature))\\b',
);
export const IT_TOPIC = rx(
  '\\b(?:mailbox (?:is )?(?:full|quota|storage|limit|upgrade)|storage (?:limit|quota)|exceeded (?:its|your|the) (?:storage|quota|limit)|e-?mail (?:account )?(?:upgrade|migration|deactivation|verification)|password (?:expires?|expiry|expiration|will expire|has expired|reset required)|(?:re-?)?validate your (?:e-?mail|mailbox|account)|system (?:upgrade|maintenance|migration)|security update required|account (?:upgrade|migration)|multi-?factor|mfa (?:enrollment|setup|update|re-?registration)|incoming messages? (?:on hold|pending|blocked))\\b',
);

// --- Social engineering ----------------------------------------------------
export const URGENCY = rx('\\b(?:urgent(?:ly)?|immediate(?:ly)?|act now|right away|asap|as soon as possible|without delay|time[- ]sensitive|high priority|action required|immediate action|respond (?:now|today|immediately|promptly)|final (?:notice|warning|reminder)|last (?:chance|reminder|warning)|don\'t delay|hurry)\\b');
export const DEADLINE = rx('\\b(?:within (?:the next )?\\d+\\s*(?:hours?|hrs?|days?|minutes?|mins?)|(?:within|in) (?:24|48|72) ?(?:hours?|hrs)|by (?:the )?end of (?:the )?(?:day|today|business day|week)|by (?:today|tonight|tomorrow|eod|cob)|before (?:the )?(?:deadline|cut-?off|due date|end of (?:the )?day)|expires? (?:today|soon|tonight|in \\d+)|deadline|cut-?off (?:date|time)|no later than)\\b');
export const THREAT = rx(
  '\\b(?:(?:account|access|mailbox|e-?mail|card|profile|service|membership|subscription|password)\\s+(?:has been |will be |may be |is |are |could be )?(?:temporarily |permanently )?(?:suspended|locked|disabled|closed|terminated|restricted|limited|deactivated|blocked|deleted|revoked|frozen|cancell?ed)|(?:lose|loss of|losing) (?:access|your account|your data|data|funds|your (?:e-?mail|mailbox))|legal action|penalt(?:y|ies)|be fined|law enforcement|unauthori[sz]ed (?:access|login|transaction|activity|charge)|unusual (?:sign[- ]in|login|activity)|suspicious (?:activity|login|sign[- ]in|transaction)|security (?:alert|breach|incident)|has been compromised|will be (?:permanently )?(?:deleted|deactivated|suspended|terminated|removed|disabled)|(?:temporary|permanent|account|immediate) (?:suspension|termination|deactivation|closure|lockout)|(?:temporarily |permanently )?(?:restricted|limited|suspended|disabled|locked) (?:certain |some |all |your )?(?:account )?(?:features|functions|functionality|access|services|privileges)|(?:avoid|prevent) (?:the )?(?:temporary |permanent )?(?:suspension|deactivation|termination|closure|restriction|lockout))\\b',
);

// Button-style call to action, e.g. "[Verify Your Account]", "<< Confirm Now >>", "**Unlock account**".
export const CTA_BUTTON = new RegExp(
  '^[ \\t>*_]*(?:\\[|\\(|<{1,2}|\\*\\*|▶|►|→|➔|»)\\s*(?:verify|confirm|validate|review|update|unlock|restore|reactivate|re-?activate|secure|sign ?in|log ?in|login|click here|continue|resolve|access|view|open|claim|download)\\b[^\\]\\n)>*]{0,40}(?:\\]|\\)|>{1,2}|\\*\\*)?[ \\t*_]*$',
  'im',
);
// Visible text of a link/button that asks for an account action.
export const CTA_TEXT = rx('^\\s*(?:verify|confirm|validate|review|update|unlock|restore|reactivate|secure|sign ?in|log ?in|login|click here|continue|resolve|access)\\b.{0,40}$');
export const PAYROLL_THREAT = rx(
  "\\b(?:payroll (?:processing )?(?:delays?|hold|suspension|issues?|errors?)|(?:salary|pay|payment|paycheck|wages?|bonus|compensation)\\s+(?:will be |may be |could be |might be )?(?:delayed|withheld|on hold|suspended|held|deferred|forfeited|cancell?ed)|delay(?:s|ed)? in (?:your )?(?:salary|payroll|payment|pay)|(?:may|will|could|might) (?:experience|face|see|cause) (?:a )?(?:payroll|salary|payment|pay) (?:processing )?(?:delays?|issues?|interruption)|excluded from (?:this (?:month|cycle)'?s? |the next )?payroll|(?:miss|missing) (?:this month'?s? |the next |your next )?(?:payroll|salary|paycheck))\\b",
);
export const AUTHORITY = rx('\\b(?:on behalf of (?:the )?(?:ceo|management|director|board|president)|(?:the )?management (?:has )?(?:requested|instructed|approved|mandated)|board (?:has )?approved|executive (?:request|directive|order)|compliance (?:requirement|team) (?:requires|mandates)|mandatory (?:for all )?(?:employees|staff)|all (?:employees|staff) (?:must|are required)|failure to comply|non-?compliance)\\b');
export const SECRECY = rx('\\b(?:keep (?:this )?(?:confidential|private|between us|quiet|to yourself)|(?:do not|don\'t) (?:tell|discuss (?:this )?with|mention (?:this )?to|inform|call) (?:anyone|anybody|others|colleagues|the team|your manager|management)|between (?:us|you and me)|i\'?m (?:in|stuck in|currently in) (?:a )?meetings?|can\'?t (?:talk|take (?:a )?calls?)|are you (?:available|at your desk|around)|(?:need|do me) (?:a )?quick favou?r|be discreet|surprise for the (?:staff|team))\\b');
export const REWARD = rx('\\b(?:you(?:\'ve| have)? (?:won|been selected|been chosen)|congratulations|claim your (?:prize|reward|gift|refund|bonus)|lottery|free (?:gift|iphone|money)|inheritance|(?:million|\\d{1,3},\\d{3},\\d{3}) (?:dollars|usd)|cash prize|refund (?:is )?(?:pending|available|approved))\\b');
export const UNEXPECTED_COMP = rx('\\b(?:salary (?:increment|increase|raise|revision|adjustment|hike)|bonus (?:has been )?(?:approved|awarded|allocated|credited|released)|pay (?:raise|increase|rise)|compensation (?:adjustment|increase|revision)|you(?:\'re| are) eligible for (?:a |an )?(?:bonus|raise|increment|salary increase)|incentive payment|retention bonus|year[- ]end bonus)\\b');
export const GENERIC_GREETING = rx('\\b(?:dear (?:valued )?(?:customer|user|member|client|account ?holder|employee|staff(?: member)?|colleague|sir|madam|sir\\/madam|beneficiary|recipient|subscriber|e-?mail user)|hello (?:user|customer|employee)|dear [\\w.+-]+@[\\w.-]+)\\b');

// --- Identity claims -------------------------------------------------------
export const HR_ROLE = rx('\\b(?:hr|h\\.r\\.|human resources?|payroll|people (?:team|ops|operations)|talent (?:team|acquisition)|personnel|benefits (?:team|department|admin(?:istration)?)|compensation (?:team|department))\\b');
export const IT_ROLE = rx('\\b(?:it (?:support|department|dept|team|help ?desk|service ?desk|admin(?:istrator)?|services|security)|help ?desk|service ?desk|system administrator|sys ?admin|mail(?:box)? admin(?:istrator)?|e-?mail (?:admin(?:istrator)?|support|team)|webmaster|postmaster|tech(?:nical)? support|security (?:support |operations |services )?(?:team|department|center|centre)|account(?:s)? (?:security )?team|network admin(?:istrator)?)\\b');
export const EXEC_ROLE = rx('\\b(?:ceo|cfo|coo|cto|chief executive|chief financial|president|chairman|chairwoman|managing director|founder|owner|vice president|vp of [a-z]+)\\b');

export const HR_LOCALPARTS = ['hr', 'payroll', 'humanresources', 'human-resources', 'people', 'peopleops', 'benefits', 'talent', 'hrteam', 'hrdept', 'hrservices', 'hr-dept', 'hr-team', 'personnel', 'compensation'];
export const IT_LOCALPARTS = ['it', 'helpdesk', 'help-desk', 'servicedesk', 'itsupport', 'it-support', 'itdesk', 'sysadmin', 'admin', 'administrator', 'webmaster', 'postmaster', 'mailadmin', 'itservices', 'it-services', 'techsupport', 'mailer-daemon'];

export const ORG_NAME = rx('\\b(?:team|department|dept|support|service|services|bank|inc|ltd|llc|corp|corporation|admin|administrator|security|billing|accounts?|office|group|center|centre|official|notification|alerts?)\\b');

/**
 * Return unique matches of `re` in `text` (lower-cased), skipping matches that
 * are immediately preceded by a negation like "do not" when `negatable` is set.
 */
export function findMatches(text, re, { negatable = false, limit = 6 } = {}) {
  const global = new RegExp(re.source, [...new Set(`${re.flags}gi`)].join(''));
  const found = new Set();
  let m;
  while ((m = global.exec(text)) && found.size < limit) {
    if (m[0] === '') {
      global.lastIndex++;
      continue;
    }
    if (negatable && NEGATED_PREFIX.test(text.slice(Math.max(0, m.index - 40), m.index))) continue;
    found.add(m[0].toLowerCase().replace(/\s+/g, ' ').trim());
  }
  return [...found];
}
