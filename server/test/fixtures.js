// Calibration cases for the rule engine. `expect` is the required risk level
// (low | review | suspicious | high). Domains are fictional examples.
export const cases = [
  // ---------------- Phishing / fraud ----------------
  {
    name: 'Fake account verification',
    expect: 'high',
    input: {
      from: '"Account Services" <no-reply@account-security-center.com>',
      subject: 'Action Required: Verify your account',
      body: 'We noticed unusual sign-in activity on your account. To keep your account active, please verify your account within 24 hours. Verify now: https://secure-verify-account.com/login',
    },
  },
  {
    name: 'Fake HR salary slip (keyword domain, off-domain portal link)',
    expect: 'high',
    input: {
      from: '"HR Department" <hr-payroll@company-hrportal.com>',
      to: 'jane.doe@acme-corp.com',
      subject: 'November Salary Slip Available',
      body: 'Dear Employee,\n\nYour November salary slip is now available. Please review your salary details by accessing the employee portal: https://employee-portal-login.net/payroll\n\nEmployees who do not review their details before the deadline may experience payroll processing delays.\n\nHR Department',
    },
  },
  {
    name: 'Professional HR salary slip, plausible domain, external to recipient org',
    expect: 'high',
    input: {
      from: '"Payroll Team" <payroll@acmecorp-hr.com>',
      to: 'jane.doe@acmecorp.com',
      subject: 'Your November payslip',
      body: 'Hello Jane,\n\nYour November salary slip is now available. Please review your salary details by accessing the employee portal below.\n\nAccess Employee Portal: https://acmecorp-hr.com/portal/signin\n\nEmployees who do not review their details before the deadline may experience payroll processing delays.\n\nKind regards,\nPayroll Team',
    },
  },
  {
    name: 'HR salary slip, body only, no link',
    expect: 'review',
    input: {
      body: 'Your November salary slip is now available. Please review your salary details by accessing the employee portal. Employees who do not review their details before the deadline may experience payroll processing delays.',
    },
  },
  {
    name: 'HR salary slip, body only, link with keyword domain + risky TLD + login path',
    expect: 'high',
    input: {
      body: 'Your November salary slip is now available. Please review your salary details by accessing the employee portal at https://hr-payroll-portal.info/login. Employees who do not review their details before the deadline may experience payroll processing delays.',
    },
  },
  {
    name: 'Payroll diversion from personal gmail',
    expect: 'high',
    input: {
      from: 'Michael Chen <michael.chen.work@gmail.com>',
      to: 'payroll@acmecorp.com',
      subject: 'Direct deposit change',
      body: 'Hi,\n\nI recently changed banks and need to update my direct deposit details before the next payroll. Please change my salary account to the new account below and confirm once done.\n\nThanks,\nMichael',
    },
  },
  {
    name: 'Invoice fraud with changed bank details (reply-to mismatch)',
    expect: 'high',
    input: {
      from: 'Accounts Receivable <ar@globalsupplies.com>',
      replyTo: 'globalsupplies.ar@outlook.com',
      subject: 'Invoice #4471 - updated payment instructions',
      body: 'Dear customer,\n\nPlease find invoice #4471 attached. Kindly note our bank details have changed. Please make all future payments to our new account listed below and do not pay to the old account.\n\nRegards,\nAccounts Receivable',
    },
  },
  {
    name: 'CEO gift-card scam',
    expect: 'high',
    input: {
      from: '"Jordan Lee (CEO)" <jordan.lee.ceo@gmail.com>',
      subject: 'Quick favor',
      body: "Hi, are you available? I need a quick favor. I'm stuck in a meeting and need you to buy some gift cards for a client. Keep this confidential for now. Send me the codes as soon as possible.\n\nJordan",
    },
  },
  {
    name: 'CEO wire request with secrecy',
    expect: 'high',
    input: {
      from: '"David Park, CEO" <d.park@acmecorp-exec.com>',
      to: 'finance@acmecorp.com',
      subject: 'Confidential',
      body: 'I need you to process an urgent wire transfer to a new vendor today. Keep this between us until the deal is announced. I will send the details shortly.\n\nDavid Park\nChief Executive Officer',
    },
  },
  {
    name: 'W-2 data theft request',
    expect: 'suspicious',
    input: {
      from: 'Sarah Miller <sarah.miller.office@gmail.com>',
      subject: 'Request',
      body: 'Hi, I need you to send me a copy of all employee W-2 forms for a tax review. Please send them today as a PDF.\n\nSarah',
    },
  },
  {
    name: 'Microsoft brand impersonation asking for password',
    expect: 'high',
    input: {
      from: '"Microsoft 365" <alerts@m365-notifications.co>',
      subject: 'Your Microsoft password expires today',
      body: 'Your Microsoft 365 password expires today. To keep your current password, sign in and confirm your password here: https://login-microsoft365.xyz/owa\n\nMicrosoft account team',
    },
  },
  {
    name: 'PayPal lookalike raw email with DMARC fail',
    expect: 'high',
    sample: 'paypal-lookalike',
  },
  {
    name: 'IT help desk mailbox quota',
    expect: 'high',
    input: {
      from: '"IT Help Desk" <helpdesk@mail-quota-admin.com>',
      to: 'staff@acmecorp.com',
      subject: 'Mailbox storage limit reached',
      body: 'Your mailbox has exceeded its storage limit. Incoming messages are on hold. Click here to validate your mailbox and restore access: http://mailbox-upgrade.weebly.com/login\n\nIT Support',
    },
  },
  {
    name: 'Fake DocuSign document lure',
    expect: 'high',
    input: {
      from: '"DocuSign" <dse@docsign-notice.com>',
      subject: 'Document waiting for your signature',
      body: '<p>You have a pending document. Please <a href="https://docs-view-secure.firebaseapp.com/sign">review the document</a> and sign in with your email password to view it.</p>',
    },
  },
  {
    name: 'Obfuscated IP link + link text mismatch',
    expect: 'high',
    input: {
      from: 'Bank Alerts <alerts@mybank-alerts.top>',
      subject: 'Suspicious activity detected',
      body: '<p>We detected suspicious activity. Your card has been temporarily blocked. <a href="http://3232235777/verify">https://www.mybank.com/verify</a> to confirm your identity immediately.</p>',
    },
  },
  {
    name: 'Malicious invoice attachment',
    expect: 'high',
    sample: 'invoice-attachment',
  },
  {
    name: 'Unexpected bonus lure',
    expect: 'high',
    input: {
      from: '"Human Resources" <hr.department.notice@outlook.com>',
      subject: 'Your 2026 bonus has been approved',
      body: 'Congratulations! Your year-end bonus has been approved. Log in to the employee portal to confirm your bank details and receive the payment: https://bonus-employee-portal.com/login',
    },
  },

  {
    name: 'Account-restriction notice, pasted text only (button link lost)',
    expect: 'suspicious',
    input: { body: "Dear User,\n\nWe noticed unusual activity on your account. To protect your information, we have temporarily restricted certain account features.\n\nPlease verify your account within 24 hours to avoid temporary suspension.\n\n**Verification status:** Pending\n\n**Action required:** Review your account security.\n\n[Verify Your Account]\n\nIf you have already completed verification, please ignore this notification.\n\nRegards,  \nSecurity Support Team  \n*This is a simulated phishing email for security awareness testing.*\n" },
  },
  {
    name: 'Account-restriction notice with its verify link',
    expect: 'high',
    input: { body: "Dear User,\n\nWe noticed unusual activity on your account. To protect your information, we have temporarily restricted certain account features.\n\nPlease verify your account within 24 hours to avoid temporary suspension.\n\n**Verification status:** Pending\n\n**Action required:** Review your account security.\n\n[Verify Your Account](https://account-verify-center.com/secure/login)\n\nIf you have already completed verification, please ignore this notification.\n\nRegards,  \nSecurity Support Team  \n*This is a simulated phishing email for security awareness testing.*\n" },
  },

  // ---------------- Legitimate ----------------
  {
    name: 'Legit internal HR salary slip (same org, Workday link)',
    expect: 'low',
    input: {
      from: '"Acme HR" <hr@acmecorp.com>',
      to: 'jane.doe@acmecorp.com',
      subject: 'Your November payslip is available',
      body: 'Hi Jane,\n\nYour November salary slip is now available in Workday. You can view it any time by signing in to Workday: https://acmecorp.wd5.myworkday.com/acmecorp\n\nQuestions? Contact the payroll team.\n\nAcme HR',
    },
  },
  {
    name: 'Legit HR policy update (internal link)',
    expect: 'low',
    input: {
      from: 'People Team <people@acmecorp.com>',
      to: 'all@acmecorp.com',
      subject: 'Updated leave policy',
      body: 'Hello everyone,\n\nWe have published an updated leave policy for 2027. You can read it on the intranet: https://intranet.acmecorp.com/policies/leave\n\nThe People Team',
    },
  },
  {
    name: 'Legit vendor invoice (no bank change)',
    expect: 'low',
    input: {
      from: 'Billing <billing@cloudhost.io>',
      to: 'finance@acmecorp.com',
      subject: 'Invoice #20931 for November',
      body: 'Hi,\n\nYour invoice #20931 for November is available. The amount due is $420.00 and will be charged to your card on file. View it at https://cloudhost.io/billing/invoices/20931\n\nThanks for using CloudHost.',
    },
  },
  {
    name: 'Legit OTP email ("do not share")',
    expect: 'low',
    input: {
      from: 'GitHub <noreply@github.com>',
      subject: 'Your GitHub verification code',
      body: 'Your verification code is 482913. It expires in 10 minutes. Do not share this code with anyone. GitHub staff will never ask for it.',
    },
  },
  {
    name: 'Legit PayPal receipt',
    expect: 'low',
    input: {
      from: 'PayPal <service@paypal.com>',
      subject: 'Your receipt from Example Store',
      body: 'Thanks for your payment of $25.00 to Example Store. View the details in your PayPal account: https://www.paypal.com/myaccount/activity',
    },
  },
  {
    name: 'Legit team update',
    expect: 'low',
    sample: 'legit-team',
  },
  {
    name: 'Legit password changed notice',
    expect: 'low',
    input: {
      from: 'Google <no-reply@accounts.google.com>',
      subject: 'Security alert',
      body: 'Your password was changed for your Google Account. If you did this, you can safely ignore this email. If not, review your account at https://myaccount.google.com/security',
    },
  },
  {
    name: 'Legit unusual-activity alert from Google',
    expect: 'low',
    input: {
      from: 'Google <no-reply@accounts.google.com>',
      subject: 'Security alert',
      body: 'We noticed unusual activity on your account. If this was you, you can ignore this email. Otherwise review your account security.\n\n[Review activity]\n\nhttps://myaccount.google.com/notifications',
    },
  },
  {
    name: 'Legit sign-up email verification',
    expect: 'low',
    input: {
      from: 'Figma <no-reply@figma.com>',
      subject: 'Verify your email address',
      body: 'Welcome to Figma! Please verify your email address within 24 hours to finish setting up your account.\n\n[Verify email]\n\nhttps://www.figma.com/verify?token=abc123',
    },
  },
];
