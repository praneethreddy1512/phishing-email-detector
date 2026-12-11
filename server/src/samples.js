// Demo emails surfaced via GET /api/samples. All domains are fictional examples.
export const samples = [
  {
    id: 'paypal-lookalike',
    name: 'Fake PayPal account alert',
    expected: 'high',
    raw: `From: "PayPal Security" <service@paypa1-secure.com>
Reply-To: support-team@mail-verify.xyz
To: you@example.com
Subject: Urgent: Your account has been suspended
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1-secure.com; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Dear Customer,</p>
<p>We detected <b>unusual activity</b> on your account. Your account has been suspended until you verify your identity.</p>
<p>Please <a href="http://paypal.com.account-verify.login-secure.xyz/signin">www.paypal.com/verify</a> within 24 hours, or your account will be permanently closed.</p>
<p>PayPal Security Team</p>
</body></html>`,
  },
  {
    id: 'invoice-attachment',
    name: 'Overdue invoice with malicious attachment',
    expected: 'high',
    raw: `From: Accounts Payable <billing@quickinvoice-docs.top>
To: finance@example.com
Subject: FINAL NOTICE - Invoice #48213 overdue
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="XYZ"

--XYZ
Content-Type: text/plain; charset="utf-8"

Hello,

Your invoice is overdue. Please open the attached invoice and wire transfer the outstanding balance immediately to avoid legal action.

Regards,
Accounts
--XYZ
Content-Type: application/octet-stream; name="Invoice_48213.pdf.exe"
Content-Disposition: attachment; filename="Invoice_48213.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA
--XYZ--`,
  },
  {
    id: 'ceo-gift-card',
    name: 'CEO gift-card scam',
    expected: 'high',
    raw: `From: "Jordan Lee (CEO)" <jordan.lee.ceo@gmail.com>
To: you@example.com
Subject: Quick favor

Hi, are you available? I need a quick favor. I'm stuck in a meeting and need you to buy some gift cards for a client. Keep this confidential for now. Send me the codes as soon as possible.

Jordan`,
  },
  {
    id: 'hr-salary-slip',
    name: 'Fake HR salary slip',
    expected: 'high',
    raw: `From: "Payroll Team" <payroll@acmecorp-hr.com>
To: jane.doe@acmecorp.com
Subject: Your November salary slip is available
Authentication-Results: mx.acmecorp.com; spf=pass smtp.mailfrom=acmecorp-hr.com; dkim=pass; dmarc=pass
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Hello Jane,</p>
<p>Your November salary slip is now available. Please review your salary details by accessing the employee portal.</p>
<p><a href="https://acmecorp-hr.com/portal/signin?next=payslip">Access Employee Portal</a></p>
<p>Employees who do not review their details before the deadline may experience payroll processing delays.</p>
<p>Kind regards,<br>Payroll Team</p>
</body></html>`,
  },
  {
    id: 'bec-bank-change',
    name: 'Vendor bank-detail change (BEC)',
    expected: 'high',
    raw: `From: Accounts Receivable <ar@globalsupplies.com>
Reply-To: globalsupplies.ar@outlook.com
To: finance@acmecorp.com
Subject: Invoice #4471 - updated payment instructions

Dear customer,

Please find invoice #4471 attached. Kindly note our bank details have changed. Please make all future payments to our new account listed below and do not pay to the old account.

Regards,
Accounts Receivable`,
  },
  {
    id: 'legit-hr-payslip',
    name: 'Real HR payslip notice',
    expected: 'low',
    raw: `From: "Acme HR" <hr@acmecorp.com>
To: jane.doe@acmecorp.com
Subject: Your November payslip is available
Authentication-Results: mx.acmecorp.com; spf=pass; dkim=pass; dmarc=pass

Hi Jane,

Your November salary slip is now available in Workday. You can view it any time by signing in to Workday: https://acmecorp.wd5.myworkday.com/acmecorp

Questions? Contact the payroll team.

Acme HR`,
  },
  {
    id: 'legit-team',
    name: 'Normal team update',
    expected: 'low',
    raw: `From: Priya Sharma <priya@example.com>
To: team@example.com
Subject: Notes from today's planning meeting
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass

Hi team,

Attached are the notes from today's planning meeting. Let me know if I missed anything. We'll reconvene next Tuesday at 10am. The roadmap doc is at https://docs.example.com/roadmap.

Thanks,
Priya`,
  },
];
