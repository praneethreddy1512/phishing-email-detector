import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmail } from '../src/analyzer.js';
import { parseEmail } from '../src/parser.js';
import { baseDomain, levenshtein, safeParseUrl, isLookalikeOf, impersonatedBrand } from '../src/engine/domains.js';
import { MODULE_LIMITS } from '../src/engine/config.js';
import { samples } from '../src/samples.js';
import { createApp } from '../src/app.js';

const ids = (r) => r.signals.map((s) => s.id);
const module = (r, key) => r.modules.find((m) => m.key === key);

test('every bundled sample gets its expected risk level', () => {
  for (const s of samples) {
    assert.equal(analyzeEmail({ raw: s.raw }).riskLevel.key, s.expected, s.id);
  }
});

test('parses headers, multipart parts and attachments', () => {
  const email = parseEmail({ raw: samples.find((s) => s.id === 'invoice-attachment').raw });
  assert.equal(email.from.domain, 'quickinvoice-docs.top');
  assert.equal(email.to.domain, 'example.com');
  assert.match(email.subject, /FINAL NOTICE/);
  assert.deepEqual(email.attachments.map((a) => a.filename), ['Invoice_48213.pdf.exe']);
  assert.match(email.bodyText, /wire transfer/);
});

test('decodes base64 and RFC 2047 encoded subject', () => {
  const raw = ['From: a@example.com', 'Subject: =?utf-8?B?SGVsbG8gd29ybGQ=?=', 'Content-Type: text/plain', 'Content-Transfer-Encoding: base64', '', Buffer.from('decoded body text').toString('base64')].join('\n');
  const email = parseEmail({ raw });
  assert.equal(email.subject, 'Hello world');
  assert.equal(email.bodyText, 'decoded body text');
});

test('module scores never exceed their configured limits and total ≤ 100', () => {
  for (const s of samples) {
    const r = analyzeEmail({ raw: s.raw });
    for (const m of r.modules) assert.ok(m.score <= MODULE_LIMITS[m.key], `${s.id}/${m.key}`);
    assert.ok(r.score >= 0 && r.score <= 100);
  }
});

test('findings in a module are diminished, not double-counted', () => {
  const r = analyzeEmail({ raw: samples.find((s) => s.id === 'paypal-lookalike').raw });
  const url = module(r, 'url');
  const raw = url.findings.reduce((s, f) => s + f.points, 0);
  assert.ok(raw > url.max, 'sample has more raw URL points than the cap');
  assert.equal(url.score, url.max);
  const sorted = url.findings.filter((f) => f.points > 0);
  assert.equal(sorted[0].contribution, sorted[0].points);
  assert.ok(sorted[1].contribution <= sorted[1].points / 2);
});

test('sender: look-alike brand domain, display-name address, reply-to to webmail', () => {
  const r = analyzeEmail({ from: '"support@paypal.com" <help@paypa1.com>', replyTo: 'x@gmail.com', subject: 'Hi', body: 'Hello there' });
  for (const id of ['sender-lookalike', 'sender-display-email', 'sender-reply-to-freemail']) assert.ok(ids(r).includes(id), id);
});

test('sender: cousin domain of recipient organization', () => {
  const r = analyzeEmail({ from: 'Payroll <payroll@acmecorp-hr.com>', to: 'me@acmecorp.com', subject: 'Hi', body: 'Hello' });
  assert.ok(ids(r).includes('sender-lookalike-recipient'));
});

test('url: link text mismatch, IP, obfuscated IP, shortener, @-trick, redirect', () => {
  const r = analyzeEmail({
    body: '<a href="http://evil.example.net/x">https://www.mybank.com</a> http://192.168.10.5/login https://bit.ly/abc http://3232235777/a https://www.paypal.com@evil.example.org/ https://www.google.com/url?q=https://bad.example.biz',
  });
  for (const id of ['url-text-mismatch', 'url-ip', 'url-ip-obfuscated', 'url-shortener', 'url-userinfo', 'url-redirect']) assert.ok(ids(r).includes(id), id);
});

test('url: javascript: and data: links are flagged', () => {
  const r = analyzeEmail({ body: '<a href="javascript:alert(1)">Open</a> <a href="data:text/html;base64,PGgxPg==">View</a>' });
  assert.ok(ids(r).includes('url-script-scheme'));
});

test('url: safe parsing never throws on garbage', () => {
  assert.equal(safeParseUrl('http://[::1'), null);
  assert.doesNotThrow(() => analyzeEmail({ body: 'see http://%zz%/ and https://xn--pypal-4ve.com/login' }));
});

test('authentication: SPF/DMARC failures are scored; passes are informational only', () => {
  const fail = analyzeEmail({ raw: 'From: x@example.org\nAuthentication-Results: mx; spf=fail; dkim=pass; dmarc=fail\nSubject: hi\n\nhello' });
  assert.ok(ids(fail).includes('sender-auth-dmarc-fail'));
  assert.ok(ids(fail).includes('sender-auth-spf-fail'));
  const pass = analyzeEmail({ raw: 'From: x@example.org\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\nSubject: hi\n\nhello' });
  const info = module(pass, 'sender').findings.find((f) => f.id === 'sender-auth-pass');
  assert.equal(info.points, 0);
});

test('authenticated look-alike sender is still flagged (auth ≠ trust)', () => {
  const r = analyzeEmail({ raw: samples.find((s) => s.id === 'hr-salary-slip').raw });
  assert.equal(r.riskLevel.key, 'high');
  assert.equal(r.sender.auth.dmarc, 'pass');
});

test('salary / HR topic alone is not flagged', () => {
  const r = analyzeEmail({ from: 'HR <hr@acmecorp.com>', to: 'me@acmecorp.com', subject: 'Payroll schedule for December', body: 'Salaries for December will be paid on the 23rd because of the holidays. Payslips will be in Workday as usual.' });
  assert.equal(r.riskLevel.key, 'low');
  assert.equal(r.combinations.length, 0);
});

test('official brand domains are not flagged as look-alikes', () => {
  assert.equal(impersonatedBrand('www.paypal.com'), null);
  assert.equal(impersonatedBrand('acmecorp.wd5.myworkday.com'), null);
  assert.equal(impersonatedBrand('office-supplies.com'), null);
  assert.equal(impersonatedBrand('paypa1.com').brand, 'paypal');
});

test('helpers', () => {
  assert.equal(baseDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(baseDomain('login.paypal.com'), 'paypal.com');
  assert.equal(levenshtein('paypal', 'paypa1'), 1);
  assert.equal(isLookalikeOf('acmec0rp.com', 'acmecorp.com'), 'typo');
  assert.equal(isLookalikeOf('acmecorp-hr.com', 'acmecorp.com'), 'cousin');
  assert.equal(isLookalikeOf('acmecorp.com', 'acmecorp.com'), null);
});

test('API validates input and returns explainable analysis', async () => {
  const server = createApp().listen(0);
  const { port } = server.address();
  const post = (body) => fetch(`http://localhost:${port}/api/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  try {
    assert.equal((await post({})).status, 400);
    assert.equal((await post({ body: 42 })).status, 400);

    const ok = await post({ raw: samples[0].raw });
    assert.equal(ok.status, 200);
    const json = await ok.json();
    assert.equal(json.verdict, 'phishing');
    assert.equal(json.riskLevel.key, 'high');
    assert.ok(json.score >= 75);
    assert.equal(json.modules.length, 6);
    assert.ok(json.combinations.length > 0);
    assert.ok(json.suspiciousPhrases.length > 0);

    const list = await (await fetch(`http://localhost:${port}/api/samples`)).json();
    assert.equal(list.length, samples.length);
  } finally {
    server.close();
  }
});
