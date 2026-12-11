// Minimal RFC 5322 / MIME parser: enough to pull headers, text, HTML,
// links and attachment names out of a raw email (.eml) or pasted text.

function decodeQuotedPrintable(str) {
  return str
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-F]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function decodeBase64(str) {
  try {
    return Buffer.from(str.replace(/\s+/g, ''), 'base64').toString('utf8');
  } catch {
    return str;
  }
}

// RFC 2047 encoded words: =?utf-8?B?...?= / =?utf-8?Q?...?=
function decodeEncodedWords(value) {
  return value.replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (_, _charset, enc, text) => {
    if (enc.toUpperCase() === 'B') return decodeBase64(text);
    return decodeQuotedPrintable(text.replace(/_/g, ' '));
  });
}

function splitHeadersAndBody(raw) {
  const match = raw.match(/\r?\n\r?\n/);
  if (!match) return { headerText: '', bodyText: raw };
  return {
    headerText: raw.slice(0, match.index),
    bodyText: raw.slice(match.index + match[0].length),
  };
}

function parseHeaders(headerText) {
  const headers = {};
  const unfolded = headerText.replace(/\r?\n[ \t]+/g, ' ');
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const value = decodeEncodedWords(line.slice(idx + 1).trim());
    if (headers[key]) {
      headers[key] = Array.isArray(headers[key]) ? [...headers[key], value] : [headers[key], value];
    } else {
      headers[key] = value;
    }
  }
  return headers;
}

function first(value) {
  return Array.isArray(value) ? value[0] : value;
}

function looksLikeEmail(raw) {
  const { headerText } = splitHeadersAndBody(raw);
  return /^(from|to|subject|received|return-path|message-id|date|mime-version|delivered-to):/im.test(headerText);
}

function getParam(headerValue, name) {
  if (!headerValue) return null;
  const m = headerValue.match(new RegExp(`${name}\\*?=\\s*"?([^";]+)"?`, 'i'));
  return m ? m[1].trim() : null;
}

function decodePartBody(body, encoding) {
  const enc = (encoding || '').toLowerCase();
  if (enc === 'base64') return decodeBase64(body);
  if (enc === 'quoted-printable') return decodeQuotedPrintable(body);
  return body;
}

function walkMime(headers, body, out) {
  const contentType = first(headers['content-type']) || 'text/plain';
  const disposition = first(headers['content-disposition']) || '';
  const encoding = first(headers['content-transfer-encoding']);
  const filename = getParam(disposition, 'filename') || getParam(contentType, 'name');

  if (/^multipart\//i.test(contentType)) {
    const boundary = getParam(contentType, 'boundary');
    if (!boundary) {
      out.text.push(body);
      return;
    }
    const parts = body.split(`--${boundary}`);
    for (const part of parts.slice(1)) {
      if (part.startsWith('--')) break;
      const { headerText, bodyText } = splitHeadersAndBody(part.replace(/^\r?\n/, ''));
      walkMime(parseHeaders(headerText), bodyText, out);
    }
    return;
  }

  if (filename || /attachment/i.test(disposition)) {
    out.attachments.push({ filename: filename || 'unnamed', contentType: contentType.split(';')[0].trim() });
    return;
  }

  const decoded = decodePartBody(body, encoding);
  if (/text\/html/i.test(contentType)) out.html.push(decoded);
  else out.text.push(decoded);
}

export function htmlToText(html) {
  return html
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h\d)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n\n')
    .trim();
}

// Parse "Display Name <user@domain>" into parts.
export function parseAddress(value) {
  if (!value) return null;
  const v = first(value).trim();
  const angle = v.match(/^(.*?)<\s*([^>]+)\s*>/);
  const address = (angle ? angle[2] : v.match(/[^\s<>"]+@[^\s<>"]+/)?.[0] || '').trim().toLowerCase();
  const displayName = (angle ? angle[1] : '').replace(/^["'\s]+|["'\s]+$/g, '').trim();
  const domain = address.includes('@') ? address.split('@').pop() : '';
  return { raw: v, displayName, address, domain };
}

const URL_RE = /\bhttps?:\/\/[^\s<>"')\]]+|\bwww\.[^\s<>"')\]]+/gi;

export function extractLinks(text, html) {
  const links = [];
  const seen = new Set();

  // Anchors from HTML keep both the visible text and the real target.
  const anchorRe = /<a\b[^>]*href\s*=\s*["']?([^"'\s>]+)["']?[^>]*>([\s\S]*?)<\/a>/gi;
  for (const h of html) {
    let m;
    while ((m = anchorRe.exec(h))) {
      const href = m[1].trim().replace(/&amp;/gi, '&');
      if (!/^(https?:|www\.|data:|javascript:|vbscript:)/i.test(href)) continue;
      const linkText = htmlToText(m[2]);
      const key = `${href}|${linkText}`;
      if (seen.has(key)) continue;
      seen.add(key);
      links.push({ href, text: linkText });
    }
  }

  const plain = [...text, ...html.map(htmlToText)].join('\n');
  for (const url of plain.match(URL_RE) || []) {
    const href = url.replace(/[.,;:!?]+$/, '');
    if ([...seen].some((k) => k.startsWith(`${href}|`))) continue;
    seen.add(`${href}|`);
    links.push({ href, text: '' });
  }
  return links;
}

/**
 * Parse input into a normalized email object.
 * Accepts either { raw } (full .eml / pasted source) or { from, subject, body }.
 */
export function parseEmail(input = {}) {
  let headers = {};
  const out = { text: [], html: [], attachments: [] };

  if (input.raw && looksLikeEmail(input.raw)) {
    const { headerText, bodyText } = splitHeadersAndBody(input.raw);
    headers = parseHeaders(headerText);
    walkMime(headers, bodyText, out);
  } else {
    const body = input.raw ?? input.body ?? '';
    if (/<(html|body|a|div|p|table)\b/i.test(body)) out.html.push(body);
    else out.text.push(body);
    if (input.from) headers.from = input.from;
    if (input.subject) headers.subject = input.subject;
    if (input.replyTo) headers['reply-to'] = input.replyTo;
    if (input.to) headers.to = input.to;
  }

  const bodyText = [...out.text, ...out.html.map(htmlToText)].join('\n\n').trim();

  return {
    headers,
    from: parseAddress(headers.from),
    replyTo: parseAddress(headers['reply-to']),
    returnPath: parseAddress(headers['return-path']),
    to: parseAddress(headers.to),
    subject: first(headers.subject) || '',
    bodyText,
    html: out.html,
    links: extractLinks(out.text, out.html),
    attachments: out.attachments,
  };
}
