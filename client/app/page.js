'use client';

import { useEffect, useRef, useState } from 'react';
import Results from './components/Results';

const EMPTY_FIELDS = { from: '', replyTo: '', to: '', subject: '', body: '' };

export default function Home() {
  const [mode, setMode] = useState('raw');
  const [raw, setRaw] = useState('');
  const [fields, setFields] = useState(EMPTY_FIELDS);
  const [samples, setSamples] = useState([]);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef(null);

  useEffect(() => {
    fetch('/api/samples')
      .then((r) => (r.ok ? r.json() : []))
      .then(setSamples)
      .catch(() => setError('Cannot reach the API. Is the Express server running on port 4000?'));
  }, []);

  const canSubmit = mode === 'raw' ? raw.trim() : fields.subject.trim() || fields.body.trim();

  async function analyze(payload) {
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(json.error || `Request failed (${res.status})`);
      setResult(json);
    } catch (e) {
      setResult(null);
      setError(e.message === 'Failed to fetch' ? 'Cannot reach the API server.' : e.message);
    } finally {
      setLoading(false);
    }
  }

  function onSubmit(e) {
    e.preventDefault();
    if (!canSubmit) return;
    analyze(mode === 'raw' ? { raw } : fields);
  }

  async function loadFile(file) {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) return setError('File is larger than 2 MB.');
    const text = await file.text();
    setMode('raw');
    setRaw(text);
    analyze({ raw: text });
  }

  function loadSample(sample) {
    setMode('raw');
    setRaw(sample.raw);
    analyze({ raw: sample.raw });
  }

  function reset() {
    setRaw('');
    setFields(EMPTY_FIELDS);
    setResult(null);
    setError('');
  }

  return (
    <main className="shell">
      <header className="masthead">
        <div className="brand">
          <span className="logo" aria-hidden>
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" />
              <path d="M8.5 12l2.5 2.5 4.5-5" />
            </svg>
          </span>
          <div>
            <h1>Phishing Email Detector</h1>
            <p>Paste an email or drop an .eml file to check it for scam and phishing signs.</p>
          </div>
        </div>
      </header>

      <div className="grid">
        <section className="card input-card">
          <div className="tabs" role="tablist">
            <button type="button" role="tab" aria-selected={mode === 'raw'} className={mode === 'raw' ? 'active' : ''} onClick={() => setMode('raw')}>
              Raw email / .eml
            </button>
            <button type="button" role="tab" aria-selected={mode === 'fields'} className={mode === 'fields' ? 'active' : ''} onClick={() => setMode('fields')}>
              Enter fields
            </button>
          </div>

          <form onSubmit={onSubmit}>
            {mode === 'raw' ? (
              <div
                className={`dropzone ${dragging ? 'dragging' : ''}`}
                onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => { e.preventDefault(); setDragging(false); loadFile(e.dataTransfer.files[0]); }}
              >
                <label htmlFor="raw" className="sr-only">Raw email source</label>
                <textarea
                  id="raw"
                  value={raw}
                  onChange={(e) => setRaw(e.target.value)}
                  placeholder={'Paste the full email source here (headers included gives the best results).\n\nTip: in Gmail use "Show original", in Outlook "View message source".\n\nOr drag & drop an .eml file.'}
                  spellCheck={false}
                />
              </div>
            ) : (
              <div className="fields">
                <label>From<input value={fields.from} onChange={(e) => setFields({ ...fields, from: e.target.value })} placeholder='"PayPal" <service@example.com>' /></label>
                <label>Reply-To <span className="optional">optional</span><input value={fields.replyTo} onChange={(e) => setFields({ ...fields, replyTo: e.target.value })} placeholder="reply@example.com" /></label>
                <label>To <span className="optional">optional — your address, used to spot fake "internal" senders</span><input value={fields.to} onChange={(e) => setFields({ ...fields, to: e.target.value })} placeholder="you@yourcompany.com" /></label>
                <label>Subject<input value={fields.subject} onChange={(e) => setFields({ ...fields, subject: e.target.value })} placeholder="Your account has been suspended" /></label>
                <label>Body <span className="optional">text or HTML</span><textarea value={fields.body} onChange={(e) => setFields({ ...fields, body: e.target.value })} placeholder="Email body…" /></label>
              </div>
            )}

            <div className="actions">
              <button type="submit" className="primary" disabled={!canSubmit || loading}>
                {loading ? <span className="spinner" aria-hidden /> : null}
                {loading ? 'Analyzing…' : 'Analyze email'}
              </button>
              <button type="button" className="ghost" onClick={() => fileInput.current?.click()}>Upload .eml</button>
              <button type="button" className="ghost" onClick={reset}>Clear</button>
              <input ref={fileInput} type="file" accept=".eml,.txt,message/rfc822" hidden onChange={(e) => { loadFile(e.target.files[0]); e.target.value = ''; }} />
            </div>
          </form>

          {samples.length > 0 && (
            <div className="samples">
              <span>Try a sample:</span>
              {samples.map((s) => (
                <button key={s.id} type="button" className="chip" onClick={() => loadSample(s)}>{s.name}</button>
              ))}
            </div>
          )}

          <p className="privacy">Emails are analyzed by your local server and are not stored.</p>
        </section>

        <section className="results-col" aria-live="polite">
          {error && <div className="card error">{error}</div>}
          {result ? (
            <Results result={result} />
          ) : (
            !error && (
              <div className="card empty">
                <h2>No email analyzed yet</h2>
                <p>Results show a risk score, the specific warning signs found, every link with its real destination, and what to do next.</p>
              </div>
            )
          )}
        </section>
      </div>
    </main>
  );
}
