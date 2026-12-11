const LEVEL_TEXT = {
  high: 'Strong, corroborating signs this email is phishing or fraud.',
  suspicious: 'Several warning signs. Treat as unsafe until verified.',
  review: 'Some warning signs. Verify before you act on it.',
  low: 'No strong phishing indicators found.',
};

const MODULE_HINT = {
  sender: 'Who really sent it: domain, display name, Reply-To and SPF/DKIM/DMARC.',
  url: 'Every link is parsed (never opened) and checked for disguises.',
  content: 'Requests for credentials, codes, personal data or payment changes.',
  impersonation: 'Claims to be a brand, HR, IT or an executive — compared with where it came from.',
  socialEngineering: 'Pressure tactics: urgency, deadlines, threats, secrecy, rewards.',
  attachments: 'File types that can run code or show fake login pages.',
};

const fmt = (n) => (Number.isInteger(n) ? n : n.toFixed(1));

function Gauge({ score, level }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <div className={`gauge lvl-${level}`} role="img" aria-label={`Risk score ${score} out of 100`}>
      <svg viewBox="0 0 120 120" width="120" height="120">
        <circle cx="60" cy="60" r={r} className="track" />
        <circle cx="60" cy="60" r={r} className="fill" strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)} transform="rotate(-90 60 60)" />
      </svg>
      <div className="gauge-label">
        <strong>{score}</strong>
        <span>/ 100</span>
      </div>
    </div>
  );
}

function Meter({ value, max, level }) {
  return (
    <div className="meter" aria-hidden>
      <div className={`meter-fill ${level || ''}`} style={{ width: `${max ? Math.min(100, (value / max) * 100) : 0}%` }} />
    </div>
  );
}

function FindingList({ findings }) {
  if (!findings.length) return <p className="muted small">Nothing suspicious found.</p>;
  return (
    <ul className="signals">
      {findings.map((f) => (
        <li key={f.id} className={f.severity}>
          <span className={`pill ${f.severity}`}>{f.severity === 'info' ? 'info' : f.severity}</span>
          <div className="grow">
            <p className="signal-title">{f.title}</p>
            <p className="signal-detail">{f.detail}</p>
          </div>
          {f.points > 0 && (
            <span className="pts" title={`Rule weight ${f.points} pts; counted ${fmt(f.contribution)} after diminishing returns / module cap`}>
              +{fmt(f.contribution)}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function AuthChip({ name, value }) {
  const state = !value ? 'none' : value === 'pass' ? 'pass' : /fail|permerror/.test(value) ? 'fail' : 'neutral';
  return <span className={`auth ${state}`}>{name.toUpperCase()}: {value || 'n/a'}</span>;
}

function SenderFacts({ sender }) {
  if (!sender.address && !sender.auth.spf && !sender.auth.dkim && !sender.auth.dmarc) {
    return <p className="muted small">No sender headers provided. Paste the full email source (with headers) for sender and SPF/DKIM/DMARC checks.</p>;
  }
  const claims = [
    ...sender.claims.brands.map((b) => `brand: ${b.brand}`),
    sender.claims.hr.length && 'HR / payroll',
    sender.claims.it.length && 'IT / help desk',
    sender.claims.exec.length && 'executive',
  ].filter(Boolean);
  return (
    <dl className="facts">
      {sender.address && (<><dt>From</dt><dd><code>{sender.address}</code>{sender.displayName && <span className="muted"> “{sender.displayName}”</span>}{sender.freeMail && <span className="tag">webmail</span>}</dd></>)}
      {sender.replyTo && (<><dt>Reply-To</dt><dd><code>{sender.replyTo}</code></dd></>)}
      {sender.to && (<><dt>To</dt><dd><code>{sender.to}</code></dd></>)}
      <dt>Auth</dt>
      <dd className="chips"><AuthChip name="spf" value={sender.auth.spf} /><AuthChip name="dkim" value={sender.auth.dkim} /><AuthChip name="dmarc" value={sender.auth.dmarc} /></dd>
      {claims.length > 0 && (<><dt>Claims to be</dt><dd>{claims.join(', ')}</dd></>)}
    </dl>
  );
}

function UrlTable({ urls }) {
  if (!urls.length) return null;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Real destination</th><th>Shown as</th><th className="num">Flags</th></tr></thead>
        <tbody>
          {urls.map((u) => (
            <tr key={`${u.href}|${u.text}`} className={u.risk >= 10 ? 'flagged' : ''}>
              <td>
                <code>{u.host || u.href}</code>
                {u.trusted && <span className="tag ok">known domain</span>}
                <span className="full">{u.href}</span>
              </td>
              <td>{u.text || <span className="muted">—</span>}</td>
              <td className="num">{u.findings.length || <span className="muted">0</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="hint">Links are parsed as text only and never opened.</p>
    </div>
  );
}

function ModuleCard({ mod, result }) {
  const scored = mod.findings.some((f) => f.points > 0);
  return (
    <details className="card module" open={scored || mod.key === 'sender'}>
      <summary>
        <div className="module-head">
          <h3>{mod.label}</h3>
          <span className={`score-chip ${scored ? 'hot' : ''}`}>{fmt(mod.score)} / {mod.max}</span>
        </div>
        <p className="hint">{MODULE_HINT[mod.key]}</p>
      </summary>
      {mod.key === 'sender' && <SenderFacts sender={result.sender} />}
      <FindingList findings={mod.findings} />
      {mod.key === 'url' && <UrlTable urls={result.urls} />}
      {mod.key === 'attachments' && result.email.attachments.length > 0 && (
        <ul className="attachments">{result.email.attachments.map((a) => <li key={a.filename}><code>{a.filename}</code> <span className="muted">{a.contentType}</span></li>)}</ul>
      )}
    </details>
  );
}

export default function Results({ result }) {
  const level = result.riskLevel;
  const modules = result.modules;

  return (
    <div className="results">
      <div className={`card verdict lvl-${level.key}`}>
        <Gauge score={result.score} level={level.key} />
        <div>
          <p className="eyebrow">Phishing risk</p>
          <h2>{level.label}</h2>
          <p>{LEVEL_TEXT[level.key]}</p>
          {result.floorApplied && (
            <p className="meta">Raised from {result.floorApplied.from} to {result.floorApplied.floor} by rule “{result.floorApplied.title}”.</p>
          )}
          {result.email.subject && <p className="meta"><b>Subject:</b> {result.email.subject}</p>}
        </div>
      </div>

      <div className="card">
        <h3>What to do</h3>
        <ul className="advice">{result.advice.map((a) => <li key={a}>{a}</li>)}</ul>
      </div>

      <div className="card">
        <h3>Triggered detection rules <span className="count">{result.combinations.length}</span></h3>
        {result.combinations.length === 0 ? (
          <p className="muted small">No combination of related indicators was found.</p>
        ) : (
          <ul className="combos">
            {result.combinations.map((c) => (
              <li key={c.id}>
                <div className="combo-head">
                  <p className="signal-title">{c.title}</p>
                  <span className="pts">+{c.contribution}</span>
                </div>
                <p className="signal-detail">{c.detail}</p>
                <div className="chips">
                  {c.conditions.map((x) => <span key={x} className="cond">{x}</span>)}
                  <span className="cond floor">min. score {c.floor}</span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="card">
        <h3>Score breakdown</h3>
        <table className="breakdown">
          <tbody>
            {modules.map((m) => (
              <tr key={m.key}>
                <td>{m.label}</td>
                <td className="meter-cell"><Meter value={m.score} max={m.max} level={m.score >= m.max * 0.6 ? 'hot' : ''} /></td>
                <td className="num">{fmt(m.score)} / {m.max}</td>
              </tr>
            ))}
            <tr>
              <td>Combination rules</td>
              <td className="meter-cell"><Meter value={result.breakdown.combinations} max={30} level={result.breakdown.combinations ? 'hot' : ''} /></td>
              <td className="num">+{result.breakdown.combinations}</td>
            </tr>
            <tr className="total">
              <td>Total{result.floorApplied ? ' (after rule minimum)' : ''}</td>
              <td />
              <td className="num">{result.score} / 100</td>
            </tr>
          </tbody>
        </table>
        <p className="hint">Within a module the strongest indicator counts fully and related ones are discounted, so one problem is not counted twice.</p>
      </div>

      {result.suspiciousPhrases.length > 0 && (
        <div className="card">
          <h3>Suspicious phrases <span className="count">{result.suspiciousPhrases.length}</span></h3>
          <div className="chips">
            {result.suspiciousPhrases.map((p) => <mark key={p.text} className="phrase" title={p.rule}>{p.text}</mark>)}
          </div>
        </div>
      )}

      {modules.map((m) => <ModuleCard key={m.key} mod={m} result={result} />)}
    </div>
  );
}
