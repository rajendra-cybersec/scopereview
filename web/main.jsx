import React, {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';

const formats = {
  inventory: 'Asset inventory (.txt)',
  nmap: 'Nmap report (.xml)',
  nuclei: 'Nuclei findings (.jsonl)',
  headers: 'HTTP headers (.json)',
  tls: 'TLS observations (.json)',
};

async function request(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === 'string' ? body.detail : 'Request failed. Check the server and try again.');
  }
  return response.json();
}

function Dashboard() {
  const [data, setData] = useState({assets: [], services: [], findings: [], imports: []});
  const [kind, setKind] = useState('inventory');
  const [tab, setTab] = useState('Findings');
  const [severity, setSeverity] = useState('all');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function refresh() {
    setData(await request('/api/assessment'));
  }

  useEffect(() => { refresh().catch(problem => setError(problem.message)); }, []);

  async function upload(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const file = form.elements.evidence.files[0];
    if (!file) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await request('/api/import/' + kind, {
        method: 'POST', headers: {'X-Scope-Review': 'import'}, body: file
      });
      form.reset();
      await refresh();
      setNotice(result.inserted ? `Imported ${result.assets} assets and ${result.findings} findings.` : 'This evidence was already imported.');
    } catch (problem) {
      setError(problem.message);
    } finally {
      setBusy(false);
    }
  }

  const findings = data.findings.filter(item => severity === 'all' || item.severity === severity);
  return <>
    <header><div className="brand"><span aria-hidden="true">◎</span> ScopeReview</div>
      <a className="button" href="/api/report.pdf">Download PDF ↓</a></header>
    <main>
      <h1>Web security assessment</h1>
      <p className="muted">Review imported evidence and prioritize remediation.</p>
      <div className="metrics">
        {Object.entries({Assets: data.assets.length, Services: data.services.length, Findings: data.findings.length,
          'Critical / High': data.findings.filter(item => ['critical','high'].includes(item.severity)).length
        }).map(([label, count]) => <div className="metric" key={label}><span>{label}</span><strong>{count}</strong></div>)}
      </div>
      <section>
        <h2>Import evidence</h2>
        <form onSubmit={upload}>
          <label>Format<select value={kind} onChange={event => setKind(event.target.value)}>
            {Object.entries(formats).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
          </select></label>
          <label>Evidence file<input type="file" name="evidence" required /></label>
          <button disabled={busy}>{busy ? 'Importing…' : 'Import file'}</button>
        </form>
        {notice && <p role="status">{notice}</p>}{error && <p role="alert">{error}</p>}
      </section>
      <section>
        <nav aria-label="Assessment views">{['Findings', 'Assets', 'Imports'].map(name =>
          <button key={name} type="button" aria-pressed={tab === name} onClick={() => setTab(name)}>{name}</button>)}</nav>
        {tab === 'Findings' && <>
          <label className="filter">Severity<select value={severity} onChange={event => setSeverity(event.target.value)}>
            {['all','critical','high','medium','low','info','unknown'].map(value => <option key={value}>{value}</option>)}
          </select></label>
          {findings.length === 0 && <p className="muted">No findings for this view.</p>}
          {findings.map(item => <details key={JSON.stringify([item.asset,item.template,item.title])}>
            <summary><span className={'risk ' + item.severity}>{item.severity}</span> {item.title}
              <small>{item.asset} · CVSS {item.score ?? 'unscored'}</small></summary>
            <p>{item.evidence}</p><p><strong>Remediation </strong>{item.remediation}</p>
            <p className="muted">{[item.owasp,item.vector,item.template,item.source].filter(Boolean).join(' · ')}</p>
          </details>)}
        </>}
        {tab === 'Assets' && (data.assets.length ? <ul>{data.assets.map(host => <li key={host}>{host}
          {data.services.filter(service => service.asset === host).map(service =>
            <small key={service.protocol + service.port}>{service.protocol}/{service.port} · {service.name} {service.version}
              {service.addresses.length > 0 && ' · ' + service.addresses.join(', ')}</small>)}</li>)}</ul>
          : <p className="muted">No assets imported.</p>)}
        {tab === 'Imports' && (data.imports.length ? <ul>{data.imports.map((entry, index) =>
          <li key={index}>{formats[entry.kind]} · {new Date(entry.imported).toLocaleString()}</li>)}</ul>
          : <p className="muted">No imports yet.</p>)}
      </section>
    </main>
  </>;
}

createRoot(document.getElementById('root')).render(<Dashboard />);
