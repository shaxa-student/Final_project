'use client';
// Readable presentation of isolated Android VM results.
// Everything shown here is derived from the stored sandbox task; nothing is inferred or scored.
import {useQuery} from '@tanstack/react-query';
import {Activity, Bug, Clock, FileWarning, KeyRound, Link2, Lock, ShieldCheck, Timer} from 'lucide-react';
import {api, type RecordData} from './api';

type Payload = {kind?: string; size?: number; sha256?: string; url_literals?: string[]; is_dex?: boolean};
type Change = {phase: string; removed: string[]; created: string[]; changed: string[]};
type Delay = {api: string; requested_ms: number; effective_ms: number};

export type RuntimeSummary = {
  status: string;
  diagnostic: string;
  packageName: string;
  guest: string;
  seconds: number | null;
  phases: {name: string; seconds: number}[];
  instrumentation: string;
  hooks: number;
  payloads: Payload[];
  uniquePayloads: number;
  dexPayloads: number;
  urls: string[];
  delays: Delay[];
  debuggerChecks: number;
  fileChanges: Change[];
  touchedFiles: number;
  removedFiles: string[];
  createdFiles: string[];
  phasesWithChanges: number;
  httpRequests: {method: string; target: string; bytes: number; status: number}[];
  dns: string[];
  connections: number;
  containment: string[];
  warnings: string[];
  limitations: string[];
  processes: string[];
};

const list = (v: unknown) => (Array.isArray(v) ? v : []);
const rec = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? (v as RecordData) : {});
const strings = (v: unknown) => list(v).map(String);

/** Pure summary of one sandbox task, kept separate from rendering so it can be unit-tested. */
export function summarizeRuntime(task: RecordData): RuntimeSummary {
  const data = rec(task.data);
  const info = rec(data.info);
  const inst = rec(data.instrumentation);
  const events = list(inst.events).map(rec);
  const payloads = list(inst.payloads).map(p => rec(p) as Payload);
  const urls = new Set<string>();
  for (const p of payloads) for (const u of p.url_literals || []) urls.add(String(u));
  for (const e of events) if (e.kind === 'url') urls.add(String(rec(e.detail).value || ''));
  urls.delete('');
  const scenarios = rec(data.scenarios);
  const fileChanges: Change[] = [];
  for (const [phase, value] of Object.entries(scenarios)) {
    const fc = rec(rec(value).file_changes);
    if (!Object.keys(fc).length) continue;
    fileChanges.push({phase, removed: strings(fc.removed), created: strings(fc.created), changed: strings(fc.changed)});
  }
  const network = rec(data.network);
  const containment = rec(data.containment);
  const flags: string[] = [];
  if (containment.network === 'none' || containment.container_network === 'none') flags.push('No network');
  if (containment.read_only_root) flags.push('Read-only root');
  if (containment.capabilities_dropped) flags.push('Capabilities dropped');
  if (containment.fresh_userdata) flags.push('Fresh guest');
  if (containment.guest_discarded) flags.push('Guest discarded');
  return {
    status: String(task.status || 'unknown'),
    diagnostic: String(task.diagnostic || ''),
    packageName: String(data.package || 'Android package'),
    guest: String(info.guest || 'Android VM'),
    seconds: typeof info.duration_seconds === 'number' ? info.duration_seconds : null,
    phases: list(info.phases).map(rec).map(p => ({name: String(p.name || 'phase').replaceAll('_', ' '), seconds: Number(p.duration_seconds || 0)})),
    instrumentation: String(inst.status || 'not run'),
    hooks: events.filter(e => e.kind === 'hook_installed').length,
    payloads,
    uniquePayloads: new Set(payloads.map(p => p.sha256 || JSON.stringify(p))).size,
    dexPayloads: new Set(payloads.filter(p => p.is_dex).map(p => p.sha256 || JSON.stringify(p))).size,
    urls: [...urls],
    delays: list(inst.interventions).map(rec).map(i => rec(i.detail)).map(d => ({api: String(d.api || ''), requested_ms: Number(d.requested_ms || 0), effective_ms: Number(d.effective_ms || 0)})),
    debuggerChecks: events.filter(e => e.kind === 'debugger_check').length,
    fileChanges,
    // Unique fixture names, not a per-phase sum: the same files are reset and re-tested in each fresh phase.
    touchedFiles: new Set(fileChanges.flatMap(c => [...c.removed, ...c.changed])).size,
    removedFiles: [...new Set(fileChanges.flatMap(c => c.removed))],
    createdFiles: [...new Set(fileChanges.flatMap(c => c.created))],
    phasesWithChanges: fileChanges.filter(c => c.removed.length + c.created.length + c.changed.length).length,
    httpRequests: list(rec(scenarios.network_simulation).events).map(rec).map(e => ({method: String(e.method || ''), target: String(e.target || ''), bytes: Number(e.request_body_bytes || 0), status: Number(e.response_status || 0)})),
    dns: [...new Set(list(network.dns).map(r => String(rec(r).request || '')).filter(Boolean))],
    connections: list(network.connections).length,
    containment: flags,
    warnings: [...new Set([...strings(data.coverage_warnings), ...strings(inst.coverage_warnings)])],
    limitations: [...new Set([...strings(data.limitations), ...strings(inst.limitations)])],
    processes: strings(data.process_tree).map(line => line.trim().split(/\s+/).slice(-1)[0] || line),
  };
}

const secs = (ms: number) => (ms >= 1000 ? `${Math.round(ms / 1000)} s` : `${ms} ms`);
const short = (h?: string) => (h ? h.slice(0, 12) + '…' + h.slice(-6) : '—');

function Signal({icon, label, value, note, alert}: {icon: React.ReactNode; label: string; value: string | number; note: string; alert?: boolean}) {
  return (
    <div className={'runtime-signal' + (alert ? ' alert' : '')}>
      <span className="runtime-signal-icon">{icon}</span>
      <div>
        <strong>{value}</strong>
        <span>{label}</span>
        <small>{note}</small>
      </div>
    </div>
  );
}

function Signals({s}: {s: RuntimeSummary}) {
  return (
    <div className="runtime-signals">
      <Signal icon={<KeyRound size={17} />} label="Unique decrypted / loaded payloads" value={s.uniquePayloads} alert={s.dexPayloads > 0}
        note={s.payloads.length ? `${s.dexPayloads} executable DEX · ${s.payloads.length} capture events` : 'None captured'} />
      <Signal icon={<Link2 size={17} />} label="URLs recovered at runtime" value={s.urls.length} alert={s.urls.length > 0}
        note={s.urls.length ? 'Not contacted; not attributed C2' : 'None observed'} />
      <Signal icon={<FileWarning size={17} />} label="Synthetic files destroyed or modified" value={s.touchedFiles} alert={s.touchedFiles > 0}
        note={s.touchedFiles ? `${s.createdFiles.length} new files · in ${s.phasesWithChanges} of ${s.fileChanges.length} fresh phases` : 'Fixtures unchanged'} />
      <Signal icon={<Timer size={17} />} label="Long delays shortened" value={s.delays.length} alert={s.delays.length > 0}
        note={s.delays.length ? `Up to ${secs(Math.max(...s.delays.map(d => d.requested_ms)))} requested` : 'None intercepted'} />
      <Signal icon={<Bug size={17} />} label="Debugger checks" value={s.debuggerChecks} alert={s.debuggerChecks > 0}
        note={s.debuggerChecks ? 'Possible analysis awareness' : 'None observed'} />
      <Signal icon={<Activity size={17} />} label={s.httpRequests.length ? 'HTTP requests to simulated server' : 'Network attempts'} value={s.httpRequests.length || s.connections} alert={s.httpRequests.some(r => r.method === 'POST')}
        note={s.httpRequests.length ? `${s.httpRequests.filter(r => r.method === 'POST').length} POST · answered offline, never forwarded` : s.dns.length ? `${s.dns.length} DNS names, incl. Android background` : 'No DNS recorded'} />
    </div>
  );
}

export function useRuntimeTasks(id: string) {
  return useQuery({queryKey: ['remote', id, 'sandbox/tasks'], queryFn: () => api<RecordData[]>('/samples/' + id + '/sandbox/tasks'), refetchInterval: 4000});
}

/** Compact card for the Overview: the most important runtime facts at a glance. */
export function RuntimeHighlights({id, open}: {id: string; open: () => void}) {
  const q = useRuntimeTasks(id);
  const task = q.data?.[0];
  if (!task) return null;
  const s = summarizeRuntime(task);
  const running = ['queued', 'running', 'submitted'].includes(s.status);
  return (
    <section className="panel padded runtime-card" aria-label="Runtime highlights">
      <div className="runtime-card-head">
        <div className="card-heading">
          <span className="card-icon"><ShieldCheck size={20} /></span>
          <div><p className="eyebrow">ISOLATED ANDROID VM</p><h2>Runtime highlights</h2></div>
        </div>
        <span className={'badge ' + s.status}>{s.status}</span>
      </div>
      {running ? (
        <p role="status" className="runtime-running"><span className="spin-dot" /> Running in a fresh {s.guest} guest with network disabled. Results appear here automatically.</p>
      ) : s.status !== 'completed' ? (
        <p className="coverage-warning">Runtime did not complete: {s.diagnostic || 'no diagnostic recorded'}. This is missing coverage, not a clean result.</p>
      ) : (
        <>
          <p className="runtime-meta">
            <strong>{s.packageName}</strong> · {s.guest}{s.seconds !== null && <> · {s.seconds} s observed</>} · instrumentation {s.instrumentation}
          </p>
          <Signals s={s} />
          <div className="runtime-footer">
            <div className="chips">{s.containment.map(c => <span key={c} className="chip"><Lock size={11} />{c}</span>)}</div>
            <button className="link" onClick={open}>Full runtime evidence ›</button>
          </div>
          {s.warnings.length > 0 && <p className="coverage-warning">Runtime coverage limits: {s.warnings.join(' · ')}</p>}
        </>
      )}
    </section>
  );
}

/** Full, structured runtime view for the Dynamic Behavior tab. Raw data stays available. */
export function RuntimeDetails({task}: {task: RecordData}) {
  const s = summarizeRuntime(task);
  const data = rec(task.data);
  return (
    <article className="runtime-detail">
      <div className="panel-title flush">
        <div><p className="eyebrow">ANDROID VM JOB</p><h3>{String(task.remote_id || 'pending')}</h3></div>
        <span className={'badge ' + s.status}>{s.status}</span>
      </div>
      {s.diagnostic && <p role="status" className="coverage-warning">{s.diagnostic}</p>}
      {s.status === 'completed' && (
        <>
          <p className="runtime-meta"><strong>{s.packageName}</strong> · {s.guest}{s.seconds !== null && <> · {s.seconds} s observed</>}</p>
          {s.phases.length > 0 && (
            <ol className="phase-line" aria-label="Execution phases">
              {s.phases.map((p, i) => <li key={i}><Clock size={13} /><span>{p.name}</span><small>{Math.round(p.seconds)} s · fresh boot</small></li>)}
            </ol>
          )}
          <div className="chips">{s.containment.map(c => <span key={c} className="chip"><Lock size={11} />{c}</span>)}</div>
          <Signals s={s} />
          {s.warnings.map((w, i) => <p className="coverage-warning" key={i}>{w}</p>)}

          {s.payloads.length > 0 && (
            <section className="runtime-block">
              <h4>Recovered payloads</h4>
              <div className="table-wrap"><table>
                <thead><tr><th>Kind</th><th>Size</th><th>SHA-256</th><th>DEX</th><th>URL literals</th></tr></thead>
                <tbody>{s.payloads.map((p, i) => (
                  <tr key={i}><td>{String(p.kind).replaceAll('_', ' ')}</td><td>{p.size} B</td><td title={p.sha256}><code>{short(p.sha256)}</code></td><td>{p.is_dex ? 'Yes' : 'No'}</td><td>{(p.url_literals || []).join(', ') || '—'}</td></tr>
                ))}</tbody>
              </table></div>
            </section>
          )}
          {s.urls.length > 0 && (
            <section className="runtime-block">
              <h4>URLs observed at runtime</h4>
              <ul className="mono-list">{s.urls.map(u => <li key={u}><code>{u}</code></li>)}</ul>
              <p className="muted small">Constructed or decoded by the app. The guest has no internet; these were not contacted and are not attributed C2.</p>
            </section>
          )}
          {s.fileChanges.some(c => c.removed.length + c.created.length + c.changed.length) && (
            <section className="runtime-block">
              <h4>Synthetic file changes</h4>
              <div className="table-wrap"><table>
                <thead><tr><th>Phase</th><th>Removed</th><th>Created</th><th>Changed</th></tr></thead>
                <tbody>{s.fileChanges.map(c => (
                  <tr key={c.phase}><td>{c.phase.replaceAll('_', ' ')}</td><td>{c.removed.join(', ') || '—'}</td><td>{c.created.join(', ') || '—'}</td><td>{c.changed.join(', ') || '—'}</td></tr>
                ))}</tbody>
              </table></div>
            </section>
          )}
          {s.httpRequests.length > 0 && (
            <section className="runtime-block">
              <h4>Requests captured by the offline HTTP simulator</h4>
              <div className="table-wrap"><table>
                <thead><tr><th>Method</th><th>Target</th><th>Body</th><th>Synthetic reply</th></tr></thead>
                <tbody>{s.httpRequests.map((r, i) => <tr key={i}><td>{r.method}</td><td><code>{r.target}</code></td><td>{r.bytes} B</td><td>{r.status}</td></tr>)}</tbody>
              </table></div>
              <p className="muted small">Answered locally with empty JSON and never forwarded. A request shows what the app tried to contact; it does not confirm a live C2 server.</p>
            </section>
          )}
          {s.delays.length > 0 && (
            <section className="runtime-block">
              <h4>Timing interventions</h4>
              <ul className="plain-list">{s.delays.map((d, i) => <li key={i}><code>{d.api}</code> requested {secs(d.requested_ms)}, shortened to {secs(d.effective_ms)}</li>)}</ul>
            </section>
          )}
          <section className="runtime-block two-col">
            <div>
              <h4>Processes at end of run</h4>
              <ul className="mono-list">{s.processes.length ? s.processes.map((p, i) => <li key={i}><code>{p}</code></li>) : <li>No surviving app process</li>}</ul>
            </div>
            <div>
              <h4>DNS requests</h4>
              <ul className="mono-list">{s.dns.length ? s.dns.map(d => <li key={d}><code>{d}</code></li>) : <li>None</li>}</ul>
            </div>
          </section>
          <details className="runtime-block">
            <summary>Limitations of this run ({s.limitations.length})</summary>
            <ul className="plain-list">{s.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
          </details>
          <details className="runtime-block">
            <summary>Android log timeline ({list(data.events).length} events)</summary>
            <ul className="mono-list log">{list(data.events).slice(0, 300).map((e, i) => <li key={i}><code>{String(rec(e).detail || '')}</code></li>)}</ul>
          </details>
          <details className="runtime-block">
            <summary>Raw runtime record (JSON)</summary>
            <pre className="data">{JSON.stringify(data, null, 2)}</pre>
          </details>
        </>
      )}
    </article>
  );
}
