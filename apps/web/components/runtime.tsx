'use client';
import {tr, trContent} from './i18n';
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
  baselineStarted?: boolean;
  instrumentedStarted?: boolean;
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
    baselineStarted: typeof info.baseline_process_started === "boolean" ? info.baseline_process_started : undefined,
    instrumentedStarted: typeof info.instrumented_process_started === "boolean" ? info.instrumented_process_started : undefined,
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
      <Signal icon={<KeyRound size={17} />} label={tr("Decrypted or loaded payloads")} value={s.uniquePayloads} alert={s.dexPayloads > 0}
        note={s.payloads.length ? `${s.dexPayloads} DEX · ${s.payloads.length} ${tr("capture events")}` : tr("None captured")} />
      <Signal icon={<Link2 size={17} />} label={tr("URLs recovered at runtime")} value={s.urls.length} alert={s.urls.length > 0}
        note={s.urls.length ? tr("Not contacted; not attributed C2") : tr("None observed")} />
      <Signal icon={<FileWarning size={17} />} label={tr("Test files destroyed or changed")} value={s.touchedFiles} alert={s.touchedFiles > 0}
        note={s.touchedFiles ? `${s.createdFiles.length} ${tr("new files")} · ${s.phasesWithChanges}/${s.fileChanges.length} ${tr("phases")}` : tr("Test files unchanged")} />
      <Signal icon={<Timer size={17} />} label={tr("Long delays shortened")} value={s.delays.length} alert={s.delays.length > 0}
        note={s.delays.length ? `${tr("Up to")} ${secs(Math.max(...s.delays.map(d => d.requested_ms)))}` : tr("None intercepted")} />
      <Signal icon={<Bug size={17} />} label={tr("Debugger checks")} value={s.debuggerChecks} alert={s.debuggerChecks > 0}
        note={s.debuggerChecks ? tr("Possible analysis awareness") : tr("None observed")} />
      <Signal icon={<Activity size={17} />} label={s.httpRequests.length ? tr("Requests to the fake server") : tr("Network attempts")} value={s.httpRequests.length || s.connections} alert={s.httpRequests.some(r => r.method === 'POST')}
        note={s.httpRequests.length ? `${s.httpRequests.filter(r => r.method === 'POST').length} POST · ${tr("never forwarded")}` : s.dns.length ? `${s.dns.length} ${tr("DNS names")}` : tr("No DNS recorded")} />
    </div>
  );
}

export function useRuntimeTasks(id: string) {
  return useQuery({queryKey: ['remote', id, 'sandbox/tasks'], queryFn: () => api<RecordData[]>('/samples/' + id + '/sandbox/tasks'), refetchInterval: 4000});
}

function Starts({s}: {s: RuntimeSummary}) {
  if (s.baselineStarted === undefined && s.instrumentedStarted === undefined) return null;
  const label = (started: boolean) => started ? tr("Process observed") : tr("Process start unconfirmed");
  return <div className="chips">
    {s.baselineStarted !== undefined && <span className="chip">{tr("Baseline run")} · {label(s.baselineStarted)}</span>}
    {s.instrumentedStarted !== undefined && <span className="chip">{tr("Instrumented follow-up")} · {label(s.instrumentedStarted)}</span>}
  </div>;
}

/** Compact card for the Overview: the most important runtime facts at a glance. */
export function RuntimeHighlights({id, open}: {id: string; open: () => void}) {
  const q = useRuntimeTasks(id);
  const task = q.data?.[0];
  if (!task) return null;
  const s = summarizeRuntime(task);
  const running = ['queued', 'running', 'submitted'].includes(s.status);
  return (
    <section className="panel padded runtime-card" aria-label={tr("Runtime highlights")}>
      <div className="runtime-card-head">
        <div className="card-heading">
          <span className="card-icon"><ShieldCheck size={20} /></span>
          <div><p className="eyebrow">{tr("ISOLATED ANDROID VM")}</p><h2>{tr("Runtime highlights")}</h2></div>
        </div>
        <span className={'badge ' + s.status}>{tr(s.status)}</span>
      </div>
      {running ? (
        <p role="status" className="runtime-running"><span className="spin-dot" /> {tr("Running in a fresh")} {s.guest} {tr("guest with network disabled. Results appear here automatically.")}</p>
      ) : s.status !== 'completed' ? (
        <p className="coverage-warning">{tr("Runtime did not complete:")} {tr("See technical details for the diagnostic.")}{tr(". This is missing coverage, not a clean result.")}</p>
      ) : (
        <>
          <p className="runtime-meta">
            <strong>{s.packageName}</strong> · {s.guest}{s.seconds !== null && <> · {s.seconds} {tr("s observed")}</>} {tr("· instrumentation")} {tr(s.instrumentation)}
          </p>
          <Starts s={s} />
          {s.warnings.length > 0 && <div className="coverage-warning"><strong>{tr("Coverage gaps:")}</strong><ul>{s.warnings.map(w=><li key={w}>{trContent(w)}</li>)}</ul></div>}
          <Signals s={s} />
          <div className="runtime-footer">
            <div className="chips">{s.containment.map(c => <span key={c} className="chip"><Lock size={11} />{tr(c)}</span>)}</div>
            <button className="link" onClick={open}>{tr("Full runtime evidence ›")}</button>
          </div>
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
        <div><p className="eyebrow">{tr("ANDROID VM JOB")}</p><h3>{String(task.remote_id || 'pending')}</h3></div>
        <span className={'badge ' + s.status}>{tr(s.status)}</span>
      </div>
      {s.diagnostic && <p role="status" className="coverage-warning">{s.diagnostic}</p>}
      {s.status === 'completed' && (
        <>
          <p className="runtime-meta"><strong>{s.packageName}</strong> · {s.guest}{s.seconds !== null && <> · {s.seconds} {tr("s observed")}</>}</p>
          {s.phases.length > 0 && (
            <ol className="phase-line" aria-label={tr("Execution phases")}>
              {s.phases.map((p, i) => <li key={i}><Clock size={13} /><span>{p.name}</span><small>{Math.round(p.seconds)} {tr("s · fresh boot")}</small></li>)}
            </ol>
          )}
          <div className="chips">{s.containment.map(c => <span key={c} className="chip"><Lock size={11} />{tr(c)}</span>)}</div>
          <Starts s={s} />
          {s.warnings.length > 0 && <div className="coverage-warning"><strong>{tr("Coverage gaps:")}</strong><ul>{s.warnings.map(w=><li key={w}>{trContent(w)}</li>)}</ul></div>}
          <Signals s={s} />

          {s.payloads.length > 0 && (
            <section className="runtime-block">
              <h4>{tr("Recovered payloads")}</h4>
              <div className="table-wrap"><table>
                <thead><tr><th>{tr("Kind")}</th><th>{tr("Size")}</th><th>{tr("SHA-256")}</th><th>{tr("DEX")}</th><th>{tr("URL literals")}</th></tr></thead>
                <tbody>{s.payloads.map((p, i) => (
                  <tr key={i}><td>{String(p.kind).replaceAll('_', ' ')}</td><td>{p.size} {tr("B")}</td><td title={p.sha256}><code>{short(p.sha256)}</code></td><td>{p.is_dex ? tr("Yes") : tr("No")}</td><td>{(p.url_literals || []).join(', ') || '—'}</td></tr>
                ))}</tbody>
              </table></div>
            </section>
          )}
          {s.urls.length > 0 && (
            <section className="runtime-block">
              <h4>{tr("URLs observed at runtime")}</h4>
              <ul className="mono-list">{s.urls.map(u => <li key={u}><code>{u}</code></li>)}</ul>
              <p className="muted small">{tr("Constructed or decoded by the app. The guest has no internet; these were not contacted and are not attributed C2.")}</p>
            </section>
          )}
          {s.fileChanges.some(c => c.removed.length + c.created.length + c.changed.length) && (
            <section className="runtime-block">
              <h4>{tr("Synthetic file changes")}</h4>
              <div className="table-wrap"><table>
                <thead><tr><th>{tr("Phase")}</th><th>{tr("Removed")}</th><th>{tr("Created")}</th><th>{tr("Changed")}</th></tr></thead>
                <tbody>{s.fileChanges.map(c => (
                  <tr key={c.phase}><td>{c.phase.replaceAll('_', ' ')}</td><td>{c.removed.join(', ') || '—'}</td><td>{c.created.join(', ') || '—'}</td><td>{c.changed.join(', ') || '—'}</td></tr>
                ))}</tbody>
              </table></div>
            </section>
          )}
          {s.httpRequests.length > 0 && (
            <section className="runtime-block">
              <h4>{tr("Requests captured by the offline HTTP simulator")}</h4>
              <div className="table-wrap"><table>
                <thead><tr><th>{tr("Method")}</th><th>{tr("Target")}</th><th>{tr("Body")}</th><th>{tr("Synthetic reply")}</th></tr></thead>
                <tbody>{s.httpRequests.map((r, i) => <tr key={i}><td>{r.method}</td><td><code>{r.target}</code></td><td>{r.bytes} {tr("B")}</td><td>{r.status}</td></tr>)}</tbody>
              </table></div>
              <p className="muted small">{tr("Answered locally with empty JSON and never forwarded. A request shows what the app tried to contact; it does not confirm a live C2 server.")}</p>
            </section>
          )}
          {s.delays.length > 0 && (
            <section className="runtime-block">
              <h4>{tr("Timing interventions")}</h4>
              <ul className="plain-list">{s.delays.map((d, i) => <li key={i}><code>{d.api}</code> {tr("requested")} {secs(d.requested_ms)}{tr(", shortened to")} {secs(d.effective_ms)}</li>)}</ul>
            </section>
          )}
          <section className="runtime-block two-col">
            <div>
              <h4>{tr("Processes at end of run")}</h4>
              <ul className="mono-list">{s.processes.length ? s.processes.map((p, i) => <li key={i}><code>{p}</code></li>) : <li>{tr("No surviving app process")}</li>}</ul>
            </div>
            <div>
              <h4>{tr("DNS requests")}</h4>
              <ul className="mono-list">{s.dns.length ? s.dns.map(d => <li key={d}><code>{d}</code></li>) : <li>{tr("None")}</li>}</ul>
            </div>
          </section>
          <details className="runtime-block">
            <summary>{tr("Limitations of this run (")}{s.limitations.length})</summary>
            <ul className="plain-list">{s.limitations.map((l, i) => <li key={i}>{trContent(l)}</li>)}</ul>
          </details>
          <details className="runtime-block">
            <summary>{tr("Android log timeline (")}{list(data.events).length} {tr("events)")}</summary>
            <ul className="mono-list log">{list(data.events).slice(0, 300).map((e, i) => <li key={i}><code>{String(rec(e).detail || '')}</code></li>)}</ul>
          </details>
          <details className="runtime-block">
            <summary>{tr("Raw runtime record (JSON)")}</summary>
            <pre className="data">{JSON.stringify(data, null, 2)}</pre>
          </details>
        </>
      )}
    </article>
  );
}
