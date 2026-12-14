'use client';
// Compact result view: live pipeline, the AI verdict card and attacker-facing intelligence.
// Technical evidence stays available under "Technical details" for reverse engineers.
import {useState} from 'react';
import {BrainCircuit, Check, Copy, FileSearch, Globe, KeyRound, Loader2, Radar, ScanLine, ShieldAlert, Smartphone, Sparkles, X} from 'lucide-react';
import {renderParts, tr, trContent, type ContentPart} from './i18n';

/** Plain-language explanation for ordinary users (services/ai/explain.py). */
export type Explanation = {
  headline: ContentPart[]; reasons_title?: string; reasons: ContentPart[][]; reason_ids?: string[];
  meaning?: ContentPart[]; advice: ContentPart[]; chosen_by_model?: boolean;
};

/** Headline is shown as the card title; this renders why, what it means and what to do. */
export function PlainExplanation({explanation}: {explanation: Explanation}) {
  return (
    <div className="plain-explanation">
      {!!explanation.reasons.length && <>
        <h3>{tr(explanation.reasons_title || 'Why')}</h3>
        <ul className="plain-reasons">{explanation.reasons.map((parts, i) => <li key={i}>{renderParts(parts)}</li>)}</ul>
      </>}
      {!!explanation.meaning?.length && <p className="plain-meaning">{renderParts(explanation.meaning)}</p>}
      <h3>{tr('What to do')}</h3>
      <p className="plain-advice">{renderParts(explanation.advice)}</p>
    </div>
  );
}

export type PipelineStep = {key: 'intake' | 'static' | 'dynamic' | 'ai' | 'result'; status: 'done' | 'active' | 'pending' | 'failed' | 'skipped'; done?: number; total?: number};
export type IntelServer = {type: string; value: string; host: string; observed: boolean; source: string; ai_role?: string};
export type IntelSecret = {type: string; label: string; value: string; strong: boolean; source: string; ai_role?: string};
export type Intel = {servers: IntelServer[]; secrets: IntelSecret[]; server_count: number; secret_count: number; observed_count: number; attacker_count?: number; ai_review?: {status?: string; reviewed?: number; candidates?: number; model?: string}};

const STEP_INFO: Record<PipelineStep['key'], {label: string; detail: string; icon: typeof ScanLine}> = {
  intake: {label: 'File received', detail: 'Hash and archive safety check', icon: FileSearch},
  static: {label: 'Static analysis', detail: 'Code, permissions and signatures', icon: ScanLine},
  dynamic: {label: 'Dynamic analysis', detail: 'Three isolated Android emulators', icon: Smartphone},
  ai: {label: 'AI review', detail: 'Local model reads all evidence', icon: BrainCircuit},
  result: {label: 'Result', detail: 'Verdict and report', icon: ShieldAlert},
};
const LANES = ['Normal run', 'Fake server', 'Frida monitoring'];

/** Live view of the whole check; the dynamic step shows its three parallel emulators. */
export function PipelineTracker({steps}: {steps: PipelineStep[]}) {
  return (
    <ol className="pipeline" aria-label={tr('Analysis progress')}>
      {steps.map(step => {
        const info = STEP_INFO[step.key];
        const Icon = step.status === 'active' ? Loader2 : step.status === 'done' ? Check : step.status === 'failed' ? X : info.icon;
        return (
          <li key={step.key} className={`pipeline-step ${step.status}`}>
            <span className="pipeline-icon" aria-hidden="true"><Icon size={18} /></span>
            <div className="pipeline-copy">
              <strong>{tr(info.label)}</strong>
              <span>
                {step.status === 'skipped' ? tr('Not performed') : step.status === 'failed' ? tr('Did not complete') : tr(info.detail)}
                {step.key === 'static' && step.total ? ` · ${step.done}/${step.total}` : ''}
              </span>
              {step.key === 'dynamic' && step.status === 'active' && (
                <div className="lanes" aria-label={tr('Parallel emulators')}>
                  {LANES.map((lane, i) => <span key={lane} className="lane" style={{animationDelay: `${i * 0.4}s`}}><i />{tr(lane)}</span>)}
                </div>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

/** MITRE ATT&CK (Mobile) techniques from our findings (services/analysis/attack.py). */
export type AttackTechnique = {id: string; name: string; tactics: string[]; url: string; basis: 'observed' | 'code' | 'permission'; evidence: string[]};
export type Attack = {version: string; source: string; techniques: AttackTechnique[]};
const BASIS_LABEL: Record<AttackTechnique['basis'], string> = {
  observed: 'Seen in the test run',
  code: 'Found in the code',
  permission: 'Permission requested',
};
const tactic = (name: string) => name.split('-').map(w => w[0].toUpperCase() + w.slice(1)).join(' ');

export function AttackTable({attack}: {attack?: Attack | null}) {
  if (!attack) return null;
  return (
    <section className="attack-card">
      <div className="android-summary-heading"><span className="eyebrow">MITRE ATT&amp;CK</span><strong>{tr('Mobile techniques')} · v{attack.version}</strong></div>
      {attack.techniques.length ? (
        <div className="table-wrap"><table className="attack-table">
          <thead><tr><th>ID</th><th>{tr('Technique')}</th><th>{tr('Tactic')}</th><th>{tr('Basis')}</th><th>{tr('Evidence')}</th></tr></thead>
          <tbody>{attack.techniques.map(t => (
            <tr key={t.id}>
              <td><a href={t.url} target="_blank" rel="noreferrer noopener"><code>{t.id}</code></a></td>
              <td>{t.name}</td>
              <td>{t.tactics.map(tactic).join(', ')}</td>
              <td><span className={`basis basis-${t.basis}`}>{tr(BASIS_LABEL[t.basis])}</span></td>
              <td className="attack-evidence">{t.evidence.map(trContent).join('; ')}</td>
            </tr>
          ))}</tbody>
        </table></div>
      ) : <p className="muted">{tr('No finding of this file maps to a MITRE ATT&CK technique.')}</p>}
      <p className="muted">{tr('Techniques are mapped by fixed rules from our findings, not chosen by the AI. Permission-based techniques show what the app is able to do, not what it did.')}</p>
    </section>
  );
}

/** The AI verdict, visually separate from the other cards. */
export function AiCard({title, text, basis, pending, running, model, evidence, onCite, explanation, children}: {
  title?: string; text?: string; basis?: string; pending: boolean; running: boolean; model?: string;
  evidence: string[]; onCite: (id: string) => void; explanation?: Explanation | null; children?: React.ReactNode;
}) {
  const [full, setFull] = useState(false);
  return (
    <section className={`ai-card ${pending ? 'is-thinking' : ''}`} aria-live="polite">
      <div className="ai-card-head">
        <span className="ai-orb" aria-hidden="true"><Sparkles size={20} /></span>
        <div>
          <p className="ai-eyebrow">{tr('AI CONCLUSION')}</p>
          <h2>{pending ? (running ? tr('AI review follows the analysis.') : tr('AI is studying the evidence…')) : explanation ? renderParts(explanation.headline) : title ? trContent(title) : tr('AI assessment')}</h2>
        </div>
      </div>
      {pending ? (
        <div className="ai-thinking" aria-hidden="true"><i /><i /><i /></div>
      ) : explanation ? (
        <>
          <PlainExplanation explanation={explanation} />
          <p className="ai-basis">{tr('Our AI model chose the most important facts from the checks; every sentence is based on what the checks found.')}</p>
          <details className="ai-details">
            <summary>{tr('Technical details for specialists')}</summary>
            {title && <p><strong>{trContent(title)}</strong></p>}
            {basis && <p className="muted">{trContent(basis)}{model ? ` · ${model}` : ''}</p>}
            {text && <p className="ai-text">{text}</p>}
            {!!evidence.length && (
              <div className="ai-evidence">
                {evidence.map((id, i) => <button key={id} className="chip-button" onClick={() => onCite(id)}>{tr('Evidence')} {i + 1}</button>)}
              </div>
            )}
            {children}
          </details>
        </>
      ) : (
        <>
          {text && <p className={full ? 'ai-text' : 'ai-text clamp'}>{text}</p>}
          {text && text.length > 360 && <button className="link" onClick={() => setFull(!full)}>{full ? tr('Show less') : tr('Read full assessment')}</button>}
          {!!evidence.length && (
            <div className="ai-evidence">
              {evidence.map((id, i) => <button key={id} className="chip-button" onClick={() => onCite(id)}>{tr('Evidence')} {i + 1}</button>)}
            </div>
          )}
          {basis && <p className="ai-basis">{trContent(basis)}{model ? ` · ${model}` : ''}</p>}
          {children}
        </>
      )}
    </section>
  );
}

const ROLE_LABEL: Record<string, string> = {
  data_exfiltration: 'Data theft channel',
  attacker_server: 'Attacker server',
  suspicious: 'Needs checking',
  unreviewed: 'Not reviewed',
  legitimate_service: 'Ordinary service',
  library_or_documentation: 'Library or documentation',
};
const HOT = new Set(['data_exfiltration', 'attacker_server']);

function CopyButton({value}: {value: string}) {
  const [done, setDone] = useState(false);
  return (
    <button className="icon-button" aria-label={tr('Copy')} title={tr('Copy')} onClick={async () => {
      try { await navigator.clipboard.writeText(value); setDone(true); setTimeout(() => setDone(false), 1500); } catch { /* clipboard unavailable */ }
    }}>{done ? <Check size={14} /> : <Copy size={14} />}</button>
  );
}

function IntelRow({value, role, extra}: {value: string; role: string; extra?: string}) {
  return (
    <li className={`intel-row ${HOT.has(role) ? 'hot' : ''}`}>
      <code title={value}>{value}</code>
      <span className={`role role-${role}`}>{tr(ROLE_LABEL[role] || role)}</span>
      {extra && <span className="observed">{extra}</span>}
      <CopyButton value={value} />
    </li>
  );
}

/** Servers the app talks to and secrets embedded in it, ranked by the AI's role for each. */
export function IntelCard({intel, malicious}: {intel?: Intel | null; malicious: boolean}) {
  if (!intel || (!intel.servers.length && !intel.secrets.length)) return null;
  const hot = intel.servers.filter(s => HOT.has(s.ai_role || ''));
  const hotSecrets = intel.secrets.filter(s => HOT.has(s.ai_role || '') || s.strong);
  const others = intel.servers.filter(s => !HOT.has(s.ai_role || ''));
  const otherSecrets = intel.secrets.filter(s => !hotSecrets.includes(s));
  const reviewed = intel.ai_review?.status === 'completed';
  const headline = hot.length || hotSecrets.length;
  return (
    <section className={`panel padded intel-card ${headline ? 'alert' : ''}`}>
      <div className="card-heading">
        <span className="card-icon"><Radar size={20} /></span>
        <div>
          <p className="eyebrow">{tr(malicious || headline ? 'ATTACKER INFRASTRUCTURE' : 'NETWORK ADDRESSES')}</p>
          <h2>{headline ? tr('Servers and keys used by the attacker') : tr('Addresses found in the app')}</h2>
        </div>
      </div>
      {!!(hot.length || hotSecrets.length) && (
        <ul className="intel-list">
          {hot.map(s => <IntelRow key={s.value} value={s.value} role={s.ai_role || 'unreviewed'} extra={s.observed ? tr('Contacted in sandbox') : undefined} />)}
          {hotSecrets.map(s => <IntelRow key={s.value} value={s.value} role={s.ai_role && HOT.has(s.ai_role) ? s.ai_role : 'data_exfiltration'} extra={tr(s.label)} />)}
        </ul>
      )}
      {!headline && <p className="muted">{reviewed ? tr('The AI did not mark any address as attacker infrastructure.') : tr('AI classification appears after the AI review.')}</p>}
      {!!(others.length || otherSecrets.length) && (
        <details className="intel-more">
          <summary><Globe size={14} /> {tr('Other addresses and keys')} ({others.length + otherSecrets.length})</summary>
          <ul className="intel-list">
            {others.map(s => <IntelRow key={s.value} value={s.value} role={s.ai_role || 'unreviewed'} extra={s.observed ? tr('Contacted in sandbox') : undefined} />)}
            {otherSecrets.map(s => <IntelRow key={s.value} value={s.value} role={s.ai_role || 'unreviewed'} extra={tr(s.label)} />)}
          </ul>
        </details>
      )}
      <p className="intel-note"><KeyRound size={13} /> {tr('Found in the app code or observed in the isolated sandbox. Block these addresses and report the keys; an address in the code does not prove a connection.')}</p>
    </section>
  );
}
