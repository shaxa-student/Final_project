'use client';
import {tr, trContent, renderParts, currentLanguage, type ContentPart} from './i18n';
import {useState,type CSSProperties} from 'react';
import {ListChecks,Download,ChevronRight,Wrench} from 'lucide-react';
import {useQuery} from '@tanstack/react-query';
import {api,type Evidence} from './api';
import {ReverseReview,type ReverseReviewData} from './reverse-review';
import {AiCard,AttackTable,IntelCard,PipelineTracker,type Attack,type Explanation,type Intel,type PipelineStep} from './overview';

type Claim={text:string;confidence:string;evidence_ids:string[];supporting_fact:string};
export type AnalysisProgress={active:boolean;percent:number;phase:string;detail:string};
/** Coverage-gap sentences are kept in the stored data but not shown in the AI summary. */
const withoutCoverage=(parts:ContentPart[])=>parts.filter(p=>!p.t.startsWith('Coverage gaps'));
export type BriefingData={pipeline?:PipelineStep[];intel?:Intel|null;attack?:Attack|null;assurance?:{title:string;decision:string;safe_to_install:boolean;recommendation:string};android?:{package:string;security_score:number;finding_count:number;findings:{title:string}[];url_count:number;indicator_count:number;dex_count:number;permission_count:number;evidence_id:string|null}|null;progress?:AnalysisProgress;detection_label?:string|null;analyzed_at?:string|null;antivirus?:{status:string|null;signature_freshness:string|null;signature_age_hours:number|null};report?:{id:string;status:string}|null;risk_score:number|null;static_score?:number|null;runtime_findings?:{score:number;findings:{id:string;title:string;points:number}[]}|null;risk_level:string;intro:string;recommendation:string;score_explanation:string;findings:{text:string;points?:number;evidence_id:string|null}[];coverage:{completed:number;total:number;gaps:{name:string;status:string;reason:string}[]};ai:{id?:string;status:string;model?:string;result?:{reverse_review?:ReverseReviewData;assessment?:{title:string;text:string;evidence_ids:string[];basis:string;parts?:ContentPart[]};claims?:Claim[];claim_parts?:Record<string,ContentPart[]>;unknowns?:string[];unknown_parts?:ContentPart[];explanation?:Explanation;next_steps?:string[];reason?:string}}};
export type ConnectorState={automatic?:boolean;available:boolean;blockers:string[];providers?:Record<string,boolean>};
export type Connectors={reputation:ConnectorState;sandbox:ConnectorState};

/** Plain-language verdicts for the stable decision codes returned by the API. */
export const VERDICT_TITLES: Record<string,string> = {
 quarantine:'Malicious — do not install',
 review:'Suspicious — needs review',
 inconclusive:'Not enough evidence',
 no_detection:'No threats found (not a safety guarantee)',
};
export function verdictTitle(decision?:string){return decision&&VERDICT_TITLES[decision]?tr(VERDICT_TITLES[decision]):undefined;}

export function RiskMeter({value,level}:{value:number|null;level:string}){
 return <div className={'risk-meter '+level.toLowerCase()} style={{'--risk-sweep':`${value===null?0:Math.max(0,Math.min(100,value))*3.6}deg`} as CSSProperties} role="img" aria-label={value===null?tr("Risk not assessed"):`Heuristic risk ${value} out of 100, ${level}`}><span className="risk-number">{value===null?'—':value}<small>{value===null?'':'/100'}</small></span><strong>{tr(level+' risk')}</strong><span>{tr("Heuristic risk score")}</span></div>;
}
export function ProgressRing({progress}:{progress:AnalysisProgress}){
 const circumference=2*Math.PI*94;
 return <div className="analysis-progress" role="progressbar" aria-label={tr("File analysis progress")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={progress.percent} aria-valuetext={`${progress.percent}% — ${tr(progress.phase)}`}>
 <svg viewBox="0 0 210 210" aria-hidden="true"><circle className="progress-track" cx="105" cy="105" r="94"/><circle className="progress-fill" cx="105" cy="105" r="94" strokeDasharray={circumference} strokeDashoffset={circumference*(1-progress.percent/100)}/></svg>
 <div className="progress-copy"><span className="progress-value">{progress.percent}<small>%</small></span><strong aria-live="polite">{tr(progress.phase)}</strong><span>{trContent(progress.detail)}</span><i className="progress-pulse" aria-hidden="true"/></div></div>;
}
export function Briefing({id,running,expanded,more,reports,runtime}:{id:string;running:boolean;expanded:boolean;more:()=>void;reports:()=>void;runtime?:React.ReactNode}){
 const q=useQuery({queryKey:['briefing',id],queryFn:()=>api<BriefingData>(`/samples/${id}/briefing`),refetchInterval:3000});
 const connectors=useQuery({queryKey:['connectors'],queryFn:()=>api<Connectors>('/settings/connectors')});
 const [citation,setCitation]=useState<string|null>(null),[error,setError]=useState('');
 const fact=useQuery({queryKey:['briefing-evidence',citation],queryFn:()=>api<Evidence>('/evidence/'+citation),enabled:!!citation});
 const b=q.data;
 if(!b)return <section className="panel padded" role="status">{(q.error && trContent(q.error.message))||<ProgressRing progress={{active:true,percent:0,phase:'Preparing analysis',detail:'Reading file status'}}/>}</section>;
 const assessment=b.ai.result?.assessment;const claims=b.ai.result?.claims||[];const pending=['queued','running','waiting_for_analysis'].includes(b.ai.status);
 return <>
 <section className={`assessment panel risk-${b.risk_level.toLowerCase()} ${b.progress?.active?'is-processing':''}`}>{b.progress?.active?<ProgressRing progress={b.progress}/>:<RiskMeter value={b.risk_score} level={b.risk_level}/>}<div className="assessment-copy"><p className="eyebrow">{tr("VERDICT")}</p><h2>{verdictTitle(b.assurance?.decision) || b.assurance?.title || (b.detection_label ? trContent(b.detection_label) : null) || (running?tr("Checking your file…"):b.risk_level==='Uncertain'?tr("Assessment has coverage gaps"):b.risk_score===null?tr("Assessment incomplete"):b.risk_score>=70?tr("High-risk signals detected"):b.risk_score>=20?tr("This file needs closer review"):tr("Few risk signals detected"))}</h2>{b.progress?.active&&b.risk_score!==null&&<p className="live-risk">{tr("Current risk signals:")} {b.risk_score}/100 · {tr(b.risk_level+" risk")}</p>}{!!b.runtime_findings?.findings.length&&<p className="score-split">{tr("Static")} {b.static_score??0}/100 + {b.runtime_findings.score} {tr("runtime-confirmed")}{(b.static_score??0)+b.runtime_findings.score>100?tr(" (capped at 100)"):''}: {b.runtime_findings.findings.map(f=>trContent(f.title)).join('; ')}.</p>}<p className="recommendation">{trContent(b.assurance?.recommendation||b.recommendation)}</p><details className="assessment-context"><summary>{tr("How to read this result")}</summary><p>{trContent(b.score_explanation)}</p></details><div className="assessment-actions">{b.report?.status==='completed'?<a className="button primary" href={`/api/v1/reports/${b.report.id}/download?format=pdf`} download><Download size={16}/>{tr("Download PDF")}</a>:<button onClick={reports}>{b.report?.status==='queued'||b.report?.status==='running'?tr("Report preparing…"):tr("Report options")}</button>}</div></div></section>
 {b.pipeline&&(b.progress?.active||b.pipeline.some(step=>step.status==='active'))&&<PipelineTracker steps={b.pipeline}/>}
 <AiCard pending={pending} running={running} model={b.ai.model} title={assessment?.title} basis={assessment?.basis} explanation={b.ai.result?.explanation}
  text={assessment?(assessment.parts?renderParts(withoutCoverage(assessment.parts)):assessment.text):claims.length?claims.map(c=>b.ai.result?.claim_parts?.[c.evidence_ids[0]]&&currentLanguage()!=='en'?renderParts(b.ai.result.claim_parts[c.evidence_ids[0]]):c.text).join(' '):b.ai.status==='completed'?tr("The model could not support additional conclusions from the available evidence."):b.ai.status==='failed'?tr("AI review failed. Try generating the summary again."):tr("No automatic summary is stored for this analysis yet.")}
  evidence={assessment?.evidence_ids||claims.map(c=>c.evidence_ids[0])} onCite={setCitation}>
  {b.ai.status==='completed'?<details className="ai-details"><summary>{tr("Reasoning & evidence")}</summary>{currentLanguage()!=='en'&&<p className="muted">{tr("AI reasoning hypotheses are generated by the local model and shown in English.")}</p>}<ReverseReview review={b.ai.result?.reverse_review} cite={setCitation}/>{!!b.ai.result?.unknowns?.length&&<p className="muted">{(b.ai.result.unknown_parts&&currentLanguage()!=='en'?renderParts(b.ai.result.unknown_parts):b.ai.result.unknowns.join(' '))}</p>}</details>:!pending&&<button onClick={async()=>{try{setError('');await api(`/samples/${id}/briefing/retry`,'POST',{});q.refetch();}catch(e){setError((e as Error).message);}}}>{tr("Generate summary")}</button>}
  {error&&<p role="alert">{trContent(error)}</p>}
 </AiCard>
 <IntelCard intel={b.intel} malicious={b.assurance?.decision==='quarantine'||b.assurance?.decision==='review'}/>
 <div className="briefing-grid"><section className="panel padded findings-card"><div className="card-heading"><span className="card-icon"><ListChecks size={20}/></span><div><p className="eyebrow">{tr("EVIDENCE")}</p><h2>{tr("Key findings")}</h2></div></div>{b.findings.length?<ul className="key-findings">{b.findings.slice(0,5).map((f,i)=><li key={i}><span>{trContent(f.text)}</span>{f.evidence_id&&<button className="link" onClick={()=>setCitation(f.evidence_id)}>{tr("Evidence ↗")}</button>}</li>)}</ul>:<p>{tr("Findings appear as analysis completes.")}</p>}</section>
 {runtime}</div>
 <section className="technical">
  <button className="technical-toggle" aria-expanded={expanded} onClick={more}><Wrench size={16}/>{expanded?tr("Hide technical details"):tr("Technical details for reverse engineers")}<ChevronRight size={15}/></button>
  {expanded&&<>
 {b.android&&<section className="android-summary"><div className="android-summary-heading"><span className="eyebrow">{tr("APPLICATION")}</span><strong>{b.android.package}</strong></div><div className="android-metrics"><span><strong>{b.android.security_score}<small>/100</small></strong>{tr("Security priority")}</span><span><strong>{b.android.finding_count}</strong>{tr("Security findings")}</span><span><strong>{b.android.url_count}</strong>{tr("URL candidates")}</span><span><strong>{b.android.dex_count}</strong>{tr("DEX files")}</span></div><details className="android-summary-details"><summary>{tr("Security findings & sources")}</summary><p>{Array.from(new Set(b.android.findings.map(f=>trContent(f.title)))).join(' · ')||tr("No configured Android security rule matched.")}</p><p className="muted">{tr("Security weaknesses are separate from malware risk. Extracted URLs are not confirmed C2.")}</p>{b.android.evidence_id&&<button className="link" onClick={()=>setCitation(b.android!.evidence_id)}>{tr("View evidence ↗")}</button>}</details></section>}
 <AttackTable attack={b.attack}/>
 <details className="coverage-details"><summary>{tr("Check coverage & engine status")} <span>{b.coverage.completed}/{b.coverage.total} {tr("local checks")}</span></summary><div className="connector-strip"><span>{tr("Signatures at scan:")} {tr(b.antivirus?.signature_freshness||"not recorded")}{b.antivirus?.signature_age_hours!=null?` (${Math.max(0,b.antivirus.signature_age_hours).toFixed(1)} ${tr("hours")})`: ''}</span><span>{tr("Local checks:")} {b.coverage.completed}/{b.coverage.total}</span><span>{tr("Reputation:")} {connectors.data?(connectors.data.reputation.available?tr("available on request"):tr("setup required")):tr("checking setup")}</span><span>{tr("Dynamic analysis:")} {connectors.data?(connectors.data.sandbox.available?(connectors.data.sandbox.automatic?tr("automatic after upload"):tr("available on request")):tr("sandbox not connected")):tr("checking setup")}</span></div></details>
 </>}
 </section>
 {citation&&<section className="panel padded evidence-drawer"><button onClick={()=>setCitation(null)}>{tr("Close evidence")}</button><h3>{tr("Supporting evidence")}</h3><code>{citation}</code><pre className="data">{(fact.error && trContent(fact.error.message))||JSON.stringify(fact.data?.fact||tr("Loading…"),null,2)}</pre></section>}
 </>;
}
export function ConnectorSetup({state,title}:{state:ConnectorState;title:string}){
 return state.available?<p className="connector-ready">{title} {tr("is connected.")}</p>:<div className="connector-blocked"><strong>{title} {tr("needs setup")}</strong><ul>{state.blockers.map(text=><li key={text}>{trContent(text)}</li>)}</ul></div>;
}
