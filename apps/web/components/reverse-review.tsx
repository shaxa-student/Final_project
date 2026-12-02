'use client';
import {tr} from './i18n';

export type ReverseReviewData = {
 status:string;review_required:boolean;warnings:string[];interpretation:string;
 evidence_atoms_reviewed:number;omitted_items:number;
 hypotheses:{title:string;reasoning:string;review_priority?:string;evidence_boundary?:string;benign_alternative:string;verification:string;evidence_ids:string[];sources:{atom_id:string;evidence_id:string;kind:string;fact:unknown}[]}[];
};

export function ReverseReview({review,cite}:{review?:ReverseReviewData;cite:(id:string)=>void}){
 if(!review)return null;
 return <div className="reverse-review">
  <h3>{tr("AI reverse-engineering review")}</h3>
  <p className="muted">{tr("Code and runtime hypotheses ·")} {review.evidence_atoms_reviewed} {tr("evidence excerpts ·")} {review.status}</p>
  {review.hypotheses.map((h,i)=><article className="reverse-hypothesis" key={i}>
   <strong>{h.title}</strong><span className="reverse-label">{h.review_priority==='informational'?tr("Informational lead · no change to warning level"):tr("Needs verification")}</span>
   <p>{h.reasoning}</p>
   <small>{h.evidence_boundary}</small>
   <details><summary>{tr("Evidence and alternative explanation")}</summary>
    <p><strong>{tr("Possible legitimate use:")}</strong> {h.benign_alternative}</p>
    <p><strong>{tr("Verify next:")}</strong> {h.verification}</p>
    {h.evidence_ids.map(id=><button key={id} className="link" onClick={()=>cite(id)}>{tr("Open source evidence ↗")}</button>)}
    <pre className="data">{JSON.stringify(h.sources,null,2)}</pre>
   </details>
  </article>)}
  {!review.hypotheses.length&&<p>{tr("No additional supported AI hypothesis was retained. This does not establish safety.")}</p>}
  {!!review.warnings.length&&<p className="coverage-warning">{review.warnings.join(' ')}</p>}
  <small>{review.interpretation}{review.omitted_items>0?` ${review.omitted_items} candidate items were omitted by the context budget.`:''}</small>
 </div>;
}
