'use client';

export type LearnedResult = {
  status:string; detected:boolean; raw_score:number|null; threshold?:number;
  model_version?:string; active_features?:number; feature_count?:number;
  explanations?:{feature:string;present:boolean;effect:string;log_odds_contribution:number}[];
  coverage_warnings:string[]; interpretation:string;
};

export function LearnedAssessment({result}:{result:LearnedResult}) {
  return <section className="panel padded">
    <p className="eyebrow">LEARNED CODE ANALYSIS</p>
    <h2>{result.detected?'Elevated statistical risk':result.status==='completed'?'Below the model alert threshold':'Model assessment incomplete'}</h2>
    <p>{result.interpretation}</p>
    {result.model_version&&<p className="muted">{result.model_version} · {result.active_features} recognized features</p>}
    {result.coverage_warnings.map(w=><p className="coverage-warning" key={w}>{w}</p>)}
    {result.explanations?.length?<details><summary>Why the model reached this result</summary>
      <p className="muted">These features influence a statistical prediction. Their presence or absence does not prove intent.</p>
      <ul>{result.explanations.map(e=><li key={e.feature}><code>{e.feature}</code> · {e.present?'present':'absent'} · {e.effect} the model score</li>)}</ul>
      <p className="muted">Raw model output {result.raw_score?.toFixed(4)} · alert threshold {result.threshold?.toFixed(4)}. Neither value is a malware probability.</p>
    </details>:null}
  </section>;
}
