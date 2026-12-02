'use client';
import {tr} from './i18n';

export type LearnedResult = {
  status:string; detected:boolean; raw_score:number|null; threshold?:number;
  model_version?:string; active_features?:number; feature_count?:number;
  explanations?:{feature:string;present:boolean;effect:string;log_odds_contribution:number}[];
  coverage_warnings:string[]; interpretation:string;
  decision_rule?:string;
  models?:{model_version:string;raw_score:number|null;threshold:number|null;detected:boolean;status:string;training_end_year:number|null}[];
};

export function LearnedAssessment({result}:{result:LearnedResult}) {
  return <section className="panel padded">
    <p className="eyebrow">{tr("LEARNED CODE ANALYSIS")}</p>
    <h2>{result.detected?tr("Elevated statistical risk"):result.status==='completed'?tr("Below the model alert threshold"):tr("Model assessment incomplete")}</h2>
    <p>{result.interpretation}</p>
    {result.model_version&&<p className="muted">{result.model_version} · {result.active_features} {tr("recognized features")}</p>}
    {result.coverage_warnings.map(w=><p className="coverage-warning" key={w}>{w}</p>)}
    {!!result.models?.length&&<div className="table-wrap"><table><thead><tr><th>{tr("Model")}</th><th>{tr("Training data until")}</th><th>{tr("Score")}</th><th>{tr("Threshold")}</th><th>{tr("Alert")}</th></tr></thead><tbody>{result.models.map(m=><tr key={m.model_version}><td><code>{m.model_version}</code></td><td>{m.training_end_year??'—'}</td><td>{m.raw_score==null?'—':m.raw_score.toFixed(3)}</td><td>{m.threshold==null?'—':m.threshold.toFixed(3)}</td><td>{m.status==='completed'||m.status==='limited'?(m.detected?tr("Yes"):tr("No")):'unavailable'}</td></tr>)}</tbody></table><p className="muted small">{tr("Decision rule:")} {result.decision_rule}{tr(". Each model alone is a statistical signal, not proof of malware.")}</p></div>}
    {result.explanations?.length?<details><summary>{tr("Why the model reached this result")}</summary>
      <p className="muted">{tr("These features influence a statistical prediction. Their presence or absence does not prove intent.")}</p>
      <ul>{result.explanations.map(e=><li key={e.feature}><code>{e.feature}</code> · {e.present?'present':'absent'} · {e.effect} {tr("the model score")}</li>)}</ul>
      <p className="muted">{tr("Raw model output")} {result.raw_score?.toFixed(4)} {tr("· alert threshold")} {result.threshold?.toFixed(4)}{tr(". Neither value is a malware probability.")}</p>
    </details>:null}
  </section>;
}
