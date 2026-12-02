import {test} from 'node:test';
import assert from 'node:assert/strict';
import {renderToStaticMarkup} from 'react-dom/server';
import {ReportOptions} from '../components/controls';

test('report options render the requested selections accessibly',()=>{
  const html=renderToStaticMarkup(<ReportOptions value={['ai','notes']} onChange={()=>{}}/>);
  assert.equal((html.match(/type="checkbox"/g)||[]).length,6);
  assert.equal((html.match(/checked=""/g)||[]).length,2);
  assert.ok(html.includes('<legend>'));
  assert.ok(html.includes('identity and coverage are always included'));
});

test('assessment distinguishes an unassessed file from zero risk', async()=>{
 const {RiskMeter}=await import('../components/briefing');
 const unknown=renderToStaticMarkup(<RiskMeter value={null} level="Not assessed"/>);
 assert.match(unknown,/Risk not assessed/);
 assert.doesNotMatch(unknown,/0%/);
 const high=renderToStaticMarkup(<RiskMeter value={85} level="High"/>);
 assert.match(high,/Heuristic risk 85 out of 100, High/);
 assert.doesNotMatch(high,/85%/);
});

test('missing connector prerequisites are visible before consent',async()=>{
 const {ConnectorSetup}=await import('../components/briefing');
 const html=renderToStaticMarkup(<ConnectorSetup title="External reputation" state={{available:false,blockers:['No API key is configured.']}}/>);
 assert.match(html,/needs setup/);
 assert.match(html,/No API key is configured/);
});

test('analysis progress exposes the actual phase and percentage',async()=>{
 const {ProgressRing}=await import('../components/briefing');
 const html=renderToStaticMarkup(<ProgressRing progress={{active:true,percent:85,phase:'AI analysis',detail:'Writing your assessment'}}/>);
 assert.match(html,/role="progressbar"/);
 assert.match(html,/aria-valuenow="85"/);
 assert.match(html,/AI analysis/);
 assert.match(html,/Writing your assessment/);
 assert.doesNotMatch(html,/Not assessed risk/);
});

test('learned assessment shows each model and the decision rule', async()=>{
 const {LearnedAssessment}=await import('../components/learned');
 const html=renderToStaticMarkup(<LearnedAssessment result={{status:'completed',detected:true,raw_score:0.62,threshold:0.522,coverage_warnings:[],interpretation:'x',decision_rule:'alert if any model alerts',models:[{model_version:'lamda-semantic-2023-v1',raw_score:0.44,threshold:0.506,detected:false,status:'completed',training_end_year:2023},{model_version:'lamda-semantic-2024-08-v1',raw_score:0.62,threshold:0.522,detected:true,status:'completed',training_end_year:2024}]}}/>);
 assert.match(html,/lamda-semantic-2024-08-v1/);
 assert.match(html,/alert if any model alerts/);
 assert.match(html,/0\.440/);
});

test('verdict codes map to plain-language titles', async()=>{
 const {verdictTitle}=await import('../components/briefing');
 assert.equal(verdictTitle('quarantine'),'Malicious — do not install');
 assert.equal(verdictTitle('review'),'Suspicious — needs review');
 assert.equal(verdictTitle('inconclusive'),'Not enough evidence');
 assert.equal(verdictTitle('no_detection'),'No threats found (not a safety guarantee)');
 assert.equal(verdictTitle(undefined),undefined);
});
