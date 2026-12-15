import {test} from 'node:test';
import assert from 'node:assert/strict';
import {renderToStaticMarkup} from 'react-dom/server';
import {RuntimeDetails, summarizeRuntime} from '../components/runtime';

const task = {
  id: 't1', remote_id: 'job-1', status: 'completed', diagnostic: '',
  data: {
    package: 'org.example.locker',
    info: {guest: 'Android API 28 / x86_64', duration_seconds: 164, phases: [{name: 'baseline_ui', duration_seconds: 45.1}, {name: 'instrumented', duration_seconds: 90}]},
    containment: {network: 'none', read_only_root: true, capabilities_dropped: 'ALL', fresh_userdata: true, guest_discarded: true},
    network: {dns: [{request: 'time.android.com'}, {request: 'time.android.com'}], connections: [{destination: '10.0.2.3', port: 53}]},
    process_tree: ['u0_a67  3236 1909 3786792 89336 binder_thread_read 7910410ff317 S org.example.locker'],
    scenarios: {baseline: {file_changes: {removed: ['document.txt'], created: ['document.txt.enc'], changed: []}}, instrumented: {file_changes: {removed: [], created: [], changed: []}}, network_simulation: {status: 'completed', events: [{method: 'POST', target: 'http://192.0.2.1/x', request_body_bytes: 64, response_status: 200}]}},
    instrumentation: {
      status: 'completed',
      events: [{kind: 'hook_installed'}, {kind: 'debugger_check'}, {kind: 'url', detail: {value: 'https://a.invalid/x'}}],
      payloads: [{kind: 'memory_dex', size: 764, sha256: 'd0ec0530c53b1e43c7804da170c1336b5d91ed184f8c6a06ec35e7d7f8aa8278', is_dex: true, url_literals: ['https://a.invalid/x']}],
      interventions: [{detail: {api: 'java.lang.Thread.sleep', requested_ms: 120000, effective_ms: 2000}}],
      coverage_warnings: [], limitations: ['Java hooks only'],
    },
    coverage_warnings: [], limitations: ['No internet'], events: [],
  },
};

test('runtime summary extracts observed behaviour without inventing values', () => {
  const s = summarizeRuntime(task);
  assert.equal(s.dexPayloads, 1);
  assert.equal(s.uniquePayloads, 1);
  assert.deepEqual(s.urls, ['https://a.invalid/x']);
  assert.equal(s.touchedFiles, 1);
  assert.deepEqual(s.createdFiles, ['document.txt.enc']);
  assert.equal(s.phasesWithChanges, 1);
  assert.equal(s.debuggerChecks, 1);
  assert.equal(s.hooks, 1);
  assert.deepEqual(s.dns, ['time.android.com']);
  assert.deepEqual(s.processes, ['org.example.locker']);
  assert.ok(s.containment.includes('No network'));
  assert.deepEqual(s.limitations, ['No internet', 'Java hooks only']);
});

test('runtime summary tolerates an empty or failed task', () => {
  const s = summarizeRuntime({status: 'failed', diagnostic: 'INSTALL_FAILED_NO_MATCHING_ABIS'});
  assert.equal(s.payloads.length, 0);
  assert.equal(s.touchedFiles, 0);
  const html = renderToStaticMarkup(<RuntimeDetails task={{status: 'failed', diagnostic: 'INSTALL_FAILED_NO_MATCHING_ABIS'}} />);
  assert.match(html, /INSTALL_FAILED_NO_MATCHING_ABIS/);
});

test('runtime details render file changes and do not label URLs as C2', () => {
  const html = renderToStaticMarkup(<RuntimeDetails task={task} />);
  assert.match(html, /document\.txt\.enc/);
  assert.match(html, /not attributed C2/);
  assert.match(html, /shortened to 2 s/);
  assert.match(html, /http:\/\/192\.0\.2\.1\/x/);
  assert.match(html, /never forwarded/);
});

test('process starts are specific to each VM phase and absent for legacy data',()=>{
  const info={...task.data.info,baseline_process_started:false,instrumented_process_started:true};
  const html=renderToStaticMarkup(<RuntimeDetails task={{...task,data:{...task.data,info}}}/>);
  assert.match(html,/Baseline run · Process start unconfirmed/);
  assert.match(html,/Instrumented follow-up · Process observed/);
  assert.doesNotMatch(renderToStaticMarkup(<RuntimeDetails task={task}/>),/Process start unconfirmed/);
});
