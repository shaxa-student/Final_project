import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {ReverseReview} from '../components/reverse-review';

test('reverse review labels inferences and escapes hostile code strings',()=>{
 const html=renderToStaticMarkup(<ReverseReview cite={()=>{}} review={{
  status:'completed',review_required:true,warnings:[],evidence_atoms_reviewed:2,omitted_items:0,
  interpretation:'AI hypotheses, not verified malicious behavior.',
  hypotheses:[{title:'Command execution needs context',reasoning:'<script>unsafe()</script>',
   benign_alternative:'A diagnostic feature.',verification:'Inspect the command arguments.',
   evidence_ids:['evidence'],sources:[{atom_id:'r2',evidence_id:'evidence',kind:'method',fact:{method:'run'}}]}]
 }}/>);
 assert.match(html,/Needs verification/);
 assert.match(html,/Possible legitimate use/);
 assert.match(html,/&lt;script&gt;/);
 assert.doesNotMatch(html,/<script>/);
 assert.match(html,/Open source evidence/);
});
