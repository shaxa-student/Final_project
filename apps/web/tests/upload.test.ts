import {test} from 'node:test';
import assert from 'node:assert/strict';
import {upload} from '../components/api';

class FakeXHR {
 static latest:FakeXHR;
 status=500; responseText='Bad Gateway'; timeout=0; withCredentials=false;
 upload:{onprogress?:unknown}={};onload?:()=>void;onerror?:()=>void;ontimeout?:()=>void;onabort?:()=>void;
 constructor(){FakeXHR.latest=this;}
 open(){} setRequestHeader(){} send(){}
}
test('upload errors settle the promise even when the proxy returns plain text',async()=>{
 const previous=globalThis.XMLHttpRequest;
 globalThis.XMLHttpRequest=FakeXHR as unknown as typeof XMLHttpRequest;
 try{
  const pending=upload(new File(['apk'],'test.apk'),()=>{});
  FakeXHR.latest.onload?.();
  await assert.rejects(pending,/HTTP 500/);
  const timed=upload(new File(['apk'],'test.apk'),()=>{});
  FakeXHR.latest.ontimeout?.();
  await assert.rejects(timed,/timed out/);
  const malformed=upload(new File(['apk'],'test.apk'),()=>{});
  FakeXHR.latest.status=200;FakeXHR.latest.responseText='{}';FakeXHR.latest.onload?.();
  await assert.rejects(malformed,/incomplete/);
 }finally{globalThis.XMLHttpRequest=previous;}
});
