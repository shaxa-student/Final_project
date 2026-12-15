import {currentLanguage, DICTIONARIES} from './i18n';

// Only display known public messages, never framework validation arrays or proxy bodies.
export class RequestError extends Error {
  constructor(public readonly status:number,message:string){super(message);}
}
export function requestError(status:number, detail:unknown):Error {
  if (typeof detail === 'string' && Object.hasOwn(DICTIONARIES.uz,detail)) return new RequestError(status,detail);
  const fallback:Record<number,string>={
    401:'Login required',403:'Access denied.',404:'Item not found.',413:'Sample exceeds size limit',
    422:'Check the submitted values and try again.',429:'Rate limit exceeded',
  };
  return new RequestError(status,fallback[status] ?? 'Request failed. Please try again.');
}

export type RecordData = Record<string, unknown>;
export type Sample = {id:string; filename:string; sha256:string; sha1:string; md5:string; size:number; mime:string; verdict:string; score:number; created_at:string; tags:string[]; human_reviewed:boolean; file_deleted_at?:string|null};
export type Stage = {id:string; name:string; status:string; diagnostic:string; tool_version:string; output:RecordData};
export type SampleDetail = Sample & {analysis:{id:string;status:string}|null;stages:Stage[]};
export type Session = {id:string;email:string;role:string;workspace_id:string;csrf:string};
export type Evidence = {id:string;kind:string;fact:RecordData;location:RecordData;source_tool:string;tool_version:string};
export type Investigation = {id:string;status:string;trace:RecordData[];result:RecordData};
let csrf='';
export function setCsrf(value:string){csrf=value;}
export async function api<T>(path:string, method='GET', body?:unknown):Promise<T>{
  const r=await fetch('/api/v1'+path,{method,credentials:'include',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body)}).catch(()=>{throw new Error('Connection failed. Please try again.');});
  if(!r.ok){const e=await r.json().catch(()=>null);throw requestError(r.status,e?.detail);}
  return r.json().catch(()=>{throw new Error('Request failed. Please try again.');});
}
export function upload(file:File,progress:(n:number)=>void,password=""):Promise<{sample:Sample;analysis_id:string;deduplicated:boolean}>{
  return new Promise((resolve,reject)=>{
    if(file.size>128*1024*1024){reject(new Error('This APK exceeds the 128 MB upload limit.'));return;}
    const x=new XMLHttpRequest();x.open('POST','/api/v1/samples/upload?language='+currentLanguage());x.withCredentials=true;
    x.setRequestHeader('Content-Type','application/octet-stream');x.setRequestHeader('X-CSRF-Token',csrf);
    x.setRequestHeader('X-Filename',file.name.replace(/[^\x20-\x7e]/g,'_'));
    if(password)x.setRequestHeader('X-Archive-Password',password);
    x.upload.onprogress=e=>{if(e.lengthComputable)progress(Math.round(e.loaded/e.total*100));};
    x.timeout=180000;
    x.onerror=()=>reject(new Error('Upload connection failed. Please try again.'));
    x.ontimeout=()=>reject(new Error('Upload timed out. Please try again.'));
    x.onabort=()=>reject(new Error('Upload cancelled.'));
    x.onload=()=>{
      let data;
      try{data=JSON.parse(x.responseText);}catch{reject(new Error(`Upload failed (HTTP ${x.status}). Please try again.`));return;}
      if(x.status<200||x.status>=300){reject(requestError(x.status,data?.detail));return;}
      if(!data?.sample?.id||!data?.analysis_id){reject(new Error('The upload response was incomplete. Check your library before retrying.'));return;}
      resolve(data);
    };x.send(file);
  });
}
