import Java from 'frida-java-bridge';
// This observer is injected only into the disposable Android guest's target app.
let sent = 0, interventions = 0, captureSerial = 0;
const modes = new Map();
function event(kind, detail, bytes) {
  if (sent === 1500) { sent++; send({kind:'observation_limit',detail:{limit:1500},phase:'instrumented_accelerated'}); return; }
  if (sent++ > 1500) return;
  send({kind, detail, phase:'instrumented_accelerated'}, bytes);
}
function capture(kind, bytes, detail) {
  if (!bytes) return;
  const isDex=bytes.length>=4 && (bytes[0]&255)===100 && (bytes[1]&255)===101 && (bytes[2]&255)===120;
  const limit = kind === 'memory_dex' || isDex ? 2097152 : 16384;
  const length = Math.min(bytes.length, limit);
  const value = new Uint8Array(length);
  for(let i=0;i<length;i++) value[i]=bytes[i]&255;
  const metadata={original_length:bytes.length, truncated:bytes.length>limit, ...detail};
  if(length<=60000) event(kind, metadata, value.buffer);
  else {
    const transfer_id=++captureSerial;
    for(let offset=0;offset<length;offset+=60000) event('payload_chunk',{...metadata,transfer_id,offset,captured_length:length,payload_kind:kind},value.slice(offset,offset+60000).buffer);
  }
}
function hook(name, member, before, after) {
  try {
    const cls = Java.use(name);
    for (const method of cls[member].overloads) {
      method.implementation = function (...original) {
        const args = original.slice();
        try { if(before) before.call(this, args, method); } catch(e) { event('observer_error',{hook:name+'.'+member,error:String(e).slice(0,200)}); }
        const result = method.apply(this,args);
        try { if(after) after.call(this,args,result,method); } catch(e) { event('observer_error',{hook:name+'.'+member,error:String(e).slice(0,200)}); }
        return result;
      };
    }
    event('hook_installed',{hook:name+'.'+member});
  } catch(e) { event('hook_unavailable',{hook:name+'.'+member,error:String(e).slice(0,200)}); }
}
Java.perform(function () {
  hook('javax.crypto.Cipher','init',function(args){modes.set(this.hashCode(),Number(args[0]));});
  hook('javax.crypto.Cipher','doFinal',null,function(args,result,method){
    if(modes.get(this.hashCode())===2 && method.returnType.className==='[B') capture('decrypted_bytes',result,{algorithm:String(this.getAlgorithm())});
    else event('crypto_call',{mode:modes.get(this.hashCode()),algorithm:String(this.getAlgorithm())});
  });
  hook('dalvik.system.DexClassLoader','$init',function(args){event('dex_load',{path:String(args[0]).slice(0,2000)});});
  hook('dalvik.system.InMemoryDexClassLoader','$init',function(args, method){
    const type=method.argumentTypes[0].className;
    const buffers = type.startsWith('[') || type.endsWith('[]') ? Array.from(args[0]) : [args[0]];
    for(const original of buffers) {
      const ByteBuffer=Java.use('java.nio.ByteBuffer');
      const typed=Java.cast(original,ByteBuffer);
      const remaining=Number(typed.remaining());
      const buffer=Java.cast(typed.duplicate(),ByteBuffer);
      const length=Math.min(remaining,2097152);
      const data=Java.array('byte',Array(length).fill(0));
      buffer.get.overload('[B').call(buffer,data);
      capture('memory_dex',data,{original_length:remaining,truncated:remaining>length});
    }
  });
  hook('java.net.URL','$init',null,function(){event('url',{value:String(this.toString()).slice(0,4000)});});
  hook('java.lang.Runtime','exec',function(args){event('command_attempt',{command:String(args[0]).slice(0,1000)});});
  // System.loadLibrary derives its loader from the Java caller stack. Wrapping it
  // changes that caller and can break WebView or app JNI loading. Observe the
  // lower-level method after Android has already supplied the original loader.
  hook('java.lang.Runtime','loadLibrary0',function(args,method){
    const index=method.argumentTypes.findIndex(t=>t.className==='java.lang.String');
    if(index>=0) event('native_load',{library:String(args[index]).slice(0,500),phase:'attempt'});
  });
  hook('android.os.Debug','isDebuggerConnected',null,function(args,result){event('debugger_check',{result:!!result});});
  hook('android.os.Debug','waitingForDebugger',null,function(args,result){event('debugger_check',{result:!!result});});
  for(const [name,member] of [['java.lang.Thread','sleep'],['android.os.Handler','postDelayed'],['java.util.Timer','schedule']]) {
    hook(name,member,function(args,method){
      const index=method.argumentTypes.findIndex(t=>t.className==='long');
      if(index<0) return;
      const requested=Number(args[index]);
      if(requested>5000 && interventions<20) {
        args[index]=2000;interventions++;
        event('delay_intervention',{api:name+'.'+member,requested_ms:requested,effective_ms:2000});
      } else event('scheduled_delay',{api:name+'.'+member,requested_ms:requested});
    });
  }
  event('observer_ready',{max_events:1500,max_interventions:20,limitations:['Primary app process only','Java hooks only','Timing changes can alter behavior','No proof that all code paths executed']});
});
