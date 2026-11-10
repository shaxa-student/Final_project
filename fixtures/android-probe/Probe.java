package org.aegis.probe;
import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import android.util.Log;
import java.nio.ByteBuffer;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import dalvik.system.InMemoryDexClassLoader;

// Harmless lab fixture: no network connections, data collection, or persistence.
public class Probe extends Activity {
  @Override public void onCreate(Bundle saved) {
    super.onCreate(saved);
    TextView text=new TextView(this); text.setText("Aegis bounded analysis test"); setContentView(text);
    Log.i("AegisProbe", "debugger="+android.os.Debug.isDebuggerConnected());
    new Thread(() -> {
      try {
        Thread.sleep(120000);
        java.io.InputStream input=getAssets().open("payload.bin");
        java.io.ByteArrayOutputStream buffer=new java.io.ByteArrayOutputStream();
        byte[] chunk=new byte[4096];int count;
        while((count=input.read(chunk))!=-1)buffer.write(chunk,0,count);
        Cipher cipher=Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec("aegis-lab-key-12".getBytes("UTF-8"),"AES"));
        byte[] decoded=cipher.doFinal(buffer.toByteArray());
        ClassLoader loader=new InMemoryDexClassLoader(ByteBuffer.wrap(decoded),getClassLoader());
        String url=(String)loader.loadClass("org.aegis.payload.Payload").getMethod("url").invoke(null);
        // Constructing a URL exercises observation without contacting it.
        new java.net.URL(url);
        Log.i("AegisProbe", "Payload observed successfully");
      }catch(Exception e){Log.e("AegisProbe","Fixture failure",e);}
    }).start();
  }
}
