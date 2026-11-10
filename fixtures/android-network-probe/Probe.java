package org.aegis.networkprobe;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import java.net.HttpURLConnection;
import java.net.URL;

// Harmless plumbing fixture. Only the reserved .invalid hostname is requested.
public class Probe extends Activity {
    public void onCreate(Bundle state) {
        super.onCreate(state);
        Button button = new Button(this);
        button.setText("Check synthetic response");
        button.setOnClickListener(view -> request());
        setContentView(button);
        request();
    }
    private void request() {
        new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL("http://aegis-scenario.invalid/probe").openConnection();
                connection.setConnectTimeout(2000);
                connection.setReadTimeout(2000);
                int code = connection.getResponseCode();
                android.util.Log.i("AegisFixture", "Synthetic HTTP response: " + code);
                connection.getInputStream().close();
            } catch (Exception error) {
                android.util.Log.i("AegisFixture", "Contained request unavailable: " + error.getClass().getSimpleName());
            } finally { if (connection != null) connection.disconnect(); }
        }).start();
    }
}
