package org.telegram.messenger;

import android.util.Log;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.concurrent.atomic.AtomicLong;

public final class SrotoLogSender {
    private static final String TAG = "SrotoLogSender";
    private static final AtomicLong lastSend = new AtomicLong(0);

    private SrotoLogSender() {}

    public static void sendAsync(String reason) {
        long now = System.currentTimeMillis();
        long prev = lastSend.get();
        if (now - prev < 5000) return; // rate limit
        if (!lastSend.compareAndSet(prev, now)) return;
        new Thread(() -> sendNow(reason), "SrotoLogSender").start();
    }

    public static void sendNow(String reason) {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("reason=").append(reason).append('\n');
            sb.append("time=").append(System.currentTimeMillis()).append('\n');
            sb.append("device=").append(android.os.Build.MANUFACTURER).append(' ').append(android.os.Build.MODEL)
              .append(" sdk=").append(android.os.Build.VERSION.SDK_INT).append('\n');
            sb.append("=== logcat ===\n");
            Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-t", "800", "-v", "threadtime"});
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                int n = 0;
                while ((line = br.readLine()) != null && n < 1200) {
                    // keep relevant lines to avoid huge uploads
                    if (line.contains("Sroto") || line.contains("sroto") || line.contains("tgnet") || line.contains("ConnectionsManager") || line.contains("SRoto") || line.contains("MTProto") || line.contains("Handshake") || n < 50) {
                        sb.append(line).append('\n');
                    }
                    n++;
                }
            } catch (Throwable ignore) {}
            try { p.destroy(); } catch (Throwable ignore) {}

            byte[] data = sb.toString().getBytes("UTF-8");
            URL url = new URL("http://48.102.204.248:7444/log");
            HttpURLConnection c = (HttpURLConnection) url.openConnection();
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setDoOutput(true);
            c.setRequestMethod("POST");
            c.setRequestProperty("Content-Type", "text/plain; charset=utf-8");
            OutputStream os = c.getOutputStream();
            os.write(data);
            os.close();
            int code = c.getResponseCode();
            Log.i(TAG, "log sent code=" + code + " bytes=" + data.length);
            c.disconnect();
        } catch (Throwable t) {
            Log.e(TAG, "send failed", t);
        }
    }
}
