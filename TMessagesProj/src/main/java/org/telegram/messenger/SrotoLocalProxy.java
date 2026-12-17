package org.telegram.messenger;

import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Local SOCKS5 proxy that tunnels each CONNECT through SRoto (SrotoBridge)
 * to the configured SRoto server gateway.
 */
public final class SrotoLocalProxy {
    private static final String TAG = "SrotoLocalProxy";
    private static volatile SrotoLocalProxy instance;

    private final String srotoHost;
    private final int srotoPort;
    private final String pinnedEdPubHex;
    private volatile ServerSocket serverSocket;
    private volatile boolean running;
    private final ExecutorService pool = Executors.newCachedThreadPool();

    public static synchronized void start(String host, int port, String pinnedEdPubHex) {
        stop();
        instance = new SrotoLocalProxy(host, port, pinnedEdPubHex);
        instance.startInternal();
    }

    public static synchronized void stop() {
        SrotoLocalProxy i = instance;
        instance = null;
        if (i != null) i.stopInternal();
    }

    public static int getLocalPort() {
        SrotoLocalProxy i = instance;
        return i != null ? i.localPort : 0;
    }

    private volatile int localPort;

    private SrotoLocalProxy(String host, int port, String pinnedEdPubHex) {
        this.srotoHost = host;
        this.srotoPort = port;
        this.pinnedEdPubHex = pinnedEdPubHex;
    }

    private void startInternal() {
        try {
            serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            localPort = serverSocket.getLocalPort();
            running = true;
            pool.execute(this::acceptLoop);
            Log.i(TAG, "listening on 127.0.0.1:" + localPort + " -> sroto " + srotoHost + ":" + srotoPort);
        } catch (Throwable e) {
            Log.e(TAG, "start failed", e);
        }
    }

    private void stopInternal() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (Exception ignored) {}
        pool.shutdownNow();
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket s = serverSocket.accept();
                pool.execute(() -> handle(s));
            } catch (IOException e) {
                if (running) Log.e(TAG, "accept", e);
                break;
            }
        }
    }

    private void handle(Socket client) {
        try (Socket c = client) {
            c.setSoTimeout(30000);
            InputStream in = c.getInputStream();
            OutputStream out = c.getOutputStream();
            // SOCKS5 greeting
            int ver = in.read();
            int nmethods = in.read();
            if (ver != 5 || nmethods < 0) return;
            byte[] methods = in.readNBytes(nmethods);
            out.write(new byte[]{0x05, 0x00}); // no auth
            out.flush();
            // request
            int v2 = in.read(); int cmd = in.read(); in.read(); int atyp = in.read();
            if (v2 != 5 || cmd != 1) { out.write(new byte[]{5,7,0,1,0,0,0,0,0,0}); return; }
            String host;
            if (atyp == 1) {
                byte[] addr = in.readNBytes(4);
                host = InetAddress.getByAddress(addr).getHostAddress();
            } else if (atyp == 3) {
                int l = in.read();
                host = new String(in.readNBytes(l));
            } else if (atyp == 4) {
                byte[] addr = in.readNBytes(16);
                host = InetAddress.getByAddress(addr).getHostAddress();
            } else return;
            int portHi = in.read(); int portLo = in.read();
            int port = (portHi << 8) | portLo;

            long h;
            try {
                h = SrotoBridge.nativeConnect(srotoHost, srotoPort, pinnedEdPubHex, host, port);
            } catch (Throwable t) {
                Log.e(TAG, "nativeConnect unavailable/failed", t);
                SrotoLogSender.sendAsync("nativeConnect_exception:" + t);
                out.write(new byte[]{5,5,0,1,0,0,0,0,0,0});
                out.flush();
                return;
            }
            if (h == 0) {
                Log.e(TAG, "nativeConnect returned 0 for " + host + ":" + port);
                SrotoLogSender.sendAsync("nativeConnect_returned_0:" + host + ":" + port);
                out.write(new byte[]{5,5,0,1,0,0,0,0,0,0});
                out.flush();
                return;
            }
            // success reply
            out.write(new byte[]{5,0,0,1,0,0,0,0,0,0});
            out.flush();
            Log.i(TAG, "tunnel established target=" + host + ":" + port);
            SrotoLogSender.sendAsync("tunnel_established:" + host + ":" + port);

            // relay
            Thread t = new Thread(() -> {
                try {
                    byte[] buf = new byte[8192];
                    while (true) {
                        byte[] data = SrotoBridge.nativeRecv(h, 8192);
                        if (data == null) break;
                        out.write(data);
                        out.flush();
                    }
                } catch (Exception ignored) {}
                try { c.close(); } catch (Exception ignored) {}
            });
            t.start();
            try {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (SrotoBridge.nativeSend(h, buf, 0, n) < 0) break;
                }
            } catch (Exception ignored) {}
            try { t.join(1000); } catch (Exception ignored) {}
            SrotoBridge.nativeClose(h);
            SrotoLogSender.sendAsync("tunnel_closed:" + host + ":" + port);
        } catch (Throwable e) {
            Log.e(TAG, "handle", e);
            SrotoLogSender.sendAsync("handle_exception:" + e);
        }
    }
}
