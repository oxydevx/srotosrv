package org.telegram.messenger;

/**
 * JNI bridge to the SRoto MTProto tunnel.
 *
 * The tunnel connects to a sroto-mtproto-server, performs a SRoto handshake
 * (pinned Ed25519 server key), sends an SMT1 CONNECT frame for the target
 * Telegram DC, then relays raw MTProto TCP bytes inside SRoto application cells.
 *
 * This is used when a proxy of type {@code ProxySettings.Type.SROTO} is selected.
 *
 * Server identity (pinning): Ed25519 public key is used by SRT-1 handshake
 * verification. X25519 public key is published for reference/diagnostics.
 */
public final class SrotoBridge {

    // Default SRoto gateway (our server). Can be overridden by proxy settings.
    public static final String DEFAULT_SERVER_HOST = "48.102.204.248";
    public static final int DEFAULT_SERVER_PORT = 7443;

    // Server identity keys (pinned). DO NOT replace with RSA keys.
    public static final String SERVER_ED25519_PUB_HEX = "da57ab66bdcb809c9522466a07d2212a6fa17e6b6e49623f58844fab536d72f5";
    public static final String SERVER_X25519_PUB_HEX  = "3a83206c87dd2cf3a02d1d0f47b06db045a0ebc99dbce074b1f02f51da3f9705";
    public static final String SERVER_FINGERPRINT_HEX  = "6d7820ed8b49aa3a034a2c2ba0214018";

    static {
        // The native implementation is compiled into the main tgnet/owpengram native lib
        // when SROTO_BRIDGE_ENABLED is defined. If not present, calls return failure.
        try {
            // no-op: library is loaded by the app's existing NativeLoader
        } catch (Throwable ignored) {
        }
    }

    private SrotoBridge() {}

    public static native long nativeConnect(String serverHost, int serverPort,
                                            String pinnedEdPubKeyHex,
                                            String dcHost, int dcPort);

    public static native int nativeSend(long handle, byte[] data, int offset, int len);

    public static native byte[] nativeRecv(long handle, int maxLen);

    public static native void nativeClose(long handle);
}
