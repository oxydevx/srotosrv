#pragma once
/**
 * SRoto MTProto bridge (JNI).
 *
 * Creates a SRoto tunnel to sroto-mtproto-server, which relays raw MTProto TCP
 * to a Telegram DC. This replaces the MTProto transport obfuscation with an
 * SRoto session (TLS camouflage + X25519/Ed25519 handshake + ChaCha20-Poly1305).
 *
 * Wire protocol inside SRoto application messages: SMT1 (see sroto-mtproto-server/README.md).
 *
 * NOTE: This is an integration skeleton. To enable in production:
 *  - bundle SRoto sources (or libsrts-core) into the Android NDK build
 *  - link against OpenSSL/BoringSSL already shipped with tgnet
 *  - call these natives from ConnectionsManager / a Java Proxy resolver
 */

#include <jni.h>
#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

// Returns a handle (jlong) or 0 on failure.
// serverHost/serverPort: sroto-mtproto-server address
// pinnedEdPubKeyHex: 64-char hex Ed25519 public key of the server (identity pin)
// dcHost/dcPort: target Telegram DC
JNIEXPORT jlong JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeConnect(
        JNIEnv* env, jclass clazz,
        jstring serverHost, jint serverPort,
        jstring pinnedEdPubKeyHex,
        jstring dcHost, jint dcPort);

JNIEXPORT jint JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeSend(
        JNIEnv* env, jclass clazz, jlong handle, jbyteArray data, jint offset, jint len);

JNIEXPORT jbyteArray JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeRecv(
        JNIEnv* env, jclass clazz, jlong handle, jint maxLen);

JNIEXPORT void JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeClose(
        JNIEnv* env, jclass clazz, jlong handle);

#ifdef __cplusplus
}
#endif
