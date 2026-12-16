/**
 * SRoto MTProto bridge (JNI) - integration skeleton.
 *
 * This file shows how the Android client connects to the sroto-mtproto-server
 * using the SRoto protocol and then tunnels raw MTProto bytes.
 *
 * Build requirements (NDK):
 *  - SRoto sources (../SRoto) compiled as part of the native target
 *  - OpenSSL/BoringSSL (Telegram's bundled copy works)
 *  - C++20
 *
 * The implementation below is written against the SRoto C++ API (same one used
 * by sroto-mtproto-server). It is guarded with SROTO_BRIDGE_ENABLED so the
 * file can be dropped into the tree without breaking builds that don't bundle
 * SRoto yet. Define SROTO_BRIDGE_ENABLED and link srts-core to activate.
 */

#include "sroto_mtproto_bridge.h"

#include <jni.h>
#include <android/log.h>
#include <string>
#include <vector>
#include <mutex>
#include <memory>
#include <cstring>

#define LOG_TAG "SrotoBridge"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#ifdef SROTO_BRIDGE_ENABLED

// SRoto headers
#include "srts/crypto/random.h"
#include "srts/crypto/x25519.h"
#include "srts/net/connection.h"
#include "srts/session/channel.h"
#include "srts/session/handshake.h"
#include "srts/transport/tls_context.h"
#include "srts/transport/tls_stream.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

using srts::Byte;
using srts::Bytes;

struct SrotoTunnel {
    int fd = -1;
    std::unique_ptr<srts::net::Connection> conn;
    std::unique_ptr<srts::session::Channel> chan;
    std::mutex mu;
    bool closed = false;
};

static std::string jstr(JNIEnv* env, jstring s) {
    if (!s) return {};
    const char* p = env->GetStringUTFChars(s, nullptr);
    if (!p) return {};
    std::string out(p);
    env->ReleaseStringUTFChars(s, p);
    return out;
}

static bool hex_to_bytes(const std::string& hex, Byte* out, size_t outlen) {
    if (hex.size() != outlen * 2) return false;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < outlen; ++i) {
        int hi = val(hex[i * 2]);
        int lo = val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<Byte>((hi << 4) | lo);
    }
    return true;
}

static int connect_tcp(const std::string& host, uint16_t port) {
    struct ::addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    struct ::addrinfo* res = nullptr;
    const std::string portstr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portstr.c_str(), &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (auto* p = res; p; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    return fd;
}

static bool send_app(srts::session::Channel& chan, srts::net::Connection& conn,
                     const Byte* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        const size_t chunk = std::min<size_t>(len - off, srts::session::Channel::max_plaintext_size);
        size_t ridx = 0;
        if (auto r = srts::crypto::random_array<8>()) ridx = static_cast<size_t>(static_cast<unsigned char>((*r)[0])) & 3u;
        auto sr = chan.send_application(Bytes(data + off, chunk), ridx);
        if (!sr) return false;
        for (size_t i = 0; i < sr->count; ++i) {
            if (!conn.write_cell(Bytes(sr->cells[i].bytes.data(), sr->cells[i].size))) return false;
        }
        off += chunk;
    }
    return true;
}

// SMT1 CONNECT frame
static std::vector<Byte> build_connect(const std::string& host, uint16_t port) {
    std::vector<Byte> out;
    out.push_back(static_cast<Byte>(0x01)); // ver
    out.push_back(static_cast<Byte>(0x01)); // CONNECT
    const size_t hlen = std::min<size_t>(host.size(), 255);
    out.push_back(static_cast<Byte>(0x02));
    out.push_back(static_cast<Byte>(hlen));
    for (size_t i = 0; i < hlen; ++i) out.push_back(static_cast<Byte>(static_cast<unsigned char>(host[i])));
    out.push_back(static_cast<Byte>((port >> 8) & 0xff));
    out.push_back(static_cast<Byte>(port & 0xff));
    return out;
}

} // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeConnect(
        JNIEnv* env, jclass,
        jstring serverHost, jint serverPort,
        jstring pinnedEdPubKeyHex,
        jstring dcHost, jint dcPort) {
    const std::string shost = jstr(env, serverHost);
    const std::string dhost = jstr(env, dcHost);
    const std::string pinHex = jstr(env, pinnedEdPubKeyHex);

    std::array<Byte, 32> pinnedEd{};
    if (!hex_to_bytes(pinHex, pinnedEd.data(), pinnedEd.size())) {
        LOGE("invalid pinned ed25519 pubkey (need 64 hex chars)");
        return 0;
    }

    int fd = connect_tcp(shost, static_cast<uint16_t>(serverPort));
    if (fd < 0) {
        LOGE("TCP connect to SRoto server failed");
        return 0;
    }

    auto ctx_res = srts::tls::TlsContext::make_client();
    if (!ctx_res) { ::close(fd); LOGE("TLS context failed"); return 0; }
    auto ctx = std::move(*ctx_res);

    auto stream = srts::tls::TlsStream::connect(fd, ctx, shost);
    if (!stream) { ::close(fd); LOGE("TLS handshake failed"); return 0; }
    auto conn_res = srts::net::Connection::tls(std::move(*stream));
    if (!conn_res) { ::close(fd); LOGE("Connection wrap failed"); return 0; }
    auto conn = std::make_unique<srts::net::Connection>(std::move(*conn_res));

    // SRT-1 handshake
    auto init = srts::session::client_init();
    if (!init) { LOGE("client_init failed"); return 0; }
    auto c1 = srts::session::client_build_c1(*init);
    if (!c1) { LOGE("build C1 failed"); return 0; }
    if (!conn->write_cell(Bytes(c1->data(), c1->size()))) { LOGE("send C1 failed"); return 0; }

    std::array<Byte, 4096> buf{};
    const auto s1 = conn->read_cell(srts::MutableBytes(buf.data(), buf.size()));
    if (!s1) { LOGE("read S1AUTH failed"); return 0; }

    const auto verify = srts::session::client_verify_s1auth(
            *init,
            std::span<const Byte, 32>(pinnedEd),
            Bytes(buf.data(), *s1));
    if (!verify) { LOGE("S1AUTH verify failed (bad pin or MITM)"); return 0; }

    // Derive keys
    auto ee = srts::crypto::x25519_shared(init->e_priv_c, init->e_pub_s);
    auto es = srts::crypto::x25519_shared(init->e_priv_c, init->x_pub_s);
    if (!ee || !es) { LOGE("DH failed"); return 0; }
    auto kr = srts::session::derive_session_keys(
            srts::Bytes(ee->data(), 32),
            srts::Bytes(es->data(), 32),
            srts::fixed_bytes<32>(init->transcript),
            srts::Bytes{});
    if (!kr) { LOGE("key derivation failed"); return 0; }

    auto ch = srts::session::Channel::create_client(*kr, init->session_id, init->e_priv_c, init->e_pub_s);
    if (!ch) { LOGE("channel create failed"); return 0; }
    auto chan = std::make_unique<srts::session::Channel>(std::move(*ch));

    // Send CONNECT to target DC
    auto connectFrame = build_connect(dhost, static_cast<uint16_t>(dcPort));
    if (!send_app(*chan, *conn, connectFrame.data(), connectFrame.size())) {
        LOGE("send CONNECT failed"); return 0;
    }

    // Read STATUS
    bool ok = false;
    for (int i = 0; i < 50 && !ok; ++i) {
        const auto rc = conn->read_cell(srts::MutableBytes(buf.data(), buf.size()));
        if (!rc) { LOGE("read STATUS failed"); return 0; }
        std::array<Byte, srts::session::Channel::recv_buffer_size> pbuf{};
        auto rr = chan->recv_cell(Bytes(buf.data(), *rc), srts::MutableBytes(pbuf.data(), pbuf.size()));
        if (!rr) { LOGE("STATUS decrypt failed"); return 0; }
        if (rr->type != srts::session::RecvType::Application) continue;
        if (rr->len >= 2 && static_cast<uint8_t>(pbuf[0]) == 0x01 && static_cast<uint8_t>(pbuf[1]) == 0x00) { ok = true; break; }
        LOGE("server rejected CONNECT (status=%u)", rr->len >= 2 ? (unsigned)pbuf[1] : 255u);
        return 0;
    }
    if (!ok) { LOGE("no STATUS"); return 0; }

    auto* t = new SrotoTunnel();
    t->fd = fd; // owned by conn/tls in reality; kept for reference
    t->conn = std::move(conn);
    t->chan = std::move(chan);
    LOGI("SRoto tunnel established to %s:%d via %s:%d", dhost.c_str(), (int)dcPort, shost.c_str(), (int)serverPort);
    return reinterpret_cast<jlong>(t);
}

extern "C" JNIEXPORT jint JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeSend(
        JNIEnv* env, jclass, jlong handle, jbyteArray data, jint offset, jint len) {
    auto* t = reinterpret_cast<SrotoTunnel*>(handle);
    if (!t || len <= 0) return -1;
    std::vector<Byte> tmp(static_cast<size_t>(len));
    env->GetByteArrayRegion(data, offset, len, reinterpret_cast<jbyte*>(tmp.data()));
    std::lock_guard<std::mutex> lock(t->mu);
    if (t->closed) return -1;
    if (!send_app(*t->chan, *t->conn, tmp.data(), tmp.size())) return -1;
    return len;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeRecv(
        JNIEnv* env, jclass, jlong handle, jint maxLen) {
    auto* t = reinterpret_cast<SrotoTunnel*>(handle);
    if (!t) return nullptr;
    std::array<Byte, 4096> cellbuf{};
    std::array<Byte, srts::session::Channel::recv_buffer_size> pbuf{};
    std::lock_guard<std::mutex> lock(t->mu);
    if (t->closed) return nullptr;
    for (;;) {
        const auto rc = t->conn->read_cell(srts::MutableBytes(cellbuf.data(), cellbuf.size()));
        if (!rc) return nullptr;
        auto rr = t->chan->recv_cell(Bytes(cellbuf.data(), *rc), srts::MutableBytes(pbuf.data(), pbuf.size()));
        if (!rr) return nullptr;
        if (rr->type == srts::session::RecvType::Close) { t->closed = true; return nullptr; }
        if (rr->type != srts::session::RecvType::Application) continue;
        const jint outLen = static_cast<jint>(std::min<size_t>(rr->len, static_cast<size_t>(maxLen > 0 ? maxLen : rr->len)));
        jbyteArray arr = env->NewByteArray(outLen);
        if (!arr) return nullptr;
        env->SetByteArrayRegion(arr, 0, outLen, reinterpret_cast<const jbyte*>(pbuf.data()));
        return arr;
    }
}

extern "C" JNIEXPORT void JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeClose(
        JNIEnv*, jclass, jlong handle) {
    auto* t = reinterpret_cast<SrotoTunnel*>(handle);
    if (!t) return;
    {
        std::lock_guard<std::mutex> lock(t->mu);
        if (!t->closed) {
            t->closed = true;
            auto sc = t->chan->send_close();
            if (sc) {
                for (size_t i = 0; i < sc->count; ++i) {
                    (void)t->conn->write_cell(Bytes(sc->cells[i].bytes.data(), sc->cells[i].size));
                }
            }
        }
    }
    delete t;
}

#else // !SROTO_BRIDGE_ENABLED

extern "C" JNIEXPORT jlong JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeConnect(
        JNIEnv*, jclass, jstring, jint, jstring, jstring, jint) {
    LOGE("SRoto bridge not enabled (compile with -DSROTO_BRIDGE_ENABLED and link srts-core)");
    return 0;
}
extern "C" JNIEXPORT jint JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeSend(JNIEnv*, jclass, jlong, jbyteArray, jint, jint) { return -1; }
extern "C" JNIEXPORT jbyteArray JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeRecv(JNIEnv*, jclass, jlong, jint) { return nullptr; }
extern "C" JNIEXPORT void JNICALL
Java_org_telegram_messenger_SrotoBridge_nativeClose(JNIEnv*, jclass, jlong) {}

#endif
