#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
#include <stdexcept>
#include <cstring>

namespace smt::mtproto {

// Minimal TL primitives for MTProto handshake/server bootstrap.

struct TlReader {
    const uint8_t* p = nullptr;
    const uint8_t* end = nullptr;
    TlReader(const uint8_t* data, size_t len) : p(data), end(data + len) {}

    size_t remaining() const { return static_cast<size_t>(end - p); }
    void need(size_t n) const { if (remaining() < n) throw std::runtime_error("tl underflow"); }

    uint32_t read_u32() {
        need(4); uint32_t v; std::memcpy(&v, p, 4); p += 4; return v; // little-endian
    }
    int32_t read_i32() { return static_cast<int32_t>(read_u32()); }
    int64_t read_i64() { need(8); int64_t v; std::memcpy(&v, p, 8); p += 8; return v; }
    uint64_t read_u64() { need(8); uint64_t v; std::memcpy(&v, p, 8); p += 8; return v; }

    std::vector<uint8_t> read_bytes() {
        need(1);
        uint32_t len = *p++;
        uint32_t pad = 0;
        if (len < 254) {
            pad = ((4 - ((len + 1) % 4)) % 4);
        } else {
            need(3);
            len = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16);
            p += 3;
            pad = ((4 - (len % 4)) % 4);
        }
        need(len + pad);
        std::vector<uint8_t> out(p, p + len);
        p += len + pad;
        return out;
    }

    std::string read_string() {
        auto b = read_bytes();
        return std::string(reinterpret_cast<const char*>(b.data()), b.size());
    }
};

struct TlWriter {
    std::vector<uint8_t> b;
    void write_u32(uint32_t v) { uint8_t* x = reinterpret_cast<uint8_t*>(&v); b.insert(b.end(), x, x+4); }
    void write_i32(int32_t v) { write_u32(static_cast<uint32_t>(v)); }
    void write_i64(int64_t v) { uint8_t* x = reinterpret_cast<uint8_t*>(&v); b.insert(b.end(), x, x+8); }
    void write_u64(uint64_t v) { uint8_t* x = reinterpret_cast<uint8_t*>(&v); b.insert(b.end(), x, x+8); }
    void write_raw(const void* data, size_t len) {
        auto p = static_cast<const uint8_t*>(data);
        b.insert(b.end(), p, p+len);
    }
    void write_bytes(const uint8_t* data, size_t len) {
        if (len < 254) {
            b.push_back(static_cast<uint8_t>(len));
            b.insert(b.end(), data, data+len);
            size_t pad = ((4 - ((len + 1) % 4)) % 4);
            b.insert(b.end(), pad, 0);
        } else {
            b.push_back(254);
            b.push_back(static_cast<uint8_t>(len & 0xff));
            b.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
            b.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
            b.insert(b.end(), data, data+len);
            size_t pad = ((4 - (len % 4)) % 4);
            b.insert(b.end(), pad, 0);
        }
    }
    void write_bytes(const std::vector<uint8_t>& v) { write_bytes(v.data(), v.size()); }
    void write_string(const std::string& s) { write_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
};

// TL constructors used in MTProto 2.0 auth (subset)
constexpr uint32_t TL_req_pq_multi = 0xbe7e8ef1;
constexpr uint32_t TL_resPQ        = 0x05162463;
constexpr uint32_t TL_req_DH_params= 0xd712e4be;
constexpr uint32_t TL_server_DH_params_fail = 0x79cb045d;
constexpr uint32_t TL_server_DH_params_ok   = 0xd0e8075c;
constexpr uint32_t TL_set_client_DH_params  = 0xf5045f1f;
constexpr uint32_t TL_dh_gen_ok             = 0x3bcbf734;
constexpr uint32_t TL_dh_gen_retry          = 0x46dc1fb9;
constexpr uint32_t TL_dh_gen_fail           = 0xa69dae02;
constexpr uint32_t TL_p_q_inner_data_dc     = 0xa9f55f95;
constexpr uint32_t TL_p_q_inner_data_temp_dc= 0x56fddf88;
constexpr uint32_t TL_server_DH_inner_data  = 0xb5890dba;
constexpr uint32_t TL_client_DH_inner_data  = 0x6643b654;
constexpr uint32_t TL_msgs_ack              = 0x62d6b459;
constexpr uint32_t TL_rpc_result            = 0xf35c6d01;
constexpr uint32_t TL_bad_msg_notification  = 0xa7eff811;
constexpr uint32_t TL_bad_server_salt        = 0xedab447b;
constexpr uint32_t TL_new_session_created    = 0x9ec20908;
constexpr uint32_t TL_ping                  = 0x7abe77ec;
constexpr uint32_t TL_pong                  = 0x347773c5;
constexpr uint32_t TL_msg_container         = 0x73f1f8dc;
constexpr uint32_t TL_gzip_packed           = 0x3072cfa1;
constexpr uint32_t TL_bind_auth_key_inner   = 0x75a3f765;
constexpr uint32_t TL_destroy_auth_key       = 0xd1435160;
constexpr uint32_t TL_destroy_auth_key_ok    = 0xf660e1d4;

} // namespace smt::mtproto
