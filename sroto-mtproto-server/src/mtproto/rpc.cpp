#include "mtproto/rpc.h"
#include <cstring>

namespace smt::mtproto {

static void w32(std::vector<uint8_t>& b, uint32_t v){ uint8_t*p=reinterpret_cast<uint8_t*>(&v); b.insert(b.end(),p,p+4); }
static void w64(std::vector<uint8_t>& b, uint64_t v){ uint8_t*p=reinterpret_cast<uint8_t*>(&v); b.insert(b.end(),p,p+8); }
static void wi64(std::vector<uint8_t>& b, int64_t v){ uint8_t*p=reinterpret_cast<uint8_t*>(&v); b.insert(b.end(),p,p+8); }

std::vector<uint8_t> RpcDispatcher::rpc_error(int32_t code, const std::string& msg) {
    TlWriter w;
    w.write_u32(0xc4b9f9bb); // rpc_error
    w.write_i32(code);
    w.write_string(msg);
    return w.b;
}
std::vector<uint8_t> RpcDispatcher::rpc_ok_bool(bool v) {
    TlWriter w;
    w.write_u32(v ? 0x997275b5 : 0xbc799737); // boolTrue/boolFalse
    return w.b;
}

std::vector<uint8_t> RpcDispatcher::dispatch(uint32_t ctor, TlReader& r, SessionState& s, uint64_t /*msg_id*/) {
    (void)r;
    switch (ctor) {
        // help.getConfig
        case 0xc4f9186b: {
            TlWriter w;
            w.write_u32(0x232d5905); // config (minimal stub)
            w.write_u32(0); // flags
            w.write_i32(2); // date
            w.write_i32(0); // expires
            w.write_u32(0x997275b5); // test_mode = true
            w.write_i32(1); // this_dc
            // many fields omitted in real config; this is a placeholder stub
            return w.b;
        }
        // auth.sendCode
        case 0xa677244f: {
            // Real impl: generate code, store phone_code_hash, send SMS/telegram
            TlWriter w;
            w.write_u32(0x5e002502); // auth.sentCode (stub)
            w.write_u32(0); // flags
            w.write_string("placeholder_phone_code_hash");
            // type omitted in stub
            return w.b;
        }
        // auth.signIn
        case 0x8d52a951: {
            // Real impl: verify code, create/load user, return auth.authorization
            s.authorized = true;
            s.user_id = 1;
            TlWriter w;
            w.write_u32(0xcd050916); // auth.authorization (stub flags)
            w.write_u32(0); // flags
            // user stub would follow in full impl
            return w.b;
        }
        // auth.logOut
        case 0x3e72ba19: {
            s.authorized = false; s.user_id = 0;
            return rpc_ok_bool(true);
        }
        // ping
        case 0x7abe77ec: {
            return rpc_ok_bool(true);
        }
        default:
            return rpc_error(400, "METHOD_NOT_IMPLEMENTED");
    }
}

} // namespace smt::mtproto
