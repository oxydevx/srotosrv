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
        // auth.signUp
        case 0xaac7b717: {
            s.authorized = true;
            s.user_id = 1;
            TlWriter w;
            w.write_u32(0xcd050916); // auth.authorization
            w.write_u32(0); // flags
            // minimal user
            w.write_u32(0x020b1422); // user (flags) simplified placeholder
            return w.b;
        }
        // auth.cancelCode
        case 0xe9aa0a24: {
            return rpc_ok_bool(true);
        }
        // auth.resendCode
        case 0x3ef1a9bf: {
            TlWriter w;
            w.write_u32(0x5e002502); // auth.sentCode
            w.write_u32(0);
            w.write_string("placeholder_phone_code_hash");
            return w.b;
        }
        // account.getAccountTTL
        case 0x8fc711d: {
            TlWriter w; w.write_u32(0x2443c5ec); // accountDaysTTL
            w.write_i32(365); return w.b;
        }
        // users.getUsers
        case 0x0d91a548: {
            TlWriter w; w.write_u32(0x1cb5c415); w.write_u32(0); return w.b; // vector empty
        }
        // contacts.getContacts
        case 0x5dd69e12: {
            TlWriter w; w.write_u32(0x1cb5c415); w.write_u32(0); return w.b;
        }
        // updates.getState
        case 0xedd4882a: {
            TlWriter w;
            w.write_u32(0xa56c2a3e); // updates.state
            w.write_i32(0); w.write_i32(0); w.write_i32(0); w.write_i32(0); w.write_i32(0);
            return w.b;
        }
        // help.getNearestDc
        case 0x1fb33026: {
            TlWriter w; w.write_u32(0x8e1a1775); // nearestDc
            w.write_i32(1); w.write_i32(1); w.write_i32(1); return w.b;
        }
        // invokeWithLayer
        case 0xda9b0d0d: {
            // skip layer int and read inner query - simplified: return error prompting client
            return rpc_error(400, "INVOKE_WITH_LAYER_NOT_UNWRAPPED");
        }
        // initConnection
        case 0xc1cd5ea9: {
            return rpc_error(400, "INIT_CONNECTION_NOT_UNWRAPPED");
        }
        // ping
        case 0x7abe77ec: {
            TlWriter w; w.write_u32(0x347773c5); w.write_u64(0); w.write_i64(0); return w.b;
        }
        default:
            return rpc_error(400, "METHOD_NOT_IMPLEMENTED");
    }
}

} // namespace smt::mtproto
