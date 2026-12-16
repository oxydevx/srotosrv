#include "mtproto/rpc.h"
#include <cstring>
#include <cstdio>
#include <unordered_map>
#include <mutex>
#include <ctime>

namespace smt::mtproto {

struct UserRecord { int64_t id; std::string phone; std::string first="User"; std::string last=""; };
static std::mutex g_mu;
static std::unordered_map<std::string, std::string> g_codes; // phone -> code
static std::unordered_map<std::string, UserRecord> g_users_by_phone;
static std::unordered_map<int64_t, UserRecord> g_users_by_id;
static int64_t g_next_user_id = 1000;

static std::string normalize_phone(const std::string& p){
    std::string r; for(char c: p){ if(c>='0'&&c<='9') r+=c; else if(c=='+' && r.empty()){} }
    return r;
}
static std::string code_for_phone(const std::string& phone){
    // rule: +5037321 -> 11111 ; others default 11111 too for our own server
    (void)phone;
    return "11111";
}

static void w32(std::vector<uint8_t>& b, uint32_t v){ auto*p=(uint8_t*)&v; b.insert(b.end(),p,p+4); }
static void w64(std::vector<uint8_t>& b, uint64_t v){ auto*p=(uint8_t*)&v; b.insert(b.end(),p,p+8); }
static void wi32(std::vector<uint8_t>& b, int32_t v){ auto*p=(uint8_t*)&v; b.insert(b.end(),p,p+4); }
static void wi64(std::vector<uint8_t>& b, int64_t v){ auto*p=(uint8_t*)&v; b.insert(b.end(),p,p+8); }
static void wstr(std::vector<uint8_t>& b, const std::string& s){ TlWriter w; w.write_string(s); b.insert(b.end(), w.b.begin(), w.b.end()); }

static void write_user(std::vector<uint8_t>& b, const UserRecord& u){
    // user#83314fca flags:# self:flags.10?true contact:flags.11?true mutual_contact:flags.12?true ... id:long ... access_hash:long first_name:flags.1?string last_name:flags.2?string phone:flags.4?string ...
    // We'll emit a minimal modern-ish user. flags set: self(10), contact(11), first_name(1), phone(4)
    uint32_t flags = (1<<10) | (1<<11) | (1<<1) | (1<<4);
    w32(b, 0x83314fca); // user
    w32(b, flags);
    wi64(b, u.id);
    // access_hash present? not in this constructor form the same way across layers; safer to include when expected
    // In layer 158+ user has access_hash:flags.0?long
    // Our flags don't set 0, so no access_hash.
    wstr(b, u.first);
    // last_name flag2 not set
    // phone flag4 set
    wstr(b, u.phone);
    // status? flag20 not set etc.
}

std::vector<uint8_t> RpcDispatcher::rpc_error(int32_t code, const std::string& msg) {
    TlWriter w;
    w.write_u32(0xc4b9f9bb); // rpc_error
    w.write_i32(code);
    w.write_string(msg);
    return w.b;
}
std::vector<uint8_t> RpcDispatcher::rpc_ok_bool(bool v) {
    TlWriter w;
    w.write_u32(v ? 0x997275b5 : 0xbc799737);
    return w.b;
}

std::vector<uint8_t> RpcDispatcher::dispatch(uint32_t ctor, TlReader& r, SessionState& s, uint64_t /*msg_id*/) {
    switch (ctor) {
        case 0xc4f9186b: { // help.getConfig
            TlWriter w;
            w.write_u32(0xcc1a241e); // config (simplified modern-ish placeholder)
            w.write_u32(0); // flags
            wi32(w.b, (int32_t)time(nullptr)); // date
            wi32(w.b, 0); // expires
            w.write_u32(0xbc799737); // test_mode false
            wi32(w.b, 1); // this_dc
            w.write_u32(0x1cb5c415); wi32(w.b, 0); // dc_options vector empty
            wstr(w.b, "sroto"); // dc_txt_domain_name
            wi32(w.b, 1); // chat_size_max
            wi32(w.b, 1); // megagroup_size_max
            wi32(w.b, 1); // forwarded_count_max
            wi32(w.b, 1); // online_update_period_ms
            wi32(w.b, 0); // offline_blur_timeout_ms
            wi32(w.b, 0); // offline_idle_timeout_ms
            wi32(w.b, 1); // online_cloud_timeout_ms
            wi32(w.b, 1); // notify_cloud_delay_ms
            wi32(w.b, 1); // notify_default_delay_ms
            wi32(w.b, 1); // push_chat_period_ms
            wi32(w.b, 1); // push_chat_limit
            wi32(w.b, 1); // edit_time_limit
            wi32(w.b, 1); // revoke_time_limit
            wi32(w.b, 1); // revoke_pm_time_limit
            wi32(w.b, 1); // rating_e_decay
            wi32(w.b, 0); // stickers_recent_limit
            wi32(w.b, 0); // channels_read_media_period
            // optional fields omitted - many clients tolerate; if not, this needs full layer match
            return w.b;
        }
        case 0xa677244f: { // auth.sendCode
            try {
                std::string phone = r.read_string();
                r.read_i32(); // api_id
                r.read_string(); // api_hash
                (void)r;
                std::string np = normalize_phone(phone);
                std::string code = code_for_phone(np);
                {
                    std::lock_guard<std::mutex> lk(g_mu);
                    g_codes[np] = code;
                }
                std::fprintf(stderr, "[api] sendCode phone=%s code=%s\n", np.c_str(), code.c_str());
                TlWriter w;
                w.write_u32(0x5e002502); // auth.sentCode
                w.write_u32(0); // flags
                // type: auth.sentCodeTypeSms#c000bba2 length:int
                w.write_u32(0xc000bba2); wi32(w.b, 5);
                wstr(w.b, "hash_" + np); // phone_code_hash
                // next_type/timeout optional not set
                return w.b;
            } catch(...) { return rpc_error(400, "BAD_REQUEST"); }
        }
        case 0x8d52a951: { // auth.signIn
            try {
                // flags, phone_number, phone_code_hash, phone_code
                (void)r.read_u32(); // flags
                std::string phone = r.read_string();
                std::string hash = r.read_string();
                std::string code = r.read_string();
                std::string np = normalize_phone(phone);
                std::string expected;
                {
                    std::lock_guard<std::mutex> lk(g_mu);
                    auto it=g_codes.find(np); if(it!=g_codes.end()) expected=it->second;
                }
                if (expected.empty()) expected = code_for_phone(np);
                std::fprintf(stderr, "[api] signIn phone=%s code=%s expected=%s hash=%s\n", np.c_str(), code.c_str(), expected.c_str(), hash.c_str());
                if (code != expected) return rpc_error(400, "PHONE_CODE_INVALID");
                std::lock_guard<std::mutex> lk(g_mu);
                auto it = g_users_by_phone.find(np);
                if (it == g_users_by_phone.end()) {
                    return rpc_error(400, "PHONE_NUMBER_UNOCCUPIED");
                }
                s.authorized = true; s.user_id = it->second.id;
                TlWriter w; w.write_u32(0x2ea2c0d4); // auth.authorization
                w.write_u32(0); // flags
                // optional future_auth_token omitted
                write_user(w.b, it->second);
                return w.b;
            } catch(...) { return rpc_error(400, "BAD_REQUEST"); }
        }
        case 0xaac7b717: { // auth.signUp
            try {
                std::string phone = r.read_string();
                std::string hash = r.read_string();
                std::string first = r.read_string();
                std::string last = r.read_string();
                (void)hash;
                std::string np = normalize_phone(phone);
                std::lock_guard<std::mutex> lk(g_mu);
                UserRecord u; u.id = g_next_user_id++; u.phone = np; u.first = first.empty()?"User":first; u.last = last;
                g_users_by_phone[np]=u; g_users_by_id[u.id]=u;
                s.authorized=true; s.user_id=u.id;
                std::fprintf(stderr, "[api] signUp phone=%s user=%lld name=%s %s\n", np.c_str(), (long long)u.id, u.first.c_str(), u.last.c_str());
                TlWriter w; w.write_u32(0x2ea2c0d4); w.write_u32(0); write_user(w.b, u); return w.b;
            } catch(...) { return rpc_error(400, "BAD_REQUEST"); }
        }
        case 0x3ef1a9bf: { // auth.resendCode
            try { std::string phone=r.read_string(); std::string hash=r.read_string(); (void)hash;
                std::string np=normalize_phone(phone); std::string code=code_for_phone(np);
                { std::lock_guard<std::mutex> lk(g_mu); g_codes[np]=code; }
                std::fprintf(stderr, "[api] resendCode phone=%s code=%s\n", np.c_str(), code.c_str());
                TlWriter w; w.write_u32(0x5e002502); w.write_u32(0); w.write_u32(0xc000bba2); wi32(w.b,5); wstr(w.b, "hash_"+np); return w.b;
            } catch(...) { return rpc_error(400,"BAD_REQUEST"); }
        }
        case 0xe9aa0a24: return rpc_ok_bool(true); // cancelCode
        case 0x3e72ba19: { s.authorized=false; s.user_id=0; return rpc_ok_bool(true); } // logOut
        case 0x8fc711d: { TlWriter w; w.write_u32(0x2443c5ec); wi32(w.b,365); return w.b; }
        case 0x0d91a548: { // users.getUsers
            TlWriter w; w.write_u32(0x1cb5c415); w.write_u32(0); return w.b;
        }
        case 0x5dd69e12: { // contacts.getContacts
            TlWriter w; w.write_u32(0x1cb5c415); w.write_u32(0); return w.b;
        }
        case 0xedd4882a: { // updates.getState
            TlWriter w; w.write_u32(0xa56c2a3e); wi32(w.b,0); wi32(w.b,0); wi32(w.b,(int32_t)time(nullptr)); wi32(w.b,0); wi32(w.b,0); return w.b;
        }
        case 0x1fb33026: { // help.getNearestDc
            TlWriter w; w.write_u32(0x8e1a1775); wi32(w.b,1); wi32(w.b,1); wi32(w.b,1); return w.b;
        }
        case 0x9d4e6d8: { // help.getCountriesList (common)
            TlWriter w; w.write_u32(0x1cb5c415); wi32(w.b,0); return w.b;
        }
        case 0x7abe77ec: { // ping
            int64_t ping_id=0; try{ ping_id=r.read_i64(); }catch(...){}
            TlWriter w; w.write_u32(0x347773c5); w.write_u64(0); w.write_i64(ping_id); return w.b;
        }
        case 0x8fdfecae: { // initConnection - handled by unwrapper; but just in case
            TlWriter w; w.write_u32(0x1cb5c415); w.write_u32(0); return w.b;
        }
        default:
            std::fprintf(stderr, "[api] unknown method 0x%08x\n", ctor);
            return rpc_error(400, "METHOD_NOT_IMPLEMENTED");
    }
}

} // namespace smt::mtproto
