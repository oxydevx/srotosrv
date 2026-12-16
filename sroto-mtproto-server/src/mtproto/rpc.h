#pragma once
#include "mtproto/tl.h"
#include "mtproto/handshake.h"
#include <cstdint>
#include <vector>
#include <unordered_map>
#include <string>

namespace smt::mtproto {

struct SessionState {
    uint64_t session_id = 0;
    uint64_t server_salt = 0;
    bool authorized = false;
    int64_t user_id = 0;
};

// Minimal RPC dispatcher (MTProto API from scratch, bootstrap).
// Add methods incrementally. Unknown methods return rpc_error.
class RpcDispatcher {
public:
    std::vector<uint8_t> dispatch(uint32_t ctor, TlReader& r, SessionState& s, uint64_t msg_id);

private:
    std::vector<uint8_t> wrap_rpc_result(uint64_t req_msg_id, const std::vector<uint8_t>& result);
    std::vector<uint8_t> rpc_error(int32_t code, const std::string& msg);
    std::vector<uint8_t> rpc_ok_bool(bool v);
};

} // namespace smt::mtproto
