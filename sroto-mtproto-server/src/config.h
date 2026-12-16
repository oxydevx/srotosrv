#pragma once

#include <cstdint>
#include <string>

namespace smt {

struct ServerConfig {
    std::string bind_host = "0.0.0.0";
    uint16_t    bind_port = 7443;
    // Path to server identity seed file (64 bytes: 32 ed_seed + 32 x_priv).
    // If missing, a new identity is generated and saved here.
    std::string key_path = "server.key";
    // Optional fixed backend (e.g. local gramsrv/MTProto server "127.0.0.1:8080").
    // When set, all clients are routed to this backend and CONNECT target is ignored.
    std::string backend_host;
    uint16_t    backend_port = 0;
    bool        fixed_backend = false;
    // Standalone MTProto API server mode (no relay to Telegram DC/backend).
    bool        api_mode = false;
    // Optional allowlist of target ports (Telegram uses 443/80/5222 etc). Empty = allow all.
    // For safety we default to common Telegram ports.
    bool        allow_any_port = false;
    // Max concurrent sessions.
    int         max_sessions = 128;
    // Connect/read timeout to upstream DC (seconds).
    int         upstream_timeout_secs = 30;
    // Session idle timeout (seconds).
    int         session_timeout_secs = 300;
};

} // namespace smt
