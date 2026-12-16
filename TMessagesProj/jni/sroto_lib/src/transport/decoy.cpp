#include "srts/transport/decoy.h"

#include <string>

namespace srts::decoy {

std::string_view default_page() noexcept {
    return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<title>Service</title></head><body><h1>Example Domain</h1>"
           "<p>This domain is for use in illustrative examples.</p></body></html>";
}

std::string http_response(std::string_view body) noexcept {
    std::string r;
    r.reserve(96 + body.size());
    r += "HTTP/1.1 200 OK\r\n";
    r += "Content-Type: text/html; charset=utf-8\r\n";
    r += "Content-Length: ";
    r += std::to_string(body.size());
    r += "\r\n";
    r += "Connection: close\r\n";
    r += "\r\n";
    r += body;
    return r;
}

} // namespace srts::decoy