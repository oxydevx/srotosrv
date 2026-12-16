#include "mtproto/transport.h"
#include <cstring>

namespace smt::mtproto {

void Transport::feed(const uint8_t* data, size_t len, const std::function<void(const uint8_t*, size_t)>& on_frame) {
    st.inbuf.insert(st.inbuf.end(), data, data + len);

    // detect transport
    if (st.kind == TransportKind::Unknown) {
        if (st.inbuf.empty()) return;
        if (st.inbuf[0] == 0xef) {
            // abridged marker
            st.kind = TransportKind::Abridged;
            st.inbuf.erase(st.inbuf.begin()); // consume marker
        } else if (st.inbuf.size() >= 4) {
            uint32_t v = 0; std::memcpy(&v, st.inbuf.data(), 4);
            if (v == 0xeeeeeeee) {
                st.kind = TransportKind::Intermediate;
                st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin() + 4);
            } else {
                // fallback: intermediate with length prefix (first 4 bytes is length of first frame) is common when no magic
                st.kind = TransportKind::Intermediate;
            }
        } else {
            return; // need more bytes
        }
    }

    for (;;) {
        if (st.kind == TransportKind::Abridged) {
            if (st.inbuf.size() < 1) return;
            uint32_t len4 = st.inbuf[0];
            size_t hdr = 1;
            if (len4 == 0x7f) {
                if (st.inbuf.size() < 4) return;
                len4 = static_cast<uint32_t>(st.inbuf[1]) |
                       (static_cast<uint32_t>(st.inbuf[2]) << 8) |
                       (static_cast<uint32_t>(st.inbuf[3]) << 16);
                hdr = 4;
            }
            size_t payload_len = static_cast<size_t>(len4) * 4;
            if (st.inbuf.size() < hdr + payload_len) return;
            on_frame(st.inbuf.data() + hdr, payload_len);
            st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin() + static_cast<std::ptrdiff_t>(hdr + payload_len));
        } else { // Intermediate
            if (st.inbuf.size() < 4) return;
            uint32_t payload_len = 0;
            std::memcpy(&payload_len, st.inbuf.data(), 4);
            // basic sanity
            if (payload_len > 32u * 1024u * 1024u) { st.inbuf.clear(); return; }
            if (st.inbuf.size() < 4 + payload_len) return;
            on_frame(st.inbuf.data() + 4, payload_len);
            st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin() + static_cast<std::ptrdiff_t>(4 + payload_len));
        }
    }
}

std::vector<uint8_t> Transport::encode(const uint8_t* payload, size_t len) const {
    std::vector<uint8_t> out;
    if (st.kind == TransportKind::Abridged) {
        size_t words = (len + 3) / 4;
        if (words < 127) {
            out.push_back(static_cast<uint8_t>(words));
        } else {
            out.push_back(0x7f);
            out.push_back(static_cast<uint8_t>(words & 0xff));
            out.push_back(static_cast<uint8_t>((words >> 8) & 0xff));
            out.push_back(static_cast<uint8_t>((words >> 16) & 0xff));
        }
        out.insert(out.end(), payload, payload + len);
        // padding to 4
        while (out.size() % 4 != 0) out.push_back(0);
        return out;
    } else {
        uint32_t l = static_cast<uint32_t>(len);
        uint8_t* p = reinterpret_cast<uint8_t*>(&l);
        out.insert(out.end(), p, p+4);
        out.insert(out.end(), payload, payload + len);
        return out;
    }
}

} // namespace smt::mtproto
