#include "srts/protocol/cell.h"

#include "srts/protocol/bstream.h"
#include "srts/protocol/padding.h"

#include <algorithm>

namespace srts::proto {

// ---------------------------------------------------------------------------
// Header serialization
// ---------------------------------------------------------------------------

bool serialize_header(const CellHeader& hdr, MutableBytesN<32> out) noexcept {
    MutableBytes buf(out.data(), 32);
    if (!write_u8(buf, hdr.version)) return false;
    if (!write_u8(buf, static_cast<uint8_t>(hdr.type))) return false;
    if (!write_u16(buf, hdr.flags)) return false;
    if (!write_u64(buf, hdr.session_id)) return false;
    if (!write_u64(buf, hdr.counter)) return false;
    return skip(buf, 12);
}

Result<CellHeader, crypto::AeadError> deserialize_header(Bytes buf) noexcept {
    if (buf.size() < 32) return crypto::AeadError::BadParam;

    Bytes b = buf.subspan(0, 32);
    uint8_t ver{};
    uint8_t tp{};
    uint16_t fl{};
    uint64_t sid{};
    uint64_t cnt{};

    if (!read_u8(b, ver) || !read_u8(b, tp) || !read_u16(b, fl) ||
        !read_u64(b, sid) || !read_u64(b, cnt)) {
        return crypto::AeadError::BadParam;
    }

    CellHeader hdr{};
    hdr.version = ver;
    hdr.type = static_cast<CellType>(tp);
    hdr.flags = fl;
    hdr.session_id = sid;
    hdr.counter = cnt;
    return hdr;
}

// ---------------------------------------------------------------------------
// cell_encrypt — inner plaintext build + AEAD in-place
// ---------------------------------------------------------------------------

Result<std::size_t, crypto::AeadError> cell_encrypt(
    const CellHeader& hdr,
    BytesN<4> nonce_salt,
    uint64_t counter,
    Key32 key,
    Bytes plaintext,
    MutableBytes out) noexcept
{
    const std::size_t L = out.size();
    if (!is_valid_cell_size(L)) return crypto::AeadError::BadParam;

    const std::size_t il = inner_len(L);
    if (plaintext.size() > il - 4) return crypto::AeadError::BadParam;

    // 1. Записать header в out[0..31]
    MutableBytesN<32> hdr_buf(out.data(), HEADER_SIZE);
    if (!serialize_header(hdr, hdr_buf)) return crypto::AeadError::Internal;

    // 2. Сформировать inner plaintext: len4(BE) || app_data || zeros
    const std::size_t ct_len = il; // = L - 48
    std::array<Byte, MAX_CELL_SIZE> inner{};
    const uint32_t app_len = static_cast<uint32_t>(plaintext.size());
    inner[0] = static_cast<Byte>((app_len >> 24) & 0xFF);
    inner[1] = static_cast<Byte>((app_len >> 16) & 0xFF);
    inner[2] = static_cast<Byte>((app_len >> 8) & 0xFF);
    inner[3] = static_cast<Byte>(app_len & 0xFF);
    std::copy(plaintext.begin(), plaintext.end(), inner.begin() + 4);
    std::fill(inner.begin() + 4 + app_len, inner.begin() + ct_len, Byte{0});

    // 3. AEAD encrypt: inner[0..ct_len-1] → out[32..L-1] (ct + tag)
    const crypto::Nonce12 nonce = crypto::Nonce12::from_parts(nonce_salt, counter);
    const Bytes aad = Bytes(out.data(), HEADER_SIZE);
    const Bytes pt_view(inner.data(), ct_len);
    MutableBytes ct_out = out.subspan(HEADER_SIZE, L - HEADER_SIZE); // ct_len + TAG_SIZE

    auto r = crypto::Aead::encrypt(key, nonce, aad, pt_view, ct_out);
    if (!r) return r.error();
    return L;
}

// ---------------------------------------------------------------------------
// cell_decrypt
// ---------------------------------------------------------------------------

Result<std::size_t, crypto::AeadError> cell_decrypt(
    Key32 key,
    BytesN<4> nonce_salt,
    Bytes cell,
    MutableBytes plaintext_out) noexcept
{
    const std::size_t L = cell.size();
    if (!is_valid_cell_size(L)) return crypto::AeadError::BadParam;

    const std::size_t il = inner_len(L);
    if (plaintext_out.size() < il) return crypto::AeadError::BadParam;

    // 1. Десериализовать header
    auto hdr = deserialize_header(cell);
    if (!hdr) return hdr.error();

    // 2. AEAD decrypt: cell[32..L-1] → inner
    const crypto::Nonce12 nonce = crypto::Nonce12::from_parts(nonce_salt, hdr->counter);
    const Bytes aad = slice(cell, 0, HEADER_SIZE);
    const Bytes ct_with_tag = slice(cell, HEADER_SIZE, L - HEADER_SIZE);

    std::array<Byte, MAX_CELL_SIZE> inner{};
    MutableBytes pt_buf(inner.data(), il);

    auto r = crypto::Aead::decrypt(key, nonce, aad, ct_with_tag, pt_buf);
    if (!r) return r.error();

    // 3. Прочитать len4 → размер application payload
    const uint32_t app_len =
        (static_cast<uint32_t>(inner[0]) << 24) |
        (static_cast<uint32_t>(inner[1]) << 16) |
        (static_cast<uint32_t>(inner[2]) << 8) |
         static_cast<uint32_t>(inner[3]);

    if (app_len + 4 > il) return crypto::AeadError::TagMismatch;

    // 4. Скопировать в выходной буфер
    std::copy_n(inner.begin() + 4, app_len, plaintext_out.begin());
    return static_cast<std::size_t>(app_len);
}

} // namespace srts::proto