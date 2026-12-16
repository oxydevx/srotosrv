#include "srts/session/keyschedule.h"

#include "srts/crypto/hkdf.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>

namespace srts::session {
namespace {

using srts::Byte;
using srts::Bytes;

void wipe(Bytes b) noexcept {
    if (!b.empty()) {
        OPENSSL_cleanse(const_cast<Byte*>(b.data()), b.size());
    }
}

bool is_all_zero(Bytes b) noexcept {
    for (Byte x : b) {
        if (x != Byte{0}) return false;
    }
    return true;
}

Bytes info(const char* s) noexcept {
    return Bytes(reinterpret_cast<const std::byte*>(s), std::strlen(s));
}

template <std::size_t N>
Result<std::array<Byte, N>, CryptoError> expand_info(Bytes prk, const char* label) noexcept {
    return crypto::hkdf_expand_fixed<N>(prk, info(label));
}

} // namespace

Result<SessionKeys, CryptoError> derive_session_keys(
    Bytes ee, Bytes es, BytesN<32> transcript, Bytes psk) noexcept
{
    if (ee.size() != 32 || es.size() != 32) {
        return CryptoError::InvalidKey;
    }
    if (is_all_zero(ee) || is_all_zero(es)) {
        return CryptoError::InvalidKey;
    }
    if (psk.size() != 0 && psk.size() != 32) {
        return CryptoError::InvalidKey;
    }

    // salt0
    std::array<Byte, 32> salt{};
    if (psk.size() == 32) {
        auto r = crypto::hkdf_extract(psk, Bytes(salt), salt);
        if (!r) return r.error();
    }

    // ikm = ee || es || transcript
    std::array<Byte, 96> ikm{};
    std::copy_n(ee.begin(), 32, ikm.begin());
    std::copy_n(es.begin(), 32, ikm.begin() + 32);
    std::copy_n(transcript.begin(), 32, ikm.begin() + 64);

    // MS = HKDF-Extract(salt0, ikm)
    std::array<Byte, 32> ms{};
    {
        auto r = crypto::hkdf_extract(Bytes(ikm), Bytes(salt), ms);
        if (!r) return r.error();
    }

    SessionKeys keys{};

    {
        auto dir = expand_info<64>(ms, "srt1-dir");
        if (!dir) return dir.error();
        std::copy_n(dir->begin(), 32, keys.root_send.begin());
        std::copy_n(dir->begin() + 32, 32, keys.root_recv.begin());
    }

    {
        auto cs = expand_info<32>(keys.root_send, "srt1-chain");
        auto cr = expand_info<32>(keys.root_recv, "srt1-chain");
        if (!cs || !cr) return CryptoError::DeriveFailure;
        keys.chain_send = *cs;
        keys.chain_recv = *cr;
    }

    {
        auto ns_s = expand_info<4>(keys.root_send, "srt1-ns");
        auto ns_r = expand_info<4>(keys.root_recv, "srt1-ns");
        if (!ns_s || !ns_r) return CryptoError::DeriveFailure;
        keys.ns_send = *ns_s;
        keys.ns_recv = *ns_r;
    }

    wipe(Bytes(ms));
    wipe(Bytes(ikm));
    wipe(Bytes(salt));
    return keys;
}

Result<void, CryptoError> ratchet_step(
    Secret& root, Secret& chain, Secret4& ns,
    Bytes dh_out, Bytes fresh_random) noexcept
{
    if (dh_out.size() != 32 || fresh_random.size() != 32) {
        return CryptoError::InvalidKey;
    }

    // ikm_r = dh_out || fresh_random
    std::array<Byte, 64> ikm{};
    std::copy_n(dh_out.begin(), 32, ikm.begin());
    std::copy_n(fresh_random.begin(), 32, ikm.begin() + 32);

    // root' = HKDF-Extract(salt = root_old, ikm = ikm_r)
    Secret root_new{};
    {
        auto r = crypto::hkdf_extract(Bytes(ikm), Bytes(root), root_new);
        if (!r) {
            wipe(Bytes(ikm));
            return r.error();
        }
    }

    // chain' = Expand(root', "srt1-asym-v1", 32); ns' = Expand(root', "srt1-ns", 4)
    auto chain_new = expand_info<32>(root_new, "srt1-asym-v1");
    auto ns_new = expand_info<4>(root_new, "srt1-ns");
    if (!chain_new || !ns_new) {
        wipe(Bytes(ikm));
        wipe(Bytes(root_new));
        return CryptoError::DeriveFailure;
    }

    // Заменить на месте и стереть старое.
    Secret old_root = root;
    Secret old_chain = chain;
    Secret4 old_ns = ns;
    root = root_new;
    chain = *chain_new;
    ns = *ns_new;
    wipe(Bytes(old_root));
    wipe(Bytes(old_chain));
    wipe(Bytes(old_ns));
    wipe(Bytes(ikm));
    wipe(Bytes(root_new));
    return {};
}

Result<Secret, CryptoError> chain_step(Secret& chain) noexcept {
    // (chain_{i+1}, mk_i) = Expand(chain_i, "srt1-step-v1", 64)
    auto r = expand_info<64>(chain, "srt1-step-v1");
    if (!r) {
        return r.error();
    }

    Secret mk{};
    std::copy_n(r->begin(), 32, chain.begin());   // chain_{i+1}
    std::copy_n(r->begin() + 32, 32, mk.begin()); // mk_i

    OPENSSL_cleanse(r->data(), r->size());
    return mk;
}

} // namespace srts::session