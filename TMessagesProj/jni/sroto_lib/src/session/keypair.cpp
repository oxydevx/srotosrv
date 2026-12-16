#include "srts/session/keypair.h"

#include "srts/crypto/ed25519.h"
#include "srts/crypto/sha256.h"
#include "srts/crypto/x25519.h"

#include <algorithm>

namespace srts::session {

Result<ServerKeypair, CryptoError> ServerKeypair::generate() noexcept {
    ServerKeypair kp{};

    auto ed = crypto::ed25519_generate();
    if (!ed) return ed.error();
    kp.ed_pub = ed->pub;
    kp.ed_priv_seed = ed->priv_seed;

    auto x = crypto::x25519_generate();
    if (!x) return x.error();
    kp.x_pub = x->pub;
    kp.x_priv = x->priv;

    std::array<Byte, 64> combined{};
    std::copy(kp.ed_pub.begin(), kp.ed_pub.end(), combined.begin());
    std::copy(kp.x_pub.begin(), kp.x_pub.end(), combined.begin() + 32);
    auto digest = crypto::sha256(combined);
    if (!digest) return digest.error();
    std::copy_n(digest->begin(), 16, kp.fingerprint.begin());

    return kp;
}

Result<ServerKeypair, CryptoError> ServerKeypair::load(
    std::span<const Byte, 32> ed_seed32,
    std::span<const Byte, 32> x_priv32) noexcept
{
    ServerKeypair kp{};
    std::copy_n(ed_seed32.begin(), 32, kp.ed_priv_seed.begin());
    std::copy_n(x_priv32.begin(), 32, kp.x_priv.begin());

    auto ed_pub = crypto::ed25519_pub_from_seed(ed_seed32);
    if (!ed_pub) return ed_pub.error();
    kp.ed_pub = *ed_pub;

    auto x_pub = crypto::x25519_pub_from_priv(x_priv32);
    if (!x_pub) return x_pub.error();
    kp.x_pub = *x_pub;

    std::array<Byte, 64> combined{};
    std::copy(kp.ed_pub.begin(), kp.ed_pub.end(), combined.begin());
    std::copy(kp.x_pub.begin(), kp.x_pub.end(), combined.begin() + 32);
    auto digest = crypto::sha256(combined);
    if (!digest) return digest.error();
    std::copy_n(digest->begin(), 16, kp.fingerprint.begin());

    return kp;
}

} // namespace srts::session