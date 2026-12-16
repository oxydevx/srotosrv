#include "srts/transport/tls_context.h"

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <string>

namespace srts::tls {
namespace {

constexpr char kCn[] = "SRoto-lab";

// ALPN "http/1.1" — имитация обычного HTTPS.
constexpr unsigned char kAlpnProto[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

int select_alpn(SSL*, const unsigned char** out, unsigned char* outlen,
                const unsigned char* in, unsigned int inlen, void*) noexcept
{
    (void)SSL_select_next_proto(const_cast<unsigned char**>(out), outlen,
                                kAlpnProto, sizeof(kAlpnProto), in, inlen);
    return SSL_TLSEXT_ERR_OK;
}

SSL_CTX* new_base(int is_server) noexcept {
    SSL_CTX* ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    if (is_server) {
        SSL_CTX_set_alpn_select_cb(ctx, select_alpn, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        (void)SSL_CTX_set_alpn_protos(ctx, kAlpnProto, sizeof(kAlpnProto));
    }
    return ctx;
}

// Генерация в памяти self-signed сертификата (P-256 + X509v3).
bool make_certificate(EVP_PKEY** out_pkey, X509** out_cert) noexcept {
    EVP_PKEY* pkey = nullptr;
#if defined(OPENSSL_IS_BORINGSSL) || OPENSSL_VERSION_NUMBER < 0x30000000L
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!kctx) return false;
    if (EVP_PKEY_keygen_init(kctx) <= 0) { EVP_PKEY_CTX_free(kctx); return false; }
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) <= 0) { EVP_PKEY_CTX_free(kctx); return false; }
    if (EVP_PKEY_keygen(kctx, &pkey) <= 0) { EVP_PKEY_CTX_free(kctx); return false; }
    EVP_PKEY_CTX_free(kctx);
#else
    pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1");
#endif
    if (!pkey) return false;

    X509* x = X509_new();
    if (!x) {
        EVP_PKEY_free(pkey);
        return false;
    }
    X509_set_version(x, 2); // v3

    BIGNUM* bn = BN_new();
    if (!bn) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }
    BN_rand(bn, 128, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);
    ASN1_INTEGER* serial = BN_to_ASN1_INTEGER(bn, nullptr);
    BN_free(bn);
    if (!serial) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }
    X509_set_serialNumber(x, serial);
    ASN1_INTEGER_free(serial);

    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60L * 24L * 365L); // 1 год

    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(kCn),
                               -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509_set_pubkey(x, pkey);

    X509V3_CTX v3ctx;
    X509V3_set_ctx(&v3ctx, x, x, nullptr, nullptr, 0);

    X509_EXTENSION* ext_bc =
        X509V3_EXT_conf_nid(nullptr, &v3ctx, NID_basic_constraints,
                            "critical,CA:FALSE");
    if (ext_bc) {
        X509_add_ext(x, ext_bc, -1);
        X509_EXTENSION_free(ext_bc);
    }
    X509_EXTENSION* ext_san = X509V3_EXT_conf_nid(
        nullptr, &v3ctx, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
    if (ext_san) {
        X509_add_ext(x, ext_san, -1);
        X509_EXTENSION_free(ext_san);
    }

    if (X509_sign(x, pkey, EVP_sha256()) <= 0) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }

    *out_pkey = pkey;
    *out_cert = x;
    return true;
}

} // namespace

Result<TlsContext, TlsError> TlsContext::make_server_self_signed() noexcept {
    SSL_CTX* ctx = new_base(1);
    if (!ctx) return TlsError::Init;

    EVP_PKEY* pkey = nullptr;
    X509* cert = nullptr;
    if (!make_certificate(&pkey, &cert)) {
        SSL_CTX_free(ctx);
        return TlsError::Init;
    }

    const int rc = SSL_CTX_use_certificate(ctx, cert) &
                   SSL_CTX_use_PrivateKey(ctx, pkey) &
                   SSL_CTX_check_private_key(ctx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (rc != 1) {
        SSL_CTX_free(ctx);
        return TlsError::Init;
    }

    return Result<TlsContext, TlsError>(TlsContext(ctx));
}

Result<TlsContext, TlsError> TlsContext::make_server_from_pem(
    std::string_view cert_path, std::string_view key_path) noexcept
{
    if (cert_path.empty() || key_path.empty()) {
        return TlsError::Param;
    }
    const std::string cert(cert_path), key(key_path);

    SSL_CTX* ctx = new_base(1);
    if (!ctx) return TlsError::Init;

    if (SSL_CTX_use_certificate_chain_file(ctx, cert.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return TlsError::Init;
    }

    return Result<TlsContext, TlsError>(TlsContext(ctx));
}

Result<TlsContext, TlsError> TlsContext::make_client() noexcept {
    SSL_CTX* ctx = new_base(0);
    if (!ctx) return TlsError::Init;
    return Result<TlsContext, TlsError>(TlsContext(ctx));
}

TlsContext::TlsContext(TlsContext&& o) noexcept
    : handle_(o.handle_) {
    o.handle_ = nullptr;
}

TlsContext& TlsContext::operator=(TlsContext&& o) noexcept {
    if (this != &o) {
        if (handle_) SSL_CTX_free(handle_);
        handle_ = o.handle_;
        o.handle_ = nullptr;
    }
    return *this;
}

TlsContext::~TlsContext() {
    if (handle_) SSL_CTX_free(handle_);
}

} // namespace srts::tls