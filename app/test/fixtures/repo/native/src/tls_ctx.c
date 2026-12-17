#include <openssl/ssl.h>
#include <openssl/evp.h>

SSL_CTX *make_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    SSL_CTX_set1_groups_list(ctx, "P-256:X25519");
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    const EVP_MD *md = EVP_sha1();
    const EVP_CIPHER *c = EVP_aes_128_ecb();
    return ctx;
}
