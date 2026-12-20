#include <openssl/ssl.h>

// Use the TLS library's public C++ declaration and namespace. This changes
// negotiation preferences only. CPU instruction dispatch stays with AWS-LC.
extern "C" void frivane_quic_prefer_aes(SSL_CTX *ctx) {
    bssl::SSL_CTX_set_aes_hw_override_for_testing(ctx, true);
}
