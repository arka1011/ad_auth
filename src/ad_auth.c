/* ============================================================ */
/* ad_auth.c - Implementation using libsodium Ed25519 signatures */
/* ============================================================ */

#include "../include/ad_auth.h"
#include "../../ad_logger/include/ad_logger.h"
#include "../../../prebuilt/libsodium/include/sodium.h"
#include <stdlib.h>
#include <string.h>
#include <errno.h>

struct ad_auth_ctx {
    uint8_t local_sk[crypto_sign_SECRETKEYBYTES];
    uint8_t local_pk[crypto_sign_PUBLICKEYBYTES];
    int keys_loaded;
};

int ad_auth_create(ad_auth_ctx_t **ctx_out)
{
    AD_LOG_AUTH_DEBUG("Creating auth context");

    if (!ctx_out) {
        AD_LOG_AUTH_ERROR("ctx_out is NULL");
        errno = EINVAL;
        return -1;
    }

    if (sodium_init() < 0) {
        AD_LOG_AUTH_FATAL("libsodium initialization failed");
        return -1;
    }

    ad_auth_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        AD_LOG_AUTH_ERROR("Failed to allocate auth context");
        return -1;
    }

    ctx->keys_loaded = 0;
    *ctx_out = ctx;

    AD_LOG_AUTH_INFO("Auth context created successfully");
    return 0;
}

int ad_auth_load_local_keys(ad_auth_ctx_t *ctx,
                            const uint8_t *pk,
                            const uint8_t *sk)
{
    AD_LOG_AUTH_DEBUG("Loading local Ed25519 keys");

    if (!ctx || !pk || !sk) {
        AD_LOG_AUTH_ERROR("Invalid parameters while loading keys");
        errno = EINVAL;
        return -1;
    }

    memcpy(ctx->local_pk, pk, crypto_sign_PUBLICKEYBYTES);
    memcpy(ctx->local_sk, sk, crypto_sign_SECRETKEYBYTES);
    ctx->keys_loaded = 1;

    AD_LOG_AUTH_INFO("Local authentication keys loaded");
    return 0;
}

int ad_auth_sign(ad_auth_ctx_t *ctx,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig_out, size_t sig_len)
{
    AD_LOG_AUTH_DEBUG("Signing message (len=%zu)", msg_len);

    if (!ctx || !ctx->keys_loaded || !msg || !sig_out) {
        AD_LOG_AUTH_ERROR("Invalid state or parameters for signing");
        errno = EINVAL;
        return -1;
    }

    if (sig_len < crypto_sign_BYTES) {
        AD_LOG_AUTH_ERROR("Signature buffer too small (got=%zu, need=%d)",
                          sig_len, crypto_sign_BYTES);
        errno = EINVAL;
        return -1;
    }

    if (crypto_sign_detached(sig_out, NULL, msg, msg_len, ctx->local_sk) != 0) {
        AD_LOG_AUTH_ERROR("crypto_sign_detached failed");
        return -1;
    }

    AD_LOG_AUTH_DEBUG("Message signed successfully");
    return 0;
}

int ad_auth_verify(ad_auth_ctx_t *ctx,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len,
                   const uint8_t *peer_pk)
{
    AD_LOG_AUTH_DEBUG("Verifying signature (msg_len=%zu)", msg_len);

    if (!ctx || !msg || !sig || !peer_pk) {
        AD_LOG_AUTH_ERROR("Invalid parameters for signature verification");
        errno = EINVAL;
        return -1;
    }

    if (sig_len != crypto_sign_BYTES) {
        AD_LOG_AUTH_WARN("Invalid signature length: %zu", sig_len);
        errno = EINVAL;
        return -1;
    }

    if (crypto_sign_verify_detached(sig, msg, msg_len, peer_pk) != 0) {
        AD_LOG_AUTH_WARN("Signature verification failed");
        return -1;
    }

    AD_LOG_AUTH_DEBUG("Signature verified successfully");
    return 0;
}

void ad_auth_destroy(ad_auth_ctx_t *ctx)
{
    if (!ctx) {
        AD_LOG_AUTH_WARN("Attempted to destroy NULL auth context");
        return;
    }

    AD_LOG_AUTH_DEBUG("Destroying auth context");

    sodium_memzero(ctx->local_sk, sizeof(ctx->local_sk));
    sodium_memzero(ctx->local_pk, sizeof(ctx->local_pk));
    free(ctx);

    AD_LOG_AUTH_INFO("Auth context destroyed");
}
