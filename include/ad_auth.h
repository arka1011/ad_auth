/*
 * ad_auth.h - Peer authentication module for ad_vpn
 *
 * Provides digital signature-based authentication of peers.
 */

#ifndef AD_AUTH_H
#define AD_AUTH_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ad_auth_ctx ad_auth_ctx_t;

/* Create a new authentication context */
int ad_auth_create(ad_auth_ctx_t **ctx_out);

/* Load local static keypair (identity) */
int ad_auth_load_local_keys(ad_auth_ctx_t *ctx,
                            const uint8_t *pk,
                            const uint8_t *sk);

/* Sign a message */
int ad_auth_sign(ad_auth_ctx_t *ctx,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig_out, size_t sig_len);

/* Verify a message from a peer */
int ad_auth_verify(ad_auth_ctx_t *ctx,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len,
                   const uint8_t *peer_pk);

/* Cleanup context */
void ad_auth_destroy(ad_auth_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* AD_AUTH_H */
