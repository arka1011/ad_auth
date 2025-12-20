#include "../../../prebuilt/googletest/googletest/include/gtest/gtest.h"
#include "../../../prebuilt/libsodium/include/sodium.h"
#include <errno.h>

extern "C" {
#include "../include/ad_auth.h"
}

/* ============================================================
 * Global libsodium Environment
 * ============================================================ */
class SodiumEnvironment : public ::testing::Environment {
public:
    void SetUp() override {
        ASSERT_GE(sodium_init(), 0);
    }
};

/* ============================================================
 * Test Fixture
 * ============================================================ */
class AdAuthTest : public ::testing::Test {
protected:
    ad_auth_ctx_t *ctx = nullptr;

    uint8_t pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t sk[crypto_sign_SECRETKEYBYTES];

    void SetUp() override {
        ASSERT_EQ(crypto_sign_keypair(pk, sk), 0);

        ASSERT_EQ(ad_auth_create(&ctx), 0);
        ASSERT_NE(ctx, nullptr);
    }

    void TearDown() override {
        ad_auth_destroy(ctx);
        ctx = nullptr;
    }
};

/* ============================================================
 * Context Creation
 * ============================================================ */
TEST(AdAuthCreate, NullOutputPointer)
{
    EXPECT_EQ(ad_auth_create(nullptr), -1);
    EXPECT_EQ(errno, EINVAL);
}

/* ============================================================
 * Key Loading
 * ============================================================ */
TEST_F(AdAuthTest, LoadLocalKeysSuccess)
{
    EXPECT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);
}

TEST_F(AdAuthTest, LoadLocalKeysInvalidArgs)
{
    EXPECT_EQ(ad_auth_load_local_keys(nullptr, pk, sk), -1);
    EXPECT_EQ(ad_auth_load_local_keys(ctx, nullptr, sk), -1);
    EXPECT_EQ(ad_auth_load_local_keys(ctx, pk, nullptr), -1);
}

/* ============================================================
 * Signing
 * ============================================================ */
TEST_F(AdAuthTest, SignMessageSuccess)
{
    const uint8_t msg[] = "hello vpn";
    uint8_t sig[crypto_sign_BYTES];

    ASSERT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);

    EXPECT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        0
    );
}

TEST_F(AdAuthTest, SignFailsWithoutKeys)
{
    const uint8_t msg[] = "unsigned rebellion";
    uint8_t sig[crypto_sign_BYTES];

    EXPECT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        -1
    );
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(AdAuthTest, SignFailsWithSmallSignatureBuffer)
{
    const uint8_t msg[] = "too small";
    uint8_t sig[8];

    ASSERT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);

    EXPECT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        -1
    );
    EXPECT_EQ(errno, EINVAL);
}

/* ============================================================
 * Verification
 * ============================================================ */
TEST_F(AdAuthTest, VerifySignatureSuccess)
{
    const uint8_t msg[] = "trust but verify";
    uint8_t sig[crypto_sign_BYTES];

    ASSERT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);
    ASSERT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        0
    );

    EXPECT_EQ(
        ad_auth_verify(ctx, msg, sizeof(msg), sig, sizeof(sig), pk),
        0
    );
}

TEST_F(AdAuthTest, VerifyFailsWithWrongPublicKey)
{
    uint8_t other_pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t other_sk[crypto_sign_SECRETKEYBYTES];

    ASSERT_EQ(crypto_sign_keypair(other_pk, other_sk), 0);

    const uint8_t msg[] = "identity crisis";
    uint8_t sig[crypto_sign_BYTES];

    ASSERT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);
    ASSERT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        0
    );

    EXPECT_EQ(
        ad_auth_verify(ctx, msg, sizeof(msg), sig, sizeof(sig), other_pk),
        -1
    );
}

TEST_F(AdAuthTest, VerifyFailsWithModifiedMessage)
{
    const uint8_t msg[] = "original";
    const uint8_t tampered[] = "evil twin";

    uint8_t sig[crypto_sign_BYTES];

    ASSERT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);
    ASSERT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        0
    );

    EXPECT_EQ(
        ad_auth_verify(ctx, tampered, sizeof(tampered), sig, sizeof(sig), pk),
        -1
    );
}

TEST_F(AdAuthTest, VerifyFailsWithInvalidSignatureLength)
{
    const uint8_t msg[] = "length matters";
    uint8_t sig[crypto_sign_BYTES];

    ASSERT_EQ(ad_auth_load_local_keys(ctx, pk, sk), 0);
    ASSERT_EQ(
        ad_auth_sign(ctx, msg, sizeof(msg), sig, sizeof(sig)),
        0
    );

    EXPECT_EQ(
        ad_auth_verify(ctx, msg, sizeof(msg), sig, 8, pk),
        -1
    );
    EXPECT_EQ(errno, EINVAL);
}

/* ============================================================
 * Destruction
 * ============================================================ */
TEST(AdAuthDestroy, DestroyNullContext)
{
    ad_auth_destroy(nullptr);
    SUCCEED();
}
