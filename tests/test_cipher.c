#include "cipher.h"

#include <stdio.h>
#include <string.h>

static unsigned int tests_run = 0U;
static unsigned int tests_failed = 0U;

static void check(int condition, const char *description)
{
    tests_run++;
    if (condition) {
        (void)printf("[PASS] %s\n", description);
    } else {
        tests_failed++;
        (void)printf("[FAIL] %s\n", description);
    }
}

static void fill_sequence(unsigned char *buffer, size_t length, unsigned int start)
{
    size_t index;

    for (index = 0U; index < length; index++) {
        buffer[index] = (unsigned char)(start + (unsigned int)index);
    }
}

static void test_round_trip(size_t key_length, unsigned int rounds)
{
    unsigned char key[32] = {0};
    unsigned char plaintext[GAUNTLET_BLOCK_BYTES] = {0};
    unsigned char ciphertext[GAUNTLET_BLOCK_BYTES] = {0};
    unsigned char recovered[GAUNTLET_BLOCK_BYTES] = {0};
    gauntlet_cipher_t cipher;
    int initialized;
    int encrypted;
    int decrypted;
    char description[128];

    fill_sequence(key, key_length, 1U);
    fill_sequence(plaintext, sizeof(plaintext), 0x20U);
    (void)memset(&cipher, 0, sizeof(cipher));

    initialized = gauntlet_cipher_init(&cipher, key, key_length, rounds);
    encrypted = initialized && gauntlet_encrypt_block(&cipher, plaintext, ciphertext);
    decrypted = encrypted && gauntlet_decrypt_block(&cipher, ciphertext, recovered);

    (void)snprintf(description, sizeof(description),
                   "%zu-bit key, %u rounds: decrypt(encrypt(block)) returns original",
                   key_length * 8U, rounds);
    check(decrypted && memcmp(plaintext, recovered, sizeof(plaintext)) == 0, description);

    gauntlet_cipher_clear(&cipher);
}

static void test_regression_vector(void)
{
    static const unsigned char expected[GAUNTLET_BLOCK_BYTES] = {
        0x82U, 0x4fU, 0xd4U, 0x3eU, 0x80U, 0xa3U, 0xe7U, 0xfdU,
        0x67U, 0xa9U, 0xf2U, 0x06U, 0xe6U, 0x7bU, 0xf1U, 0xeeU
    };
    unsigned char key[32];
    unsigned char plaintext[GAUNTLET_BLOCK_BYTES];
    unsigned char ciphertext[GAUNTLET_BLOCK_BYTES] = {0};
    gauntlet_cipher_t cipher;
    size_t index;

    for (index = 0U; index < sizeof(key); index++) {
        key[index] = (unsigned char)index;
    }
    for (index = 0U; index < sizeof(plaintext); index++) {
        plaintext[index] = (unsigned char)index;
    }
    (void)memset(&cipher, 0, sizeof(cipher));

    if (!gauntlet_cipher_init(&cipher, key, sizeof(key), 32U)) {
        check(0, "fixed regression vector initializes");
        return;
    }

    check(gauntlet_encrypt_block(&cipher, plaintext, ciphertext) &&
          memcmp(ciphertext, expected, sizeof(expected)) == 0,
          "fixed 256-bit/32-round regression vector matches");
    gauntlet_cipher_clear(&cipher);
}

int main(void)
{
    unsigned char key[32] = {0};
    unsigned char block[GAUNTLET_BLOCK_BYTES] = {0};
    unsigned char output[GAUNTLET_BLOCK_BYTES] = {0};
    gauntlet_cipher_t cipher;

    test_round_trip(16U, 8U);
    test_round_trip(16U, 32U);
    test_round_trip(24U, 32U);
    test_round_trip(32U, 32U);
    test_round_trip(32U, 64U);
    test_regression_vector();

    check(!gauntlet_cipher_init(&cipher, key, 15U, 32U),
          "reject unsupported 120-bit key");
    check(!gauntlet_cipher_init(&cipher, key, sizeof(key), 7U),
          "reject fewer than 8 rounds");
    check(!gauntlet_cipher_init(&cipher, key, sizeof(key), 65U),
          "reject more than 64 rounds");
    check(!gauntlet_encrypt_block(NULL, block, output),
          "reject NULL cipher context");

    (void)printf("\n%u tests run, %u failed.\n", tests_run, tests_failed);
    return tests_failed == 0U ? 0 : 1;
}
