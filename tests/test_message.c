#include "message.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_round_trip(size_t key_length, unsigned int rounds)
{
    static const unsigned char sample[] = "hi this is a test";
    unsigned char key[32];
    unsigned char *envelope = NULL;
    unsigned char *plaintext = NULL;
    size_t envelope_length = 0U;
    size_t plaintext_length = 0U;
    size_t index;
    int success = 0;

    for (index = 0U; index < key_length; index++) {
        key[index] = (unsigned char)(index * 13U + 7U);
    }

    if (!gauntlet_message_encrypt(sample, sizeof(sample) - 1U, key, key_length,
                                  rounds, &envelope, &envelope_length)) {
        goto cleanup;
    }
    if (!gauntlet_message_decrypt(envelope, envelope_length, key, key_length,
                                  &plaintext, &plaintext_length)) {
        goto cleanup;
    }
    if (plaintext_length != sizeof(sample) - 1U ||
        memcmp(plaintext, sample, sizeof(sample) - 1U) != 0) {
        goto cleanup;
    }
    success = 1;

cleanup:
    if (envelope != NULL) {
        memset(envelope, 0, envelope_length);
        free(envelope);
    }
    if (plaintext != NULL) {
        memset(plaintext, 0, plaintext_length + 1U);
        free(plaintext);
    }
    memset(key, 0, sizeof(key));
    return success;
}

int main(void)
{
    unsigned int bits;

    for (bits = 128U; bits <= 256U; bits += 64U) {
        if (!test_round_trip((size_t)bits / 8U, 32U)) {
            (void)fprintf(stderr, "[FAIL] %u-bit message round trip\n", bits);
            return 1;
        }
        (void)printf("[PASS] %u-bit key message round trip\n", bits);
    }

    {
        const unsigned char malformed[] = { 'N', 'O', 'P', 'E' };
        unsigned int key_bits = 0U;
        unsigned int rounds = 0U;
        size_t length = 0U;

        if (gauntlet_message_get_metadata(malformed, sizeof(malformed),
                                          &key_bits, &rounds, &length)) {
            (void)fprintf(stderr, "[FAIL] malformed envelope was accepted\n");
            return 1;
        }
        (void)puts("[PASS] malformed envelope rejected");
    }

    (void)puts("All message-format tests passed.");
    return 0;
}
