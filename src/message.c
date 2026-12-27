#include "message.h"

#include "cipher.h"
#include "entropy.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MESSAGE_COUNTER_OFFSET 12U
#define MESSAGE_COUNTER_LIMIT UINT32_MAX

static void clear_memory(void *memory, size_t length)
{
    volatile unsigned char *cursor = (volatile unsigned char *)memory;
    size_t index;

    for (index = 0U; index < length; index++) {
        cursor[index] = 0U;
    }
}

static uint32_t load_u32_be(const unsigned char input[4])
{
    return ((uint32_t)input[0] << 24U) |
           ((uint32_t)input[1] << 16U) |
           ((uint32_t)input[2] << 8U) |
           (uint32_t)input[3];
}

static void store_u32_be(uint32_t value, unsigned char output[4])
{
    output[0] = (unsigned char)(value >> 24U);
    output[1] = (unsigned char)(value >> 16U);
    output[2] = (unsigned char)(value >> 8U);
    output[3] = (unsigned char)value;
}

static void store_u16_be(unsigned int value, unsigned char output[2])
{
    output[0] = (unsigned char)(value >> 8U);
    output[1] = (unsigned char)value;
}

static unsigned int load_u16_be(const unsigned char input[2])
{
    return ((unsigned int)input[0] << 8U) | (unsigned int)input[1];
}

static int apply_counter_transform(const unsigned char *input,
                                   size_t length,
                                   const unsigned char key[32],
                                   size_t key_length,
                                   unsigned int rounds,
                                   const unsigned char nonce[GAUNTLET_MESSAGE_NONCE_BYTES],
                                   unsigned char *output)
{
    gauntlet_cipher_t cipher;
    unsigned char counter_block[GAUNTLET_BLOCK_BYTES] = {0};
    unsigned char stream_block[GAUNTLET_BLOCK_BYTES] = {0};
    size_t offset = 0U;
    uint32_t counter = 0U;
    int success = 0;

    (void)memset(&cipher, 0, sizeof(cipher));
    if (!gauntlet_cipher_init(&cipher, key, key_length, rounds)) {
        return 0;
    }
    (void)memcpy(counter_block, nonce, GAUNTLET_MESSAGE_NONCE_BYTES);

    while (offset < length) {
        size_t chunk = length - offset;
        size_t index;

        if (counter == MESSAGE_COUNTER_LIMIT && chunk > GAUNTLET_BLOCK_BYTES) {
            goto cleanup;
        }
        store_u32_be(counter, &counter_block[MESSAGE_COUNTER_OFFSET]);
        if (!gauntlet_encrypt_block(&cipher, counter_block, stream_block)) {
            goto cleanup;
        }
        if (chunk > GAUNTLET_BLOCK_BYTES) {
            chunk = GAUNTLET_BLOCK_BYTES;
        }
        for (index = 0U; index < chunk; index++) {
            output[offset + index] = (unsigned char)(input[offset + index] ^ stream_block[index]);
        }
        offset += chunk;
        counter++;
    }

    success = 1;

cleanup:
    gauntlet_cipher_clear(&cipher);
    clear_memory(counter_block, sizeof(counter_block));
    clear_memory(stream_block, sizeof(stream_block));
    return success;
}

int gauntlet_message_encrypt(const unsigned char *plaintext,
                             size_t plaintext_length,
                             const unsigned char *key,
                             size_t key_length,
                             unsigned int rounds,
                             unsigned char **container,
                             size_t *container_length)
{
    unsigned char nonce[GAUNTLET_MESSAGE_NONCE_BYTES];
    unsigned char *result;
    size_t total_length;
    unsigned int key_bits;

    if (container == NULL || container_length == NULL) {
        return 0;
    }
    *container = NULL;
    *container_length = 0U;

    if ((plaintext == NULL && plaintext_length != 0U) || key == NULL ||
        plaintext_length > GAUNTLET_MESSAGE_MAX_BYTES ||
        (key_length != 16U && key_length != 24U && key_length != 32U) ||
        rounds < 8U || rounds > GAUNTLET_MAX_ROUNDS) {
        return 0;
    }

    key_bits = (unsigned int)(key_length * 8U);
    total_length = GAUNTLET_MESSAGE_HEADER_BYTES + plaintext_length;
    result = malloc(total_length == 0U ? 1U : total_length);
    if (result == NULL) {
        return 0;
    }
    if (!gauntlet_entropy_fill(nonce, sizeof(nonce))) {
        free(result);
        return 0;
    }

    (void)memcpy(result, "GNT1", 4U);
    store_u16_be(key_bits, &result[4]);
    result[6] = (unsigned char)rounds;
    result[7] = (unsigned char)GAUNTLET_MESSAGE_NONCE_BYTES;
    (void)memcpy(&result[8], nonce, sizeof(nonce));
    store_u32_be((uint32_t)plaintext_length, &result[20]);

    if (!apply_counter_transform(plaintext, plaintext_length, key, key_length,
                                 rounds, nonce, &result[GAUNTLET_MESSAGE_HEADER_BYTES])) {
        clear_memory(result, total_length);
        free(result);
        clear_memory(nonce, sizeof(nonce));
        return 0;
    }

    clear_memory(nonce, sizeof(nonce));
    *container = result;
    *container_length = total_length;
    return 1;
}

int gauntlet_message_get_metadata(const unsigned char *container,
                                  size_t container_length,
                                  unsigned int *key_size_bits,
                                  unsigned int *rounds,
                                  size_t *plaintext_length)
{
    unsigned int parsed_key_bits;
    unsigned int parsed_rounds;
    uint32_t parsed_length;

    if (container == NULL || container_length < GAUNTLET_MESSAGE_HEADER_BYTES ||
        key_size_bits == NULL || rounds == NULL || plaintext_length == NULL ||
        memcmp(container, "GNT1", 4U) != 0 ||
        container[7] != (unsigned char)GAUNTLET_MESSAGE_NONCE_BYTES) {
        return 0;
    }

    parsed_key_bits = load_u16_be(&container[4]);
    parsed_rounds = (unsigned int)container[6];
    parsed_length = load_u32_be(&container[20]);

    if ((parsed_key_bits != 128U && parsed_key_bits != 192U && parsed_key_bits != 256U) ||
        parsed_rounds < 8U || parsed_rounds > GAUNTLET_MAX_ROUNDS ||
        parsed_length > GAUNTLET_MESSAGE_MAX_BYTES ||
        container_length != GAUNTLET_MESSAGE_HEADER_BYTES + (size_t)parsed_length) {
        return 0;
    }

    *key_size_bits = parsed_key_bits;
    *rounds = parsed_rounds;
    *plaintext_length = (size_t)parsed_length;
    return 1;
}

int gauntlet_message_decrypt(const unsigned char *container,
                             size_t container_length,
                             const unsigned char *key,
                             size_t key_length,
                             unsigned char **plaintext,
                             size_t *plaintext_length)
{
    unsigned int key_bits;
    unsigned int rounds;
    size_t message_length;
    unsigned char *result;

    if (plaintext == NULL || plaintext_length == NULL) {
        return 0;
    }
    *plaintext = NULL;
    *plaintext_length = 0U;

    if (key == NULL || (key_length != 16U && key_length != 24U && key_length != 32U) ||
        !gauntlet_message_get_metadata(container, container_length,
                                       &key_bits, &rounds, &message_length) ||
        key_length * 8U != (size_t)key_bits) {
        return 0;
    }

    result = malloc(message_length + 1U);
    if (result == NULL) {
        return 0;
    }
    if (!apply_counter_transform(&container[GAUNTLET_MESSAGE_HEADER_BYTES], message_length,
                                 key, key_length, rounds, &container[8], result)) {
        clear_memory(result, message_length + 1U);
        free(result);
        return 0;
    }
    result[message_length] = '\0';
    *plaintext = result;
    *plaintext_length = message_length;
    return 1;
}
