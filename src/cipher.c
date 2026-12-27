#include "cipher.h"

#include <string.h>

#define GAUNTLET_MIX_CONST1 UINT64_C(0xbf58476d1ce4e5b9)
#define GAUNTLET_MIX_CONST2 UINT64_C(0x94d049bb133111eb)
#define GAUNTLET_GOLDEN     UINT64_C(0x9e3779b97f4a7c15)
#define GAUNTLET_KEY_DOMAIN UINT64_C(0x4741554e544c4554)

static uint64_t rotate_left64(uint64_t value, unsigned int count)
{
    return (value << count) | (value >> (64U - count));
}

/* SplitMix-style avalanche finalizer; this is not a cryptographic hash. */
static uint64_t mix64(uint64_t value)
{
    value ^= value >> 30U;
    value *= GAUNTLET_MIX_CONST1;
    value ^= value >> 27U;
    value *= GAUNTLET_MIX_CONST2;
    value ^= value >> 31U;
    return value;
}

static uint64_t load_u64_be(const unsigned char input[8])
{
    uint64_t value = 0U;
    size_t index;

    for (index = 0U; index < 8U; index++) {
        value = (value << 8U) | (uint64_t)input[index];
    }
    return value;
}

static void store_u64_be(uint64_t value, unsigned char output[8])
{
    size_t index;

    for (index = 0U; index < 8U; index++) {
        unsigned int shift = (unsigned int)((7U - index) * 8U);
        output[index] = (unsigned char)(value >> shift);
    }
}

static uint64_t round_function(uint64_t right,
                               uint64_t round_key,
                               unsigned int round_index)
{
    uint64_t value = right ^ round_key;

    value += GAUNTLET_GOLDEN * ((uint64_t)round_index + 1U);
    value ^= rotate_left64(right, 17U);
    value = mix64(value);
    return value ^ rotate_left64(value, 29U);
}

int gauntlet_cipher_init(gauntlet_cipher_t *cipher,
                         const unsigned char *key,
                         size_t key_length,
                         unsigned int rounds)
{
    uint64_t state;
    size_t key_words;
    size_t word_index;
    unsigned int round_index;

    if (cipher == NULL) {
        return 0;
    }
    (void)memset(cipher, 0, sizeof(*cipher));
    if (key == NULL) {
        return 0;
    }
    if (key_length != 16U && key_length != 24U && key_length != 32U) {
        return 0;
    }
    if (rounds < 8U || rounds > GAUNTLET_MAX_ROUNDS) {
        return 0;
    }

    key_words = key_length / 8U;
    state = GAUNTLET_KEY_DOMAIN ^ (uint64_t)key_length;

    for (word_index = 0U; word_index < key_words; word_index++) {
        uint64_t word = load_u64_be(&key[word_index * 8U]);
        state = mix64(state ^ word ^ (GAUNTLET_GOLDEN * ((uint64_t)word_index + 1U)));
    }

    for (round_index = 0U; round_index < rounds; round_index++) {
        size_t selected_word = (size_t)round_index % key_words;
        uint64_t word = load_u64_be(&key[selected_word * 8U]);

        state = mix64(state + GAUNTLET_GOLDEN + (uint64_t)round_index);
        cipher->round_keys[round_index] = mix64(state ^ word);
        state ^= rotate_left64(cipher->round_keys[round_index], 23U);
    }

    cipher->rounds = rounds;
    cipher->initialized = 1;
    return 1;
}

int gauntlet_encrypt_block(const gauntlet_cipher_t *cipher,
                           const unsigned char input[GAUNTLET_BLOCK_BYTES],
                           unsigned char output[GAUNTLET_BLOCK_BYTES])
{
    uint64_t left;
    uint64_t right;
    unsigned int round_index;

    if (cipher == NULL || input == NULL || output == NULL ||
        cipher->initialized != 1 || cipher->rounds < 8U ||
        cipher->rounds > GAUNTLET_MAX_ROUNDS) {
        return 0;
    }

    left = load_u64_be(input);
    right = load_u64_be(&input[8]);

    for (round_index = 0U; round_index < cipher->rounds; round_index++) {
        uint64_t next_left = right;
        uint64_t next_right = left ^ round_function(right,
                                                     cipher->round_keys[round_index],
                                                     round_index);
        left = next_left;
        right = next_right;
    }

    store_u64_be(left, output);
    store_u64_be(right, &output[8]);
    return 1;
}

int gauntlet_decrypt_block(const gauntlet_cipher_t *cipher,
                           const unsigned char input[GAUNTLET_BLOCK_BYTES],
                           unsigned char output[GAUNTLET_BLOCK_BYTES])
{
    uint64_t left;
    uint64_t right;
    unsigned int round_index;

    if (cipher == NULL || input == NULL || output == NULL ||
        cipher->initialized != 1 || cipher->rounds < 8U ||
        cipher->rounds > GAUNTLET_MAX_ROUNDS) {
        return 0;
    }

    left = load_u64_be(input);
    right = load_u64_be(&input[8]);

    for (round_index = cipher->rounds; round_index > 0U; round_index--) {
        unsigned int key_index = round_index - 1U;
        uint64_t previous_right = left;
        uint64_t previous_left = right ^ round_function(left,
                                                         cipher->round_keys[key_index],
                                                         key_index);
        left = previous_left;
        right = previous_right;
    }

    store_u64_be(left, output);
    store_u64_be(right, &output[8]);
    return 1;
}

void gauntlet_cipher_clear(gauntlet_cipher_t *cipher)
{
    volatile unsigned char *bytes;
    size_t index;

    if (cipher == NULL) {
        return;
    }

    bytes = (volatile unsigned char *)cipher;
    for (index = 0U; index < sizeof(*cipher); index++) {
        bytes[index] = 0U;
    }
}
