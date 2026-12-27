#ifndef GAUNTLET_CIPHER_H
#define GAUNTLET_CIPHER_H

#include <stddef.h>
#include <stdint.h>

#define GAUNTLET_BLOCK_BYTES 16U
#define GAUNTLET_MAX_ROUNDS 64U

typedef struct {
    uint64_t round_keys[GAUNTLET_MAX_ROUNDS];
    unsigned int rounds;
    int initialized;
} gauntlet_cipher_t;

/*
 * Initialize the experimental 128-bit Feistel block transform.
 * Accepted master-key sizes are 16, 24, or 32 bytes.
 * This custom construction is for education and testing only.
 */
int gauntlet_cipher_init(gauntlet_cipher_t *cipher,
                         const unsigned char *key,
                         size_t key_length,
                         unsigned int rounds);

int gauntlet_encrypt_block(const gauntlet_cipher_t *cipher,
                           const unsigned char input[GAUNTLET_BLOCK_BYTES],
                           unsigned char output[GAUNTLET_BLOCK_BYTES]);

int gauntlet_decrypt_block(const gauntlet_cipher_t *cipher,
                           const unsigned char input[GAUNTLET_BLOCK_BYTES],
                           unsigned char output[GAUNTLET_BLOCK_BYTES]);

void gauntlet_cipher_clear(gauntlet_cipher_t *cipher);

#endif
