#ifndef GAUNTLET_MESSAGE_H
#define GAUNTLET_MESSAGE_H

#include <stddef.h>

#define GAUNTLET_MESSAGE_MAX_BYTES 4096U
#define GAUNTLET_MESSAGE_HEADER_BYTES 24U
#define GAUNTLET_MESSAGE_NONCE_BYTES 12U

/*
 * Experimental unauthenticated counter-mode wrapper around Gauntlet's custom
 * block transform. This format is for learning only, not real data protection.
 * The returned container is: GNT1 | key bits | rounds | nonce length | nonce | length | ciphertext.
 */
int gauntlet_message_encrypt(const unsigned char *plaintext,
                             size_t plaintext_length,
                             const unsigned char *key,
                             size_t key_length,
                             unsigned int rounds,
                             unsigned char **container,
                             size_t *container_length);

int gauntlet_message_get_metadata(const unsigned char *container,
                                  size_t container_length,
                                  unsigned int *key_size_bits,
                                  unsigned int *rounds,
                                  size_t *plaintext_length);

int gauntlet_message_decrypt(const unsigned char *container,
                             size_t container_length,
                             const unsigned char *key,
                             size_t key_length,
                             unsigned char **plaintext,
                             size_t *plaintext_length);

#endif
