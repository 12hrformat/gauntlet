#ifndef GAUNTLET_KEY_STORE_H
#define GAUNTLET_KEY_STORE_H

#include <stddef.h>

#define GAUNTLET_KEY_MAX_BYTES 32U

/*
 * Load a key from ~/.gauntlet/gauntlet-<bits>.key. If absent, an existing
 * ./gauntlet.key is imported into that private directory. If neither exists
 * and create_if_missing is nonzero, a fresh OS-random key is created.
 */
int gauntlet_key_load(unsigned int key_size_bits,
                      int create_if_missing,
                      unsigned char key[GAUNTLET_KEY_MAX_BYTES],
                      size_t *key_length,
                      char *resolved_path,
                      size_t resolved_path_size,
                      int *was_created,
                      int *was_imported,
                      char *error,
                      size_t error_size);

#endif
