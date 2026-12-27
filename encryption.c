
#include <stdio.h>
#include <string.h>
#include <sodium.h>

#define MAX_MESSAGE 512

void print_hex(const unsigned char data[], unsigned long long len) {
    for (unsigned long long i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

int main(void) {

    char message[MAX_MESSAGE];

    unsigned char key[
        crypto_aead_xchacha20poly1305_ietf_KEYBYTES
    ];

    unsigned char nonce[
        crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
    ];

    unsigned char ciphertext[
        MAX_MESSAGE + crypto_aead_xchacha20poly1305_ietf_ABYTES
    ];

    unsigned char decrypted[MAX_MESSAGE + 1];

    unsigned long long ciphertext_len;
    unsigned long long decrypted_len;

    if (sodium_init() < 0) {
        printf("Sodium initialization failed.\n");
        return 1;
    }

    printf("=== GAUNTLET v2 ===\n");
    printf("Enter message: ");

    if (fgets(message, sizeof(message), stdin) == NULL) {
        return 1;
    }

    size_t message_len = strcspn(message, "\n");
    message[message_len] = '\0';

    // Generate a demonstration key and nonce
    crypto_aead_xchacha20poly1305_ietf_keygen(key);

    randombytes_buf(nonce, sizeof(nonce));

    // Encrypt
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
        ciphertext,
        &ciphertext_len,
        (unsigned char *)message,
        (unsigned long long)message_len,
        NULL,
        0,
        NULL,
        nonce,
        key
    ) != 0) {
        printf("Encryption failed.\n");
        return 1;
    }

    printf("\nEncrypted ciphertext:\n");
    print_hex(ciphertext, ciphertext_len);

    printf("\nNonce:\n");
    print_hex(nonce, sizeof(nonce));

    // Decrypt
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
        decrypted,
        &decrypted_len,
        NULL,
        ciphertext,
        ciphertext_len,
        NULL,
        0,
        nonce,
        key
    ) != 0) {
        printf("Decryption failed or ciphertext was modified.\n");
        sodium_memzero(key, sizeof(key));
        return 1;
    }

    decrypted[decrypted_len] = '\0';

    printf("\nDecrypted message:\n%s\n", decrypted);

    sodium_memzero(key, sizeof(key));

    return 0;
}
