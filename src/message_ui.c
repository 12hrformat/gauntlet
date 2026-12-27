#define _POSIX_C_SOURCE 200809L

#include "message_ui.h"

#include "key_store.h"
#include "message.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MESSAGE_INPUT_CAPACITY (GAUNTLET_MESSAGE_MAX_BYTES + 2U)
#define ENVELOPE_HEX_CAPACITY ((GAUNTLET_MESSAGE_HEADER_BYTES + GAUNTLET_MESSAGE_MAX_BYTES) * 2U + 2U)
#define KEY_PATH_CAPACITY 4096U

static void clear_memory(void *memory, size_t length)
{
    volatile unsigned char *cursor = (volatile unsigned char *)memory;
    size_t index;

    for (index = 0U; index < length; index++) {
        cursor[index] = 0U;
    }
}

static int read_line(const char *prompt, char *buffer, size_t capacity)
{
    size_t length;
    int character;

    if (prompt != NULL) {
        (void)printf("%s", prompt);
        (void)fflush(stdout);
    }
    if (fgets(buffer, (int)capacity, stdin) == NULL) {
        return 0;
    }

    length = strcspn(buffer, "\n");
    if (buffer[length] == '\n') {
        buffer[length] = '\0';
    } else if (!feof(stdin)) {
        while ((character = getchar()) != '\n' && character != EOF) {
            /* Drain overlong input so the next prompt starts cleanly. */
        }
        return 0;
    }

    if (length > 0U && buffer[length - 1U] == '\r') {
        buffer[length - 1U] = '\0';
    }
    return 1;
}

static void print_hex(const unsigned char *data, size_t length)
{
    size_t index;

    for (index = 0U; index < length; index++) {
        (void)printf("%02x", (unsigned int)data[index]);
    }
    (void)putchar('\n');
}


static void print_safe_text(const unsigned char *data, size_t length)
{
    size_t index;

    for (index = 0U; index < length; index++) {
        unsigned char value = data[index];

        if (value == (unsigned char)'\n') {
            (void)printf("\\n");
        } else if (value == (unsigned char)'\r') {
            (void)printf("\\r");
        } else if (value == (unsigned char)'\t') {
            (void)printf("\\t");
        } else if (value < 0x20U || value == 0x7fU) {
            (void)printf("\\x%02x", (unsigned int)value);
        } else {
            (void)putchar((int)value);
        }
    }
}

static int hex_value(char character)
{
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    return -1;
}

static int parse_hex(const char *text, unsigned char *output, size_t output_capacity, size_t *output_length)
{
    size_t text_length;
    size_t index;

    if (text == NULL || output == NULL || output_length == NULL) {
        return 0;
    }
    text_length = strlen(text);
    if ((text_length % 2U) != 0U || text_length / 2U > output_capacity) {
        return 0;
    }

    for (index = 0U; index < text_length / 2U; index++) {
        int high = hex_value(text[index * 2U]);
        int low = hex_value(text[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            clear_memory(output, output_capacity);
            return 0;
        }
        output[index] = (unsigned char)((unsigned int)high * 16U + (unsigned int)low);
    }

    *output_length = text_length / 2U;
    return 1;
}

static int parse_key_size(const char *text, unsigned int default_bits, unsigned int *bits)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || bits == NULL) {
        return 0;
    }
    if (*text == '\0') {
        *bits = default_bits;
        return 1;
    }

    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' ||
        (value != 128UL && value != 192UL && value != 256UL)) {
        return 0;
    }
    *bits = (unsigned int)value;
    return 1;
}

static void print_key_result(const char *path, unsigned int key_size_bits,
                             int was_created, int was_imported)
{
    if (was_created) {
        (void)printf("No matching key found. Generated a new key file: %s\n", path);
    } else if (was_imported) {
        (void)printf("Found ./gauntlet.key and imported it into private storage: %s\n", path);
    } else {
        (void)printf("Found existing key file: %s\n", path);
    }
    (void)printf("Using key: %s (%u-bit, %u bytes)\n",
                 path, key_size_bits, key_size_bits / 8U);
    (void)puts("Key material stays local and is stored with owner-only permissions.");
}

void gauntlet_message_ui_encrypt(const gauntlet_config_t *config)
{
    char message[MESSAGE_INPUT_CAPACITY];
    char key_size_input[32];
    char key_path[KEY_PATH_CAPACITY];
    char error[512] = {0};
    unsigned char key[GAUNTLET_KEY_MAX_BYTES] = {0};
    unsigned char *container = NULL;
    size_t key_length = 0U;
    size_t container_length = 0U;
    size_t message_length;
    unsigned int key_size_bits;
    int was_created = 0;
    int was_imported = 0;

    if (config == NULL) {
        (void)puts("No configuration is available.");
        return;
    }

    (void)puts("\n========== ENCRYPT MESSAGE ==========");
    (void)puts("Enter one line of UTF-8 text. Input is treated as bytes.");
    if (!read_line("Message: ", message, sizeof(message))) {
        (void)puts("Could not read the message or it exceeded the 4096-byte limit.");
        return;
    }

    message_length = strlen(message);
    if (message_length == 0U) {
        (void)puts("Empty messages are not accepted.");
        return;
    }

    (void)printf("Plaintext as hexadecimal (%zu bytes; display only, not encryption):\n",
                 message_length);
    print_hex((const unsigned char *)message, message_length);

    (void)printf("Key sizes: 128, 192, 256 bits. Press Enter for default (%u): ",
                 config->key_size_bits);
    (void)fflush(stdout);
    if (!read_line(NULL, key_size_input, sizeof(key_size_input)) ||
        !parse_key_size(key_size_input, config->key_size_bits, &key_size_bits)) {
        (void)puts("Invalid key size. Choose 128, 192, or 256.");
        return;
    }

    if (!gauntlet_key_load(key_size_bits, 1, key, &key_length,
                           key_path, sizeof(key_path), &was_created,
                           &was_imported, error, sizeof(error))) {
        (void)printf("Key error: %s\n", error);
        clear_memory(key, sizeof(key));
        return;
    }

    print_key_result(key_path, key_size_bits, was_created, was_imported);
    (void)printf("Encrypting %zu plaintext bytes with %u rounds...\n",
                 message_length, config->rounds);

    if (!gauntlet_message_encrypt((const unsigned char *)message, message_length,
                                  key, key_length, config->rounds,
                                  &container, &container_length)) {
        (void)puts("Encryption failed.");
        clear_memory(key, sizeof(key));
        return;
    }

    (void)puts("\nExperimental encrypted envelope (hex). Copy the entire line to decrypt:");
    print_hex(container, container_length);
    (void)printf("Envelope size: %zu bytes (%zu hex characters).\n",
                 container_length, container_length * 2U);
    (void)puts("WARNING: This custom format is unauthenticated and not safe for real secrets.");

    clear_memory(key, sizeof(key));
    clear_memory(message, sizeof(message));
    clear_memory(container, container_length);
    free(container);
}

void gauntlet_message_ui_decrypt(void)
{
    char envelope_hex[ENVELOPE_HEX_CAPACITY];
    char key_path[KEY_PATH_CAPACITY];
    char error[512] = {0};
    unsigned char envelope[GAUNTLET_MESSAGE_HEADER_BYTES + GAUNTLET_MESSAGE_MAX_BYTES];
    unsigned char key[GAUNTLET_KEY_MAX_BYTES] = {0};
    unsigned char *plaintext = NULL;
    size_t envelope_length = 0U;
    size_t key_length = 0U;
    size_t plaintext_length = 0U;
    unsigned int key_size_bits = 0U;
    unsigned int rounds = 0U;
    int was_created = 0;
    int was_imported = 0;

    (void)memset(envelope, 0, sizeof(envelope));
    (void)puts("\n========== DECRYPT MESSAGE ==========");
    (void)puts("Paste the complete Gauntlet envelope as hexadecimal.");
    if (!read_line("Ciphertext hex: ", envelope_hex, sizeof(envelope_hex))) {
        (void)puts("Could not read the envelope or it exceeded the input limit.");
        return;
    }
    if (!parse_hex(envelope_hex, envelope, sizeof(envelope), &envelope_length)) {
        (void)puts("Invalid hexadecimal input or envelope is too large.");
        return;
    }
    if (!gauntlet_message_get_metadata(envelope, envelope_length,
                                       &key_size_bits, &rounds, &plaintext_length)) {
        (void)puts("Invalid Gauntlet envelope: unsupported header, length, or version.");
        clear_memory(envelope, sizeof(envelope));
        return;
    }

    (void)printf("Envelope metadata: %u-bit key, %u rounds, %zu plaintext bytes.\n",
                 key_size_bits, rounds, plaintext_length);

    if (!gauntlet_key_load(key_size_bits, 0, key, &key_length,
                           key_path, sizeof(key_path), &was_created,
                           &was_imported, error, sizeof(error))) {
        (void)printf("Cannot decrypt: %s\n", error);
        clear_memory(envelope, sizeof(envelope));
        clear_memory(key, sizeof(key));
        return;
    }
    (void)printf("Using key: %s (%u-bit, %u bytes)\n",
                 key_path, key_size_bits, key_size_bits / 8U);
    (void)printf("Decrypting with %u rounds...\n", rounds);

    if (!gauntlet_message_decrypt(envelope, envelope_length, key, key_length,
                                  &plaintext, &plaintext_length)) {
        (void)puts("Decryption failed.");
        clear_memory(envelope, sizeof(envelope));
        clear_memory(key, sizeof(key));
        return;
    }

    (void)puts("\nDecrypted bytes (UNVERIFIED; no authentication is implemented):");
    if (plaintext_length > 0U) {
        print_safe_text(plaintext, plaintext_length);
    }
    (void)putchar('\n');
    (void)printf("Plaintext hex: ");
    print_hex(plaintext, plaintext_length);

    clear_memory(envelope, sizeof(envelope));
    clear_memory(key, sizeof(key));
    clear_memory(plaintext, plaintext_length + 1U);
    free(plaintext);
}
