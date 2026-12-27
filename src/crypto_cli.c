#define _POSIX_C_SOURCE 200809L

#include "crypto_cli.h"

#include "cipher.h"
#include "config.h"
#include "entropy.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KEY_BUFFER_MAX 32U
#define KEY_BUFFER_EXTRA 1U
#define HEX_BLOCK_LENGTH (GAUNTLET_BLOCK_BYTES * 2U)

static void secure_clear(void *memory, size_t length)
{
    volatile unsigned char *cursor = (volatile unsigned char *)memory;
    size_t index;

    for (index = 0U; index < length; index++) {
        cursor[index] = 0U;
    }
}

static int parse_unsigned(const char *text, unsigned int *value)
{
    char *end = NULL;
    unsigned long parsed;

    if (text == NULL || value == NULL || *text == '\0' || *text == '-') {
        return 0;
    }

    errno = 0;
    parsed = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed > 1000000UL) {
        return 0;
    }

    *value = (unsigned int)parsed;
    return 1;
}

static int make_default_config_path(char *path, size_t path_size)
{
    const char *base = getenv("XDG_CONFIG_HOME");
    const char *home;
    int result;

    if (base != NULL && *base != '\0') {
        result = snprintf(path, path_size, "%s/gauntlet/config.conf", base);
    } else {
        home = getenv("HOME");
        if (home == NULL || *home == '\0') {
            result = snprintf(path, path_size, "./.config/gauntlet/config.conf");
        } else {
            result = snprintf(path, path_size, "%s/.config/gauntlet/config.conf", home);
        }
    }

    return result >= 0 && (size_t)result < path_size;
}

static int load_command_config(int argc,
                               char **argv,
                               gauntlet_config_t *config,
                               char *error,
                               size_t error_size)
{
    char path[4096];
    int index;
    config_load_result_t result;

    if (!make_default_config_path(path, sizeof(path))) {
        (void)snprintf(error, error_size, "default configuration path is too long");
        return 0;
    }

    for (index = 2; index < argc; index++) {
        if (strcmp(argv[index], "--config") == 0) {
            if (index + 1 >= argc) {
                (void)snprintf(error, error_size, "--config requires a path");
                return 0;
            }
            if (snprintf(path, sizeof(path), "%s", argv[index + 1]) >= (int)sizeof(path)) {
                (void)snprintf(error, error_size, "configuration path is too long");
                return 0;
            }
            index++;
        }
    }

    config_set_defaults(config);
    result = config_load_file(path, config, error, error_size);
    if (result == CONFIG_LOAD_ERROR) {
        return 0;
    }
    return 1;
}

static int write_all(int descriptor, const unsigned char *data, size_t length)
{
    size_t written = 0U;

    while (written < length) {
        ssize_t result = write(descriptor, data + written, length - written);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (result == 0) {
            return 0;
        }
        written += (size_t)result;
    }

    return 1;
}

static int generate_key_file(const char *path, size_t key_length)
{
    unsigned char key[KEY_BUFFER_MAX];
    int descriptor;
    int success = 0;

    if (!gauntlet_entropy_fill(key, key_length)) {
        (void)fprintf(stderr, "Could not obtain random bytes from the operating system.\n");
        secure_clear(key, sizeof(key));
        return 0;
    }

    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        (void)fprintf(stderr, "Could not create key file '%s': %s\n", path, strerror(errno));
        secure_clear(key, sizeof(key));
        return 0;
    }

    if (fchmod(descriptor, S_IRUSR | S_IWUSR) == 0 &&
        write_all(descriptor, key, key_length) && fsync(descriptor) == 0) {
        success = 1;
    } else {
        (void)fprintf(stderr, "Could not write key file '%s': %s\n", path, strerror(errno));
    }

    if (close(descriptor) != 0) {
        success = 0;
    }
    if (!success) {
        (void)unlink(path);
    }

    secure_clear(key, sizeof(key));
    return success;
}

static int read_key_file(const char *path, unsigned char key[KEY_BUFFER_MAX], size_t *key_length)
{
    unsigned char temporary[KEY_BUFFER_MAX + KEY_BUFFER_EXTRA];
    struct stat file_info;
    size_t used = 0U;
    int descriptor;
    int open_flags = O_RDONLY;

#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
    descriptor = open(path, open_flags);
    if (descriptor < 0) {
        (void)fprintf(stderr, "Could not open key file '%s': %s\n", path, strerror(errno));
        return 0;
    }
    if (fstat(descriptor, &file_info) != 0 || !S_ISREG(file_info.st_mode)) {
        (void)fprintf(stderr, "Key path must refer to a regular file.\n");
        (void)close(descriptor);
        return 0;
    }
    if ((file_info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        (void)fprintf(stderr, "Key file permissions are too open; run chmod 600 '%s'.\n", path);
        (void)close(descriptor);
        return 0;
    }

    while (used < sizeof(temporary)) {
        ssize_t received = read(descriptor, temporary + used, sizeof(temporary) - used);

        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)fprintf(stderr, "Could not read key file '%s': %s\n", path, strerror(errno));
            (void)close(descriptor);
            secure_clear(temporary, sizeof(temporary));
            return 0;
        }
        if (received == 0) {
            break;
        }
        used += (size_t)received;
    }
    (void)close(descriptor);

    if (used != 16U && used != 24U && used != 32U) {
        (void)fprintf(stderr,
                      "Key file must contain exactly 16, 24, or 32 raw bytes; found %zu bytes (or more).\n",
                      used);
        secure_clear(temporary, sizeof(temporary));
        return 0;
    }

    (void)memcpy(key, temporary, used);
    *key_length = used;
    secure_clear(temporary, sizeof(temporary));
    return 1;
}

static int hex_nibble(char character)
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

static int parse_block_hex(const char *hex, unsigned char block[GAUNTLET_BLOCK_BYTES])
{
    size_t index;

    if (hex == NULL || strlen(hex) != HEX_BLOCK_LENGTH) {
        return 0;
    }

    for (index = 0U; index < GAUNTLET_BLOCK_BYTES; index++) {
        int high = hex_nibble(hex[index * 2U]);
        int low = hex_nibble(hex[index * 2U + 1U]);

        if (high < 0 || low < 0) {
            return 0;
        }
        block[index] = (unsigned char)((unsigned int)high * 16U + (unsigned int)low);
    }

    return 1;
}

static void print_block_hex(const unsigned char block[GAUNTLET_BLOCK_BYTES])
{
    size_t index;

    for (index = 0U; index < GAUNTLET_BLOCK_BYTES; index++) {
        (void)printf("%02x", (unsigned int)block[index]);
    }
    (void)putchar('\n');
}

static void print_crypto_usage(const char *program)
{
    (void)printf("Gauntlet experimental block-cipher commands\n\n");
    (void)printf("Usage:\n");
    (void)printf("  %s keygen --out KEYFILE [--key-size 128|192|256] [--config PATH]\n", program);
    (void)printf("  %s encrypt-block --key-file KEYFILE --input 32_HEX_CHARS [--rounds N] [--format hex|binary] [--config PATH]\n", program);
    (void)printf("  %s decrypt-block --key-file KEYFILE --input 32_HEX_CHARS [--rounds N] [--format hex|binary] [--config PATH]\n", program);
    (void)printf("\nThe block input is exactly 16 bytes (32 hexadecimal characters).\n");
    (void)printf("This is an educational block transform, not secure message/file encryption.\n");
}

static int parse_command_options(int argc,
                                 char **argv,
                                 gauntlet_config_t *config,
                                 const char **key_path,
                                 const char **input_hex,
                                 const char **output_path,
                                 int keygen_command)
{
    int index;
    char error[256] = {0};

    for (index = 2; index < argc; index++) {
        const char *option = argv[index];
        const char *value;
        unsigned int number;

        if (strcmp(option, "--config") == 0) {
            index++;
            continue;
        }
        if (index + 1 >= argc) {
            (void)fprintf(stderr, "%s requires a value.\n", option);
            return 0;
        }
        value = argv[++index];

        if (strcmp(option, "--key-size") == 0 && keygen_command) {
            if (!parse_unsigned(value, &number) ||
                (number != 128U && number != 192U && number != 256U)) {
                (void)fprintf(stderr, "--key-size must be 128, 192, or 256.\n");
                return 0;
            }
            config->key_size_bits = number;
        } else if (strcmp(option, "--rounds") == 0 && !keygen_command) {
            if (!parse_unsigned(value, &number) || number < 8U || number > 64U) {
                (void)fprintf(stderr, "--rounds must be between 8 and 64.\n");
                return 0;
            }
            config->rounds = number;
        } else if (strcmp(option, "--key-file") == 0 && !keygen_command) {
            *key_path = value;
        } else if (strcmp(option, "--input") == 0 && !keygen_command) {
            *input_hex = value;
        } else if (strcmp(option, "--format") == 0 && !keygen_command) {
            if (strcmp(value, "hex") == 0) {
                config->output_format = OUTPUT_HEX;
            } else if (strcmp(value, "binary") == 0) {
                config->output_format = OUTPUT_BINARY;
            } else {
                (void)fprintf(stderr, "--format must be 'hex' or 'binary'.\n");
                return 0;
            }
        } else if (strcmp(option, "--verbosity") == 0 && !keygen_command) {
            if (strcmp(value, "quiet") == 0) {
                config->verbosity = VERBOSITY_QUIET;
            } else if (strcmp(value, "normal") == 0) {
                config->verbosity = VERBOSITY_NORMAL;
            } else if (strcmp(value, "debug") == 0) {
                config->verbosity = VERBOSITY_DEBUG;
            } else {
                (void)fprintf(stderr, "--verbosity must be quiet, normal, or debug.\n");
                return 0;
            }
        } else if (strcmp(option, "--out") == 0 && keygen_command) {
            *output_path = value;
        } else {
            (void)snprintf(error, sizeof(error), "unsupported option for %s: %s", argv[1], option);
            (void)fprintf(stderr, "%s\n", error);
            return 0;
        }
    }

    if (!config_validate(config, error, sizeof(error))) {
        (void)fprintf(stderr, "Invalid configuration: %s\n", error);
        return 0;
    }
    return 1;
}

static int run_keygen(const char *program, int argc, char **argv)
{
    gauntlet_config_t config;
    const char *output_path = NULL;
    const char *unused_key_path = NULL;
    const char *unused_input = NULL;
    char error[256] = {0};
    size_t key_length;

    if (!load_command_config(argc, argv, &config, error, sizeof(error))) {
        (void)fprintf(stderr, "Configuration error: %s\n", error);
        return 2;
    }
    if (!parse_command_options(argc, argv, &config, &unused_key_path,
                               &unused_input, &output_path, 1)) {
        print_crypto_usage(program);
        return 2;
    }
    if (output_path == NULL) {
        (void)fprintf(stderr, "keygen requires --out PATH.\n");
        print_crypto_usage(program);
        return 2;
    }

    key_length = (size_t)config.key_size_bits / 8U;
    if (!generate_key_file(output_path, key_length)) {
        return 1;
    }

    (void)printf("Generated %u-bit experimental key: %s\n",
                 config.key_size_bits, output_path);
    (void)puts("File permissions: 0600. Keep this file private and back it up securely.");
    (void)puts("This key is for Gauntlet's educational cipher only, not real-world protection.");
    return 0;
}

static int run_block_command(const char *program, int argc, char **argv, int encrypting)
{
    gauntlet_config_t config;
    const char *key_path = NULL;
    const char *input_hex = NULL;
    const char *unused_output_path = NULL;
    unsigned char key[KEY_BUFFER_MAX] = {0};
    unsigned char input[GAUNTLET_BLOCK_BYTES] = {0};
    unsigned char output[GAUNTLET_BLOCK_BYTES] = {0};
    size_t key_length = 0U;
    gauntlet_cipher_t cipher;
    char error[256] = {0};
    int operation_ok;

    (void)memset(&cipher, 0, sizeof(cipher));

    if (!load_command_config(argc, argv, &config, error, sizeof(error))) {
        (void)fprintf(stderr, "Configuration error: %s\n", error);
        return 2;
    }
    if (!parse_command_options(argc, argv, &config, &key_path,
                               &input_hex, &unused_output_path, 0)) {
        print_crypto_usage(program);
        return 2;
    }
    if (key_path == NULL || input_hex == NULL) {
        (void)fprintf(stderr, "%s requires --key-file and --input.\n", argv[1]);
        print_crypto_usage(program);
        return 2;
    }
    if (!parse_block_hex(input_hex, input)) {
        (void)fprintf(stderr, "--input must be exactly 32 hexadecimal characters (16 bytes).\n");
        return 2;
    }
    if (!read_key_file(key_path, key, &key_length)) {
        return 1;
    }
    if (!gauntlet_cipher_init(&cipher, key, key_length, config.rounds)) {
        (void)fprintf(stderr, "Could not initialize the experimental cipher.\n");
        secure_clear(key, sizeof(key));
        return 1;
    }

    if (encrypting) {
        operation_ok = gauntlet_encrypt_block(&cipher, input, output);
    } else {
        operation_ok = gauntlet_decrypt_block(&cipher, input, output);
    }

    if (!operation_ok) {
        (void)fprintf(stderr, "Block operation failed.\n");
        gauntlet_cipher_clear(&cipher);
        secure_clear(key, sizeof(key));
        return 1;
    }

    if (config.output_format == OUTPUT_BINARY) {
        if (fwrite(output, 1U, sizeof(output), stdout) != sizeof(output)) {
            (void)fprintf(stderr, "Could not write binary output.\n");
            operation_ok = 0;
        }
    } else {
        (void)printf(encrypting ? "Ciphertext block (hex): " : "Plaintext block (hex): ");
        print_block_hex(output);
    }

    if (config.verbosity == VERBOSITY_DEBUG && config.output_format == OUTPUT_HEX) {
        (void)fprintf(stderr, "Algorithm: experimental 128-bit Feistel prototype\n");
        (void)fprintf(stderr, "Master key size: %zu bits\n", key_length * 8U);
        (void)fprintf(stderr, "Rounds: %u\n", config.rounds);
        (void)fprintf(stderr, "No authentication or message mode is implemented.\n");
    }

    gauntlet_cipher_clear(&cipher);
    secure_clear(key, sizeof(key));
    secure_clear(input, sizeof(input));
    secure_clear(output, sizeof(output));
    return operation_ok ? 0 : 1;
}

int crypto_cli_dispatch(int argc, char **argv, int *handled)
{
    if (handled == NULL) {
        return 2;
    }
    *handled = 0;

    if (argc < 2) {
        return 0;
    }

    if (strcmp(argv[1], "keygen") == 0) {
        *handled = 1;
        return run_keygen(argv[0], argc, argv);
    }
    if (strcmp(argv[1], "encrypt-block") == 0) {
        *handled = 1;
        return run_block_command(argv[0], argc, argv, 1);
    }
    if (strcmp(argv[1], "decrypt-block") == 0) {
        *handled = 1;
        return run_block_command(argv[0], argc, argv, 0);
    }

    return 0;
}
