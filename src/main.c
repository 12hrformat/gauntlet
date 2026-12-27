#define _POSIX_C_SOURCE 200809L

#include "config.h"
#include "crypto_cli.h"
#include "message_ui.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define GAUNTLET_VERSION "0.3.0-stage03"
#define INPUT_SIZE 128U
#define PATH_BUFFER_SIZE 4096U

static int read_line(const char *prompt, char *buffer, size_t buffer_size)
{
    size_t length;
    int ch;

    if (prompt != NULL) {
        (void)printf("%s", prompt);
        (void)fflush(stdout);
    }

    if (fgets(buffer, (int)buffer_size, stdin) == NULL) {
        return 0;
    }

    length = strcspn(buffer, "\n");
    if (buffer[length] == '\n') {
        buffer[length] = '\0';
    } else {
        while ((ch = getchar()) != '\n' && ch != EOF) {
            /* Discard the remainder of an overlong input line. */
        }
    }

    if (length > 0U && buffer[length - 1U] == '\r') {
        buffer[length - 1U] = '\0';
    }

    return 1;
}

static int parse_unsigned_input(const char *text, unsigned int *value)
{
    char *end = NULL;
    unsigned long parsed;

    while (isspace((unsigned char)*text)) {
        text++;
    }

    errno = 0;
    parsed = strtoul(text, &end, 10);
    if (errno != 0 || end == text || parsed > 1000000UL) {
        return 0;
    }

    while (isspace((unsigned char)*end)) {
        end++;
    }

    if (*end != '\0') {
        return 0;
    }

    *value = (unsigned int)parsed;
    return 1;
}

static int ensure_one_directory(const char *path)
{
    struct stat info;

    if (mkdir(path, 0700) == 0) {
        return 1;
    }

    if (errno == EEXIST && stat(path, &info) == 0 && S_ISDIR(info.st_mode)) {
        return 1;
    }

    return 0;
}

static int ensure_parent_directories(const char *file_path)
{
    char *copy;
    char *last_slash;
    char *cursor;
    size_t length;
    int success = 1;

    if (file_path == NULL) {
        return 0;
    }

    length = strlen(file_path);
    copy = malloc(length + 1U);
    if (copy == NULL) {
        return 0;
    }
    (void)memcpy(copy, file_path, length + 1U);

    last_slash = strrchr(copy, '/');
    if (last_slash == NULL) {
        free(copy);
        return 1;
    }
    if (last_slash == copy) {
        last_slash[1] = '\0';
    } else {
        *last_slash = '\0';
    }

    cursor = copy + (copy[0] == '/' ? 1 : 0);
    while (*cursor != '\0') {
        if (*cursor == '/') {
            *cursor = '\0';
            if (*copy != '\0' && strcmp(copy, ".") != 0 && !ensure_one_directory(copy)) {
                success = 0;
                break;
            }
            *cursor = '/';
        }
        cursor++;
    }

    if (success && strcmp(copy, "/") != 0 && strcmp(copy, ".") != 0 &&
        !ensure_one_directory(copy)) {
        success = 0;
    }

    free(copy);
    return success;
}

static int get_default_config_path(char *path, size_t path_size)
{
    const char *base = getenv("XDG_CONFIG_HOME");
    const char *home;
    int written;

    if (base == NULL || *base == '\0') {
        home = getenv("HOME");
        if (home == NULL || *home == '\0') {
            base = ".";
            written = snprintf(path, path_size, "%s/.config/gauntlet/config.conf", base);
        } else {
            written = snprintf(path, path_size, "%s/.config/gauntlet/config.conf", home);
        }
    } else {
        written = snprintf(path, path_size, "%s/gauntlet/config.conf", base);
    }

    return written >= 0 && (size_t)written < path_size;
}

static void print_banner(void)
{
    (void)printf("==========================================\n");
    (void)printf("               GAUNTLET\n");
    (void)printf("       Experimental C cryptography project\n");
    (void)printf("             %s\n", GAUNTLET_VERSION);
    (void)printf("==========================================\n");
}

static void print_help(const char *program)
{
    (void)printf("Usage: %s [options]\n\n", program);
    (void)printf("Interactive text encryption/decryption and an experimental custom transform are available.\n");
    (void)printf("The custom cipher and message wrapper are unauthenticated and must not protect real data.\n\n");
    (void)printf("Options:\n");
    (void)printf("  --help                  Show this help\n");
    (void)printf("  --version               Show version\n");
    (void)printf("  --config PATH           Use a specific configuration file\n");
    (void)printf("  --key-size BITS         Set 128, 192, or 256\n");
    (void)printf("  --rounds COUNT          Set 8 through 64\n");
    (void)printf("  --format hex|binary     Select output representation\n");
    (void)printf("  --verbosity LEVEL       quiet, normal, or debug\n");
    (void)printf("  --interface MODE        interactive, cli, or both\n");
    (void)printf("  --show-config           Print effective configuration\n");
    (void)printf("  --save-config           Save effective configuration\n");
    (void)printf("  --reset-config          Start from built-in defaults\n\n");
    (void)printf("Interactive message workflow:\n");
    (void)printf("  %s                  Start the encrypt/decrypt menu\n", program);
    (void)printf("  %s keygen --out KEYFILE [--key-size 128|192|256]\n", program);
    (void)printf("  %s encrypt-block --key-file KEYFILE --input 32_HEX_CHARS [--rounds N]\n", program);
    (void)printf("  %s decrypt-block --key-file KEYFILE --input 32_HEX_CHARS [--rounds N]\n\n", program);
    (void)printf("Examples:\n");
    (void)printf("  %s\n", program);
    (void)printf("  %s --key-size 192 --rounds 40 --show-config\n", program);
    (void)printf("  %s --reset-config --save-config\n", program);
}

static int set_option_value(gauntlet_config_t *config,
                            const char *option,
                            const char *value,
                            char *error,
                            size_t error_size)
{
    unsigned int number;

    if (strcmp(option, "--key-size") == 0) {
        if (!parse_unsigned_input(value, &number) ||
            (number != 128U && number != 192U && number != 256U)) {
            (void)snprintf(error, error_size, "--key-size must be 128, 192, or 256");
            return 0;
        }
        config->key_size_bits = number;
        return 1;
    }

    if (strcmp(option, "--rounds") == 0) {
        if (!parse_unsigned_input(value, &number) || number < 8U || number > 64U) {
            (void)snprintf(error, error_size, "--rounds must be between 8 and 64");
            return 0;
        }
        config->rounds = number;
        return 1;
    }

    if (strcmp(option, "--format") == 0) {
        if (strcmp(value, "hex") == 0) {
            config->output_format = OUTPUT_HEX;
            return 1;
        }
        if (strcmp(value, "binary") == 0) {
            config->output_format = OUTPUT_BINARY;
            return 1;
        }
        (void)snprintf(error, error_size, "--format must be 'hex' or 'binary'");
        return 0;
    }

    if (strcmp(option, "--verbosity") == 0) {
        if (strcmp(value, "quiet") == 0) {
            config->verbosity = VERBOSITY_QUIET;
            return 1;
        }
        if (strcmp(value, "normal") == 0) {
            config->verbosity = VERBOSITY_NORMAL;
            return 1;
        }
        if (strcmp(value, "debug") == 0) {
            config->verbosity = VERBOSITY_DEBUG;
            return 1;
        }
        (void)snprintf(error, error_size, "--verbosity must be quiet, normal, or debug");
        return 0;
    }

    if (strcmp(option, "--interface") == 0) {
        if (strcmp(value, "interactive") == 0) {
            config->interface_mode = INTERFACE_INTERACTIVE;
            return 1;
        }
        if (strcmp(value, "cli") == 0) {
            config->interface_mode = INTERFACE_CLI;
            return 1;
        }
        if (strcmp(value, "both") == 0) {
            config->interface_mode = INTERFACE_BOTH;
            return 1;
        }
        (void)snprintf(error, error_size, "--interface must be interactive, cli, or both");
        return 0;
    }

    (void)snprintf(error, error_size, "unknown option: %s", option);
    return 0;
}

static int prompt_setting(gauntlet_config_t *config, unsigned int choice)
{
    char input[INPUT_SIZE];
    unsigned int number;

    switch (choice) {
        case 1U:
            if (!read_line("Key size (128/192/256): ", input, sizeof(input)) ||
                !parse_unsigned_input(input, &number) ||
                (number != 128U && number != 192U && number != 256U)) {
                (void)puts("Invalid key size. No change made.");
                return 0;
            }
            config->key_size_bits = number;
            break;

        case 2U:
            if (!read_line("Rounds (8-64): ", input, sizeof(input)) ||
                !parse_unsigned_input(input, &number) || number < 8U || number > 64U) {
                (void)puts("Invalid round count. No change made.");
                return 0;
            }
            config->rounds = number;
            break;

        case 3U:
            (void)puts("1. Hexadecimal\n2. Binary");
            if (!read_line("Output format: ", input, sizeof(input))) {
                return 0;
            }
            if (strcmp(input, "1") == 0 || strcmp(input, "hex") == 0) {
                config->output_format = OUTPUT_HEX;
            } else if (strcmp(input, "2") == 0 || strcmp(input, "binary") == 0) {
                config->output_format = OUTPUT_BINARY;
            } else {
                (void)puts("Invalid format. No change made.");
                return 0;
            }
            break;

        case 4U:
            (void)puts("1. Quiet\n2. Normal\n3. Debug");
            if (!read_line("Verbosity: ", input, sizeof(input))) {
                return 0;
            }
            if (strcmp(input, "1") == 0 || strcmp(input, "quiet") == 0) {
                config->verbosity = VERBOSITY_QUIET;
            } else if (strcmp(input, "2") == 0 || strcmp(input, "normal") == 0) {
                config->verbosity = VERBOSITY_NORMAL;
            } else if (strcmp(input, "3") == 0 || strcmp(input, "debug") == 0) {
                config->verbosity = VERBOSITY_DEBUG;
            } else {
                (void)puts("Invalid verbosity. No change made.");
                return 0;
            }
            break;

        case 5U:
            (void)puts("1. Interactive\n2. CLI\n3. Both");
            if (!read_line("Interface mode: ", input, sizeof(input))) {
                return 0;
            }
            if (strcmp(input, "1") == 0 || strcmp(input, "interactive") == 0) {
                config->interface_mode = INTERFACE_INTERACTIVE;
            } else if (strcmp(input, "2") == 0 || strcmp(input, "cli") == 0) {
                config->interface_mode = INTERFACE_CLI;
            } else if (strcmp(input, "3") == 0 || strcmp(input, "both") == 0) {
                config->interface_mode = INTERFACE_BOTH;
            } else {
                (void)puts("Invalid interface mode. No change made.");
                return 0;
            }
            break;

        default:
            return 0;
    }

    (void)puts("Setting updated in memory.");
    return 1;
}

static void settings_menu(gauntlet_config_t *config)
{
    char input[INPUT_SIZE];
    unsigned int choice;

    for (;;) {
        (void)puts("\n--------------- SETTINGS ---------------");
        (void)printf("1. Master key size  : %u bits\n", config->key_size_bits);
        (void)printf("2. Cipher rounds    : %u\n", config->rounds);
        (void)printf("3. Output format    : %s\n", config_output_format_name(config->output_format));
        (void)printf("4. Verbosity        : %s\n", config_verbosity_name(config->verbosity));
        (void)printf("5. Interface        : %s\n", config_interface_name(config->interface_mode));
        (void)puts("0. Back");

        if (!read_line("Select setting: ", input, sizeof(input))) {
            return;
        }
        if (!parse_unsigned_input(input, &choice)) {
            (void)puts("Enter a number from 0 to 5.");
            continue;
        }
        if (choice == 0U) {
            return;
        }
        if (choice >= 1U && choice <= 5U) {
            (void)prompt_setting(config, choice);
        } else {
            (void)puts("Invalid selection.");
        }
    }
}

static int save_current_config(const char *path, const gauntlet_config_t *config)
{
    char error[256] = {0};

    if (!ensure_parent_directories(path)) {
        (void)fprintf(stderr, "Cannot create configuration directory for: %s\n", path);
        return 0;
    }

    if (!config_save_file(path, config, error, sizeof(error))) {
        (void)fprintf(stderr, "Could not save configuration: %s\n", error);
        return 0;
    }

    (void)printf("Configuration saved to %s\n", path);
    return 1;
}

static void interactive_menu(gauntlet_config_t *config, const char *config_path)
{
    char input[INPUT_SIZE];
    unsigned int choice;

    print_banner();
    (void)puts("WARNING: Gauntlet's custom cipher is experimental and unauthenticated.");
    (void)puts("Do not use it to protect real secrets or important files.");

    for (;;) {
        (void)puts("\n[1] Encrypt a message");
        (void)puts("[2] Decrypt a message");
        (void)puts("[3] View configuration");
        (void)puts("[4] Settings");
        (void)puts("[5] Save configuration");
        (void)puts("[6] Reset defaults (in memory)");
        (void)puts("[0] Exit");

        if (!read_line("\nGauntlet> ", input, sizeof(input))) {
            (void)putchar('\n');
            return;
        }

        if (!parse_unsigned_input(input, &choice)) {
            (void)puts("Invalid selection.");
            continue;
        }

        switch (choice) {
            case 1U:
                gauntlet_message_ui_encrypt(config);
                break;
            case 2U:
                gauntlet_message_ui_decrypt();
                break;
            case 3U:
                config_print(config);
                break;
            case 4U:
                settings_menu(config);
                break;
            case 5U:
                (void)save_current_config(config_path, config);
                break;
            case 6U:
                config_set_defaults(config);
                (void)puts("Defaults restored in memory. Save to make them persistent.");
                break;
            case 0U:
                (void)puts("Gauntlet closed.");
                return;
            default:
                (void)puts("Invalid selection.");
                break;
        }
    }
}

int main(int argc, char **argv)
{
    int crypto_handled = 0;
    int crypto_result = crypto_cli_dispatch(argc, argv, &crypto_handled);

    if (crypto_handled) {
        return crypto_result;
    }

    gauntlet_config_t config;
    char config_path[PATH_BUFFER_SIZE];
    char error[256] = {0};
    int reset_config = 0;
    int show_config = 0;
    int save_config = 0;
    int help_requested = 0;
    int version_requested = 0;
    int i;
    config_load_result_t load_result;

    if (!get_default_config_path(config_path, sizeof(config_path))) {
        (void)fprintf(stderr, "Default configuration path is too long.\n");
        return 1;
    }

    /* Find --config before loading so option order does not affect the path. */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc) {
                (void)fprintf(stderr, "--config requires a path.\n");
                return 2;
            }
            if (snprintf(config_path, sizeof(config_path), "%s", argv[i + 1]) >= (int)sizeof(config_path)) {
                (void)fprintf(stderr, "Configuration path is too long.\n");
                return 2;
            }
            i++;
        } else if (strcmp(argv[i], "--reset-config") == 0) {
            reset_config = 1;
        }
    }

    config_set_defaults(&config);
    if (!reset_config) {
        load_result = config_load_file(config_path, &config, error, sizeof(error));
        if (load_result == CONFIG_LOAD_ERROR) {
            (void)fprintf(stderr, "Configuration error: %s\n", error);
            return 2;
        }
    }

    for (i = 1; i < argc; i++) {
        const char *option = argv[i];

        if (strcmp(option, "--config") == 0) {
            i++;
            continue;
        }
        if (strcmp(option, "--reset-config") == 0) {
            continue;
        }
        if (strcmp(option, "--help") == 0) {
            help_requested = 1;
            continue;
        }
        if (strcmp(option, "--version") == 0) {
            version_requested = 1;
            continue;
        }
        if (strcmp(option, "--show-config") == 0) {
            show_config = 1;
            continue;
        }
        if (strcmp(option, "--save-config") == 0) {
            save_config = 1;
            continue;
        }

        if (strcmp(option, "--key-size") == 0 ||
            strcmp(option, "--rounds") == 0 ||
            strcmp(option, "--format") == 0 ||
            strcmp(option, "--verbosity") == 0 ||
            strcmp(option, "--interface") == 0) {
            if (i + 1 >= argc) {
                (void)fprintf(stderr, "%s requires a value.\n", option);
                return 2;
            }
            if (!set_option_value(&config, option, argv[i + 1], error, sizeof(error))) {
                (void)fprintf(stderr, "Option error: %s\n", error);
                return 2;
            }
            i++;
            continue;
        }

        (void)fprintf(stderr, "Unknown option: %s\nUse --help for usage.\n", option);
        return 2;
    }

    if (!config_validate(&config, error, sizeof(error))) {
        (void)fprintf(stderr, "Invalid configuration: %s\n", error);
        return 2;
    }

    if (help_requested) {
        print_help(argv[0]);
        return 0;
    }
    if (version_requested) {
        (void)printf("Gauntlet %s\n", GAUNTLET_VERSION);
        return 0;
    }

    if (save_config && !save_current_config(config_path, &config)) {
        return 1;
    }

    if (show_config || argc > 1) {
        config_print(&config);
        if (!show_config && !save_config) {
            (void)puts("Tip: use --show-config to print settings or --save-config to persist them.");
        }
        return 0;
    }

    if (config.interface_mode == INTERFACE_CLI) {
        config_print(&config);
        (void)puts("Interactive startup is disabled. Use --help for command-line options.");
        return 0;
    }

    interactive_menu(&config, config_path);
    return 0;
}
