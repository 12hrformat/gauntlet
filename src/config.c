#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_error(char *error, size_t error_size, const char *message)
{
    if (error != NULL && error_size > 0U) {
        (void)snprintf(error, error_size, "%s", message);
    }
}

static char *trim(char *text)
{
    char *end;

    while (isspace((unsigned char)*text)) {
        text++;
    }

    if (*text == '\0') {
        return text;
    }

    end = text + strlen(text) - 1U;
    while (end > text && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }

    return text;
}

static int parse_unsigned(const char *text, unsigned int *value)
{
    char *end = NULL;
    unsigned long parsed;

    errno = 0;
    parsed = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed > 1000000UL) {
        return 0;
    }

    *value = (unsigned int)parsed;
    return 1;
}

void config_set_defaults(gauntlet_config_t *config)
{
    if (config == NULL) {
        return;
    }

    config->key_size_bits = 256U;
    config->rounds = 32U;
    config->output_format = OUTPUT_HEX;
    config->verbosity = VERBOSITY_NORMAL;
    config->interface_mode = INTERFACE_BOTH;
}

int config_validate(const gauntlet_config_t *config, char *error, size_t error_size)
{
    if (config == NULL) {
        set_error(error, error_size, "configuration pointer is null");
        return 0;
    }

    if (config->key_size_bits != 128U &&
        config->key_size_bits != 192U &&
        config->key_size_bits != 256U) {
        set_error(error, error_size, "key_size must be 128, 192, or 256");
        return 0;
    }

    if (config->rounds < 8U || config->rounds > 64U) {
        set_error(error, error_size, "rounds must be between 8 and 64");
        return 0;
    }

    if (config->output_format != OUTPUT_HEX &&
        config->output_format != OUTPUT_BINARY) {
        set_error(error, error_size, "invalid output_format value");
        return 0;
    }

    if (config->verbosity != VERBOSITY_QUIET &&
        config->verbosity != VERBOSITY_NORMAL &&
        config->verbosity != VERBOSITY_DEBUG) {
        set_error(error, error_size, "invalid verbosity value");
        return 0;
    }

    if (config->interface_mode != INTERFACE_INTERACTIVE &&
        config->interface_mode != INTERFACE_CLI &&
        config->interface_mode != INTERFACE_BOTH) {
        set_error(error, error_size, "invalid interface_mode value");
        return 0;
    }

    set_error(error, error_size, "");
    return 1;
}

static int apply_setting(gauntlet_config_t *config,
                         const char *key,
                         const char *value,
                         char *error,
                         size_t error_size)
{
    unsigned int parsed;

    if (strcmp(key, "key_size") == 0) {
        if (!parse_unsigned(value, &parsed)) {
            set_error(error, error_size, "key_size must be an integer");
            return 0;
        }
        config->key_size_bits = parsed;
        return 1;
    }

    if (strcmp(key, "rounds") == 0) {
        if (!parse_unsigned(value, &parsed)) {
            set_error(error, error_size, "rounds must be an integer");
            return 0;
        }
        config->rounds = parsed;
        return 1;
    }

    if (strcmp(key, "output_format") == 0) {
        if (strcmp(value, "hex") == 0) {
            config->output_format = OUTPUT_HEX;
            return 1;
        }
        if (strcmp(value, "binary") == 0) {
            config->output_format = OUTPUT_BINARY;
            return 1;
        }
        set_error(error, error_size, "output_format must be 'hex' or 'binary'");
        return 0;
    }

    if (strcmp(key, "verbosity") == 0) {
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
        set_error(error, error_size, "verbosity must be 'quiet', 'normal', or 'debug'");
        return 0;
    }

    if (strcmp(key, "interface_mode") == 0) {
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
        set_error(error, error_size, "interface_mode must be 'interactive', 'cli', or 'both'");
        return 0;
    }

    set_error(error, error_size, "unknown configuration key");
    return 0;
}

config_load_result_t config_load_file(const char *path,
                                      gauntlet_config_t *config,
                                      char *error,
                                      size_t error_size)
{
    FILE *file;
    char line[256];
    unsigned int line_number = 0U;
    gauntlet_config_t candidate;

    if (path == NULL || config == NULL) {
        set_error(error, error_size, "invalid path or configuration pointer");
        return CONFIG_LOAD_ERROR;
    }

    file = fopen(path, "r");
    if (file == NULL) {
        if (errno == ENOENT) {
            set_error(error, error_size, "");
            return CONFIG_LOAD_NOT_FOUND;
        }
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot open '%s': %s", path, strerror(errno));
        }
        return CONFIG_LOAD_ERROR;
    }

    candidate = *config;

    while (fgets(line, sizeof(line), file) != NULL) {
        char *entry;
        char *equals;
        char *key;
        char *value;

        line_number++;
        if (strchr(line, '\n') == NULL && !feof(file)) {
            (void)fclose(file);
            if (error != NULL && error_size > 0U) {
                (void)snprintf(error, error_size, "line %u is too long", line_number);
            }
            return CONFIG_LOAD_ERROR;
        }

        entry = trim(line);
        if (*entry == '\0' || *entry == '#') {
            continue;
        }

        equals = strchr(entry, '=');
        if (equals == NULL) {
            (void)fclose(file);
            if (error != NULL && error_size > 0U) {
                (void)snprintf(error, error_size, "line %u is missing '='", line_number);
            }
            return CONFIG_LOAD_ERROR;
        }

        *equals = '\0';
        key = trim(entry);
        value = trim(equals + 1);

        if (*key == '\0' || *value == '\0' ||
            !apply_setting(&candidate, key, value, error, error_size)) {
            char detail[160];
            if (error != NULL && error_size > 0U) {
                (void)snprintf(detail, sizeof(detail), "%s", error[0] != '\0' ? error : "empty key or value");
                (void)snprintf(error, error_size, "line %u: %s", line_number, detail);
            }
            (void)fclose(file);
            return CONFIG_LOAD_ERROR;
        }
    }

    if (ferror(file)) {
        (void)fclose(file);
        set_error(error, error_size, "error while reading configuration file");
        return CONFIG_LOAD_ERROR;
    }

    (void)fclose(file);

    if (!config_validate(&candidate, error, error_size)) {
        return CONFIG_LOAD_ERROR;
    }

    *config = candidate;
    set_error(error, error_size, "");
    return CONFIG_LOAD_OK;
}

int config_save_file(const char *path,
                     const gauntlet_config_t *config,
                     char *error,
                     size_t error_size)
{
    FILE *file;

    if (path == NULL || !config_validate(config, error, error_size)) {
        if (path == NULL) {
            set_error(error, error_size, "configuration path is null");
        }
        return 0;
    }

    file = fopen(path, "w");
    if (file == NULL) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot write '%s': %s", path, strerror(errno));
        }
        return 0;
    }

    (void)fprintf(file,
                  "# Gauntlet user configuration\n"
                  "# These are experimental engine settings, not security guarantees.\n"
                  "key_size = %u\n"
                  "rounds = %u\n"
                  "output_format = %s\n"
                  "verbosity = %s\n"
                  "interface_mode = %s\n",
                  config->key_size_bits,
                  config->rounds,
                  config_output_format_name(config->output_format),
                  config_verbosity_name(config->verbosity),
                  config_interface_name(config->interface_mode));

    if (fclose(file) != 0) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "error closing '%s': %s", path, strerror(errno));
        }
        return 0;
    }

    set_error(error, error_size, "");
    return 1;
}

const char *config_output_format_name(output_format_t value)
{
    switch (value) {
        case OUTPUT_HEX: return "hex";
        case OUTPUT_BINARY: return "binary";
        default: return "unknown";
    }
}

const char *config_verbosity_name(verbosity_t value)
{
    switch (value) {
        case VERBOSITY_QUIET: return "quiet";
        case VERBOSITY_NORMAL: return "normal";
        case VERBOSITY_DEBUG: return "debug";
        default: return "unknown";
    }
}

const char *config_interface_name(interface_mode_t value)
{
    switch (value) {
        case INTERFACE_INTERACTIVE: return "interactive";
        case INTERFACE_CLI: return "cli";
        case INTERFACE_BOTH: return "both";
        default: return "unknown";
    }
}

void config_print(const gauntlet_config_t *config)
{
    if (config == NULL) {
        return;
    }

    printf("\nGauntlet configuration\n");
    printf("----------------------\n");
    printf("Master key size : %u bits\n", config->key_size_bits);
    printf("Rounds          : %u\n", config->rounds);
    printf("Output format   : %s\n", config_output_format_name(config->output_format));
    printf("Verbosity       : %s\n", config_verbosity_name(config->verbosity));
    printf("Interface       : %s\n", config_interface_name(config->interface_mode));
    printf("Block size      : 128 bits (fixed in this prototype)\n");
    printf("Cipher status   : experimental single-block transform only\n\n");
}
