#ifndef GAUNTLET_CONFIG_H
#define GAUNTLET_CONFIG_H

#include <stddef.h>

typedef enum {
    OUTPUT_HEX = 0,
    OUTPUT_BINARY
} output_format_t;

typedef enum {
    VERBOSITY_QUIET = 0,
    VERBOSITY_NORMAL,
    VERBOSITY_DEBUG
} verbosity_t;

typedef enum {
    INTERFACE_INTERACTIVE = 0,
    INTERFACE_CLI,
    INTERFACE_BOTH
} interface_mode_t;

typedef struct {
    unsigned int key_size_bits;
    unsigned int rounds;
    output_format_t output_format;
    verbosity_t verbosity;
    interface_mode_t interface_mode;
} gauntlet_config_t;

typedef enum {
    CONFIG_LOAD_OK = 0,
    CONFIG_LOAD_NOT_FOUND,
    CONFIG_LOAD_ERROR
} config_load_result_t;

void config_set_defaults(gauntlet_config_t *config);
int config_validate(const gauntlet_config_t *config, char *error, size_t error_size);
config_load_result_t config_load_file(const char *path,
                                      gauntlet_config_t *config,
                                      char *error,
                                      size_t error_size);
int config_save_file(const char *path,
                     const gauntlet_config_t *config,
                     char *error,
                     size_t error_size);
void config_print(const gauntlet_config_t *config);

const char *config_output_format_name(output_format_t value);
const char *config_verbosity_name(verbosity_t value);
const char *config_interface_name(interface_mode_t value);

#endif
