#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CONFIG_PATH "tests/.gauntlet-test-config.conf"

static int failures = 0;

static void check(int condition, const char *description)
{
    if (condition) {
        (void)printf("[PASS] %s\n", description);
    } else {
        (void)printf("[FAIL] %s\n", description);
        failures++;
    }
}

int main(void)
{
    gauntlet_config_t config;
    gauntlet_config_t loaded;
    char error[256] = {0};
    config_load_result_t result;

    config_set_defaults(&config);
    check(config.key_size_bits == 256U, "default key size is 256 bits");
    check(config.rounds == 32U, "default rounds is 32");
    check(config.output_format == OUTPUT_HEX, "default output format is hexadecimal");
    check(config.verbosity == VERBOSITY_NORMAL, "default verbosity is normal");
    check(config.interface_mode == INTERFACE_BOTH, "default interface mode is both");
    check(config_validate(&config, error, sizeof(error)), "default configuration validates");

    config.key_size_bits = 192U;
    config.rounds = 40U;
    config.output_format = OUTPUT_BINARY;
    config.verbosity = VERBOSITY_DEBUG;
    config.interface_mode = INTERFACE_CLI;

    check(config_save_file(TEST_CONFIG_PATH, &config, error, sizeof(error)),
          "configuration can be saved");

    config_set_defaults(&loaded);
    result = config_load_file(TEST_CONFIG_PATH, &loaded, error, sizeof(error));
    check(result == CONFIG_LOAD_OK, "saved configuration can be loaded");
    check(loaded.key_size_bits == 192U, "loaded key size matches saved value");
    check(loaded.rounds == 40U, "loaded round count matches saved value");
    check(loaded.output_format == OUTPUT_BINARY, "loaded output format matches saved value");
    check(loaded.verbosity == VERBOSITY_DEBUG, "loaded verbosity matches saved value");
    check(loaded.interface_mode == INTERFACE_CLI, "loaded interface mode matches saved value");

    loaded.key_size_bits = 64U;
    check(!config_validate(&loaded, error, sizeof(error)), "unsupported key size is rejected");

    (void)remove(TEST_CONFIG_PATH);

    if (failures != 0) {
        (void)printf("\n%d test(s) failed.\n", failures);
        return EXIT_FAILURE;
    }

    (void)puts("\nAll configuration tests passed.");
    return EXIT_SUCCESS;
}
