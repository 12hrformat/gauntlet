#define _POSIX_C_SOURCE 200809L

#include "key_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int check_key(unsigned int bits, int create, int expect_created, int expect_imported)
{
    unsigned char key[GAUNTLET_KEY_MAX_BYTES];
    size_t key_length = 0U;
    char path[4096];
    char error[512] = {0};
    int was_created = 0;
    int was_imported = 0;
    struct stat info;

    memset(key, 0, sizeof(key));
    if (!gauntlet_key_load(bits, create, key, &key_length, path, sizeof(path),
                           &was_created, &was_imported, error, sizeof(error))) {
        (void)fprintf(stderr, "key store error: %s\n", error);
        return 0;
    }
    if (key_length != (size_t)bits / 8U ||
        was_created != expect_created || was_imported != expect_imported ||
        stat(path, &info) != 0 || !S_ISREG(info.st_mode) ||
        (info.st_mode & 0777) != 0600) {
        return 0;
    }
    memset(key, 0, sizeof(key));
    return 1;
}

int main(void)
{
    char temporary[] = "/tmp/gauntlet-key-store-XXXXXX";
    char home_path[4096];
    char work_path[4096];
    char legacy_path[4096];
    unsigned char legacy_key[16];
    FILE *legacy;
    size_t index;

    if (mkdtemp(temporary) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    if (snprintf(home_path, sizeof(home_path), "%s/home", temporary) >= (int)sizeof(home_path) ||
        snprintf(work_path, sizeof(work_path), "%s/work", temporary) >= (int)sizeof(work_path) ||
        snprintf(legacy_path, sizeof(legacy_path), "%s/gauntlet.key", work_path) >= (int)sizeof(legacy_path)) {
        return 1;
    }
    if (mkdir(home_path, 0700) != 0 || mkdir(work_path, 0700) != 0 ||
        setenv("HOME", home_path, 1) != 0 || chdir(work_path) != 0) {
        perror("test setup");
        return 1;
    }

    if (!check_key(256U, 1, 1, 0) || !check_key(256U, 1, 0, 0)) {
        (void)fprintf(stderr, "[FAIL] key creation and reuse\n");
        return 1;
    }
    (void)puts("[PASS] key is created once and then reused");

    {
        unsigned char key[GAUNTLET_KEY_MAX_BYTES];
        size_t key_length = 0U;
        char path[4096];
        char error[512] = {0};
        int created = 0;
        int imported = 0;

        memset(key, 0, sizeof(key));
        if (gauntlet_key_load(192U, 0, key, &key_length, path, sizeof(path),
                              &created, &imported, error, sizeof(error))) {
            (void)fprintf(stderr, "[FAIL] missing key was unexpectedly created during decrypt lookup\n");
            return 1;
        }
        (void)puts("[PASS] decrypt lookup does not silently create a missing key");
    }

    for (index = 0U; index < sizeof(legacy_key); index++) {
        legacy_key[index] = (unsigned char)(index + 1U);
    }
    legacy = fopen(legacy_path, "wb");
    if (legacy == NULL || fwrite(legacy_key, 1U, sizeof(legacy_key), legacy) != sizeof(legacy_key) ||
        fclose(legacy) != 0 || chmod(legacy_path, 0600) != 0) {
        (void)fprintf(stderr, "[FAIL] could not prepare legacy key\n");
        return 1;
    }
    if (!check_key(128U, 1, 0, 1)) {
        (void)fprintf(stderr, "[FAIL] legacy key import\n");
        return 1;
    }
    (void)puts("[PASS] legacy ./gauntlet.key is imported into ~/.gauntlet");

    if (!check_key(192U, 1, 1, 0)) {
        (void)fprintf(stderr, "[FAIL] a legacy key of another size should not be reused\n");
        return 1;
    }
    (void)puts("[PASS] a legacy key with another size is not reused");


    (void)puts("All key-store tests passed.");
    return 0;
}
