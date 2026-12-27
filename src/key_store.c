#define _POSIX_C_SOURCE 200809L

#include "key_store.h"

#include "entropy.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void clear_memory(void *memory, size_t length)
{
    volatile unsigned char *cursor = (volatile unsigned char *)memory;
    size_t index;

    for (index = 0U; index < length; index++) {
        cursor[index] = 0U;
    }
}

static int set_error(char *error, size_t error_size, const char *message)
{
    if (error != NULL && error_size > 0U) {
        (void)snprintf(error, error_size, "%s", message);
    }
    return 0;
}

static int write_all(int descriptor, const unsigned char *data, size_t length)
{
    size_t offset = 0U;

    while (offset < length) {
        ssize_t count = write(descriptor, data + offset, length - offset);

        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (count == 0) {
            return 0;
        }
        offset += (size_t)count;
    }
    return 1;
}

static int ensure_private_directory(const char *path, char *error, size_t error_size)
{
    struct stat info;

    if (mkdir(path, S_IRWXU) != 0 && errno != EEXIST) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot create %s: %s", path, strerror(errno));
        }
        return 0;
    }

    if (lstat(path, &info) != 0 || !S_ISDIR(info.st_mode) || S_ISLNK(info.st_mode)) {
        return set_error(error, error_size, "key storage path is not a real directory");
    }
    if (info.st_uid != geteuid()) {
        return set_error(error, error_size, "key storage directory is not owned by this user");
    }
    if ((info.st_mode & 0077) != 0 && chmod(path, S_IRWXU) != 0) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot restrict permissions on %s: %s",
                           path, strerror(errno));
        }
        return 0;
    }

    if (lstat(path, &info) != 0 || !S_ISDIR(info.st_mode) ||
        (info.st_mode & 0077) != 0 || info.st_uid != geteuid()) {
        return set_error(error, error_size, "key storage directory permissions are not private");
    }
    return 1;
}

static int build_paths(unsigned int bits,
                       char *directory,
                       size_t directory_size,
                       char *key_path,
                       size_t key_path_size,
                       char *error,
                       size_t error_size)
{
    const char *home = getenv("HOME");
    int dir_written;
    int key_written;

    if (home == NULL || *home == '\0') {
        return set_error(error, error_size, "HOME is not set; cannot locate ~/.gauntlet");
    }

    dir_written = snprintf(directory, directory_size, "%s/.gauntlet", home);
    if (dir_written < 0 || (size_t)dir_written >= directory_size) {
        return set_error(error, error_size, "key storage directory path is too long");
    }

    key_written = snprintf(key_path, key_path_size, "%s/gauntlet-%u.key", directory, bits);
    if (key_written < 0 || (size_t)key_written >= key_path_size) {
        return set_error(error, error_size, "key file path is too long");
    }
    return 1;
}

static int read_key_file(const char *path,
                         size_t expected_length,
                         unsigned char key[GAUNTLET_KEY_MAX_BYTES],
                         char *error,
                         size_t error_size)
{
    unsigned char temporary[GAUNTLET_KEY_MAX_BYTES + 1U];
    struct stat info;
    size_t used = 0U;
    int descriptor;
    int flags = O_RDONLY;

#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    descriptor = open(path, flags);
    if (descriptor < 0) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot open key file %s: %s", path, strerror(errno));
        }
        return 0;
    }

    if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 0077) != 0) {
        (void)close(descriptor);
        return set_error(error, error_size, "key file must be a private regular file owned by this user");
    }

    while (used < sizeof(temporary)) {
        ssize_t count = read(descriptor, temporary + used, sizeof(temporary) - used);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(descriptor);
            clear_memory(temporary, sizeof(temporary));
            if (error != NULL && error_size > 0U) {
                (void)snprintf(error, error_size, "cannot read key file %s: %s", path, strerror(errno));
            }
            return 0;
        }
        if (count == 0) {
            break;
        }
        used += (size_t)count;
    }
    (void)close(descriptor);

    if (used != expected_length) {
        clear_memory(temporary, sizeof(temporary));
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size,
                           "key file %s has %zu bytes; expected %zu", path, used, expected_length);
        }
        return 0;
    }

    (void)memcpy(key, temporary, expected_length);
    clear_memory(temporary, sizeof(temporary));
    return 1;
}

static int write_new_key(const char *path,
                         const unsigned char *key,
                         size_t key_length,
                         char *error,
                         size_t error_size)
{
    int descriptor;
    int success = 0;
    int flags = O_WRONLY | O_CREAT | O_EXCL;

#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    descriptor = open(path, flags, S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot create key file %s: %s", path, strerror(errno));
        }
        return 0;
    }

    if (fchmod(descriptor, S_IRUSR | S_IWUSR) == 0 &&
        write_all(descriptor, key, key_length) && fsync(descriptor) == 0) {
        success = 1;
    }
    if (close(descriptor) != 0) {
        success = 0;
    }
    if (!success) {
        (void)unlink(path);
        return set_error(error, error_size, "failed to write the new key file");
    }
    return 1;
}

int gauntlet_key_load(unsigned int key_size_bits,
                      int create_if_missing,
                      unsigned char key[GAUNTLET_KEY_MAX_BYTES],
                      size_t *key_length,
                      char *resolved_path,
                      size_t resolved_path_size,
                      int *was_created,
                      int *was_imported,
                      char *error,
                      size_t error_size)
{
    char directory[4096];
    char key_path[4096];
    struct stat info;
    size_t wanted_length;

    if (key == NULL || key_length == NULL || resolved_path == NULL || resolved_path_size == 0U) {
        return set_error(error, error_size, "invalid key-store arguments");
    }
    if (key_size_bits != 128U && key_size_bits != 192U && key_size_bits != 256U) {
        return set_error(error, error_size, "key size must be 128, 192, or 256 bits");
    }
    wanted_length = (size_t)key_size_bits / 8U;
    *key_length = 0U;
    clear_memory(key, GAUNTLET_KEY_MAX_BYTES);
    if (was_created != NULL) {
        *was_created = 0;
    }
    if (was_imported != NULL) {
        *was_imported = 0;
    }

    if (!build_paths(key_size_bits, directory, sizeof(directory), key_path, sizeof(key_path),
                     error, error_size)) {
        return 0;
    }

    if (lstat(key_path, &info) == 0) {
        if (!ensure_private_directory(directory, error, error_size)) {
            return 0;
        }
        if (!read_key_file(key_path, wanted_length, key, error, error_size)) {
            return 0;
        }
        *key_length = wanted_length;
        if (snprintf(resolved_path, resolved_path_size, "%s", key_path) >= (int)resolved_path_size) {
            clear_memory(key, GAUNTLET_KEY_MAX_BYTES);
            *key_length = 0U;
            return set_error(error, error_size, "resolved key path buffer is too small");
        }
        return 1;
    }
    if (errno != ENOENT) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot inspect key path %s: %s", key_path, strerror(errno));
        }
        return 0;
    }

    /* Import the original project-local key when its size matches the selection. */
    if (lstat("./gauntlet.key", &info) == 0) {
        if (!S_ISREG(info.st_mode) || S_ISLNK(info.st_mode) ||
            info.st_uid != geteuid() || (info.st_mode & 0077) != 0) {
            return set_error(error, error_size,
                             "./gauntlet.key must be a private regular file owned by this user");
        }

        if (info.st_size == (off_t)wanted_length) {
            unsigned char legacy_key[GAUNTLET_KEY_MAX_BYTES] = {0};

            if (!read_key_file("./gauntlet.key", wanted_length, legacy_key,
                               error, error_size)) {
                clear_memory(legacy_key, sizeof(legacy_key));
                return 0;
            }
            if (!ensure_private_directory(directory, error, error_size) ||
                !write_new_key(key_path, legacy_key, wanted_length, error, error_size)) {
                clear_memory(legacy_key, sizeof(legacy_key));
                return 0;
            }
            (void)memcpy(key, legacy_key, wanted_length);
            clear_memory(legacy_key, sizeof(legacy_key));
            *key_length = wanted_length;
            if (was_imported != NULL) {
                *was_imported = 1;
            }
            if (snprintf(resolved_path, resolved_path_size, "%s", key_path) >= (int)resolved_path_size) {
                clear_memory(key, GAUNTLET_KEY_MAX_BYTES);
                *key_length = 0U;
                return set_error(error, error_size, "resolved key path buffer is too small");
            }
            return 1;
        }

        /* A valid legacy key of another size is not a match; create/use the selected size. */
        if (info.st_size != 16 && info.st_size != 24 && info.st_size != 32) {
            return set_error(error, error_size, "./gauntlet.key has an unsupported byte length");
        }
    } else if (errno != ENOENT) {
        if (error != NULL && error_size > 0U) {
            (void)snprintf(error, error_size, "cannot inspect ./gauntlet.key: %s", strerror(errno));
        }
        return 0;
    }

    if (!create_if_missing) {
        return set_error(error, error_size, "no matching key exists in ~/.gauntlet or ./gauntlet.key");
    }

    if (!ensure_private_directory(directory, error, error_size)) {
        return 0;
    }

    if (!gauntlet_entropy_fill(key, wanted_length)) {
        clear_memory(key, GAUNTLET_KEY_MAX_BYTES);
        return set_error(error, error_size, "Linux getrandom() could not provide key material");
    }
    if (!write_new_key(key_path, key, wanted_length, error, error_size)) {
        clear_memory(key, GAUNTLET_KEY_MAX_BYTES);
        return 0;
    }

    *key_length = wanted_length;
    if (was_created != NULL) {
        *was_created = 1;
    }
    if (snprintf(resolved_path, resolved_path_size, "%s", key_path) >= (int)resolved_path_size) {
        clear_memory(key, GAUNTLET_KEY_MAX_BYTES);
        *key_length = 0U;
        return set_error(error, error_size, "resolved key path buffer is too small");
    }
    return 1;
}
