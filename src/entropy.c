#define _GNU_SOURCE

#include "entropy.h"

#include <errno.h>
#include <stddef.h>
#include <sys/random.h>

int gauntlet_entropy_fill(void *buffer, size_t length)
{
    unsigned char *cursor = (unsigned char *)buffer;
    size_t remaining = length;

    if (buffer == NULL && length != 0U) {
        return 0;
    }

    while (remaining > 0U) {
        ssize_t received = getrandom(cursor, remaining, 0U);

        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (received == 0) {
            return 0;
        }

        cursor += (size_t)received;
        remaining -= (size_t)received;
    }

    return 1;
}
