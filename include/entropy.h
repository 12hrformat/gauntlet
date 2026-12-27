#ifndef GAUNTLET_ENTROPY_H
#define GAUNTLET_ENTROPY_H

#include <stddef.h>

/* Fill a buffer using the Linux kernel random-number source. */
int gauntlet_entropy_fill(void *buffer, size_t length);

#endif
