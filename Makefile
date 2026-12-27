CC ?= cc
CPPFLAGS ?= -Iinclude
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wstrict-prototypes
LDFLAGS ?=

APP := gauntlet
APP_SOURCES := src/main.c src/config.c
APP_OBJECTS := $(APP_SOURCES:.c=.o)
TEST_APP := test_config

.PHONY: all clean test

all: $(APP)

$(APP): $(APP_OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(APP_OBJECTS)

src/%.o: src/%.c include/config.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(TEST_APP): tests/test_config.c src/config.c include/config.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_config.c src/config.c

test: $(TEST_APP)
	./$(TEST_APP)

clean:
	rm -f $(APP) $(TEST_APP) $(APP_OBJECTS) tests/.gauntlet-test-config.conf
