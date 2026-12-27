CC ?= cc
CPPFLAGS ?= -Iinclude
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wstrict-prototypes
LDFLAGS ?=

APP := gauntlet
APP_SOURCES := src/main.c src/config.c src/crypto_cli.c src/cipher.c src/entropy.c src/key_store.c src/message.c src/message_ui.c
APP_OBJECTS := $(APP_SOURCES:.c=.o)
TEST_CONFIG := test_config
TEST_CIPHER := test_cipher
TEST_MESSAGE := test_message
TEST_KEY_STORE := test_key_store

.PHONY: all clean test

all: $(APP)

$(APP): $(APP_OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(APP_OBJECTS)

src/%.o: src/%.c include/config.h include/cipher.h include/entropy.h include/crypto_cli.h include/key_store.h include/message.h include/message_ui.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(TEST_CONFIG): tests/test_config.c src/config.c include/config.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_config.c src/config.c

$(TEST_CIPHER): tests/test_cipher.c src/cipher.c include/cipher.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_cipher.c src/cipher.c

$(TEST_MESSAGE): tests/test_message.c src/message.c src/cipher.c src/entropy.c include/message.h include/cipher.h include/entropy.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_message.c src/message.c src/cipher.c src/entropy.c

$(TEST_KEY_STORE): tests/test_key_store.c src/key_store.c src/entropy.c include/key_store.h include/entropy.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_key_store.c src/key_store.c src/entropy.c

test: $(APP) $(TEST_CONFIG) $(TEST_CIPHER) $(TEST_MESSAGE) $(TEST_KEY_STORE)
	./$(TEST_CONFIG)
	./$(TEST_CIPHER)
	./$(TEST_MESSAGE)
	./$(TEST_KEY_STORE)
	./tests/test_cli.sh ./$(APP)
	./tests/test_interactive.sh ./$(APP)

clean:
	rm -f $(APP) $(TEST_CONFIG) $(TEST_CIPHER) $(TEST_MESSAGE) $(TEST_KEY_STORE) $(APP_OBJECTS) tests/.gauntlet-test-config.conf
