#!/bin/sh
set -eu

PROGRAM=${1:-./gauntlet}
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT HUP INT TERM

assert_equal() {
    if [ "$1" != "$2" ]; then
        printf 'Expected: %s\nActual:   %s\n' "$2" "$1" >&2
        exit 1
    fi
}

for bits in 128 192 256; do
    key_file="$TEMP_DIR/key-${bits}.bin"
    "$PROGRAM" keygen --key-size "$bits" --out "$key_file" >/dev/null

    key_size=$(wc -c < "$key_file" | tr -d ' ')
    assert_equal "$key_size" "$((bits / 8))"

    key_mode=$(stat -c '%a' "$key_file")
    assert_equal "$key_mode" "600"

    encrypted_line=$("$PROGRAM" encrypt-block \
        --key-file "$key_file" \
        --input 00112233445566778899aabbccddeeff)
    ciphertext=$(printf '%s\n' "$encrypted_line" | awk '{print $4}')

    decrypted_line=$("$PROGRAM" decrypt-block \
        --key-file "$key_file" \
        --input "$ciphertext")
    plaintext=$(printf '%s\n' "$decrypted_line" | awk '{print $4}')

    assert_equal "$plaintext" "00112233445566778899aabbccddeeff"
done

# The key generator must refuse to overwrite an existing key.
if "$PROGRAM" keygen --out "$TEMP_DIR/key-256.bin" >/dev/null 2>&1; then
    echo "keygen unexpectedly overwrote an existing key file" >&2
    exit 1
fi

# Binary mode must write exactly one 16-byte block and decrypt correctly.
"$PROGRAM" encrypt-block \
    --key-file "$TEMP_DIR/key-256.bin" \
    --format binary \
    --input 00112233445566778899aabbccddeeff > "$TEMP_DIR/cipher.bin"

cipher_size=$(wc -c < "$TEMP_DIR/cipher.bin" | tr -d ' ')
assert_equal "$cipher_size" "16"

cipher_hex=$(od -An -tx1 -v "$TEMP_DIR/cipher.bin" | tr -d ' \n')
"$PROGRAM" decrypt-block \
    --key-file "$TEMP_DIR/key-256.bin" \
    --format binary \
    --input "$cipher_hex" > "$TEMP_DIR/plain.bin"

plain_hex=$(od -An -tx1 -v "$TEMP_DIR/plain.bin" | tr -d ' \n')
assert_equal "$plain_hex" "00112233445566778899aabbccddeeff"

if "$PROGRAM" encrypt-block --key-file "$TEMP_DIR/key-256.bin" --input invalid >/dev/null 2>&1; then
    echo "encrypt-block unexpectedly accepted malformed input" >&2
    exit 1
fi

printf '[PASS] CLI key generation, permissions, overwrite protection, and block round trips\n'
