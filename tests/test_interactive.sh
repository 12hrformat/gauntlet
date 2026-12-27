#!/bin/sh
set -eu

PROGRAM=$(realpath "${1:-./gauntlet}")
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT HUP INT TERM

HOME_DIR="$TEMP_DIR/home"
WORK_DIR="$TEMP_DIR/work"
mkdir -m 700 "$HOME_DIR" "$WORK_DIR"

cd "$WORK_DIR"

ENCRYPT_OUTPUT=$(HOME="$HOME_DIR" "$PROGRAM" <<'INPUT'
1
hi this is a test
256
0
INPUT
)

printf '%s\n' "$ENCRYPT_OUTPUT" | grep -F "Plaintext bytes as hex (17 bytes):" >/dev/null
printf '%s\n' "$ENCRYPT_OUTPUT" | grep -F "6869207468697320697320612074657374" >/dev/null
printf '%s\n' "$ENCRYPT_OUTPUT" | grep -F "No matching key found. Generated a new key:" >/dev/null

ENVELOPE=$(printf '%s\n' "$ENCRYPT_OUTPUT" | awk '/Experimental encrypted envelope \(hex\)/ { getline; print; exit }')
if [ -z "$ENVELOPE" ]; then
    echo "Could not capture encrypted envelope" >&2
    exit 1
fi

KEY_FILE="$HOME_DIR/.gauntlet/gauntlet-256.key"
[ -f "$KEY_FILE" ]
[ "$(stat -c '%a' "$KEY_FILE")" = "600" ]
[ "$(wc -c < "$KEY_FILE" | tr -d ' ')" = "32" ]

DECRYPT_OUTPUT=$(HOME="$HOME_DIR" "$PROGRAM" <<INPUT
2
$ENVELOPE
0
INPUT
)
printf '%s\n' "$DECRYPT_OUTPUT" | grep -F "Decrypted bytes (UNVERIFIED; no authentication is implemented):" >/dev/null
printf '%s\n' "$DECRYPT_OUTPUT" | grep -F "hi this is a test" >/dev/null

REUSE_OUTPUT=$(HOME="$HOME_DIR" "$PROGRAM" <<'INPUT'
1
second message
256
0
INPUT
)
printf '%s\n' "$REUSE_OUTPUT" | grep -F "Found existing key:" >/dev/null

printf '[PASS] interactive text encryption, automatic key creation, decryption, and key reuse\n'
