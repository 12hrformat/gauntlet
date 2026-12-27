# Gauntlet — Stage 03

Gauntlet v0.3.0-stage03 is an experimental C project for learning how cryptographic components fit together. Stage 03 adds an interactive text workflow, automatic local key discovery/creation, a 12-byte random nonce, and a counter-mode message wrapper around the custom 128-bit Feistel block transform.

> **Security warning:** Gauntlet's cipher and message format are custom, unaudited, and unauthenticated. They are not suitable for real messages, files, credentials, or other secrets. The counter-mode wrapper supports arbitrary-length text but does not detect tampering. Round-trip tests are correctness tests, not evidence of cryptographic security. Use a reviewed authenticated-encryption library for anything important.

## Requirements

- Linux with the `getrandom()` system call (Arch Linux is supported)
- GCC or Clang
- GNU Make

No external cryptographic library is used. The kernel supplies random bytes through `getrandom()`; Gauntlet implements the experimental block transform and message wrapper itself.

## Build and test

```sh
make
make test
```

Remove generated files:

```sh
make clean
```

## Interactive message workflow

Start Gauntlet:

```sh
./gauntlet
```

Choose **Encrypt a message**, enter a line of text, and choose 128, 192, or 256 bits. Press Enter to use the configured default key size. Gauntlet prints the UTF-8 input bytes as hexadecimal before encrypting.

For the selected key size, Gauntlet looks for a key in:

```text
~/.gauntlet/gauntlet-128.key
~/.gauntlet/gauntlet-192.key
~/.gauntlet/gauntlet-256.key
```

If a matching key does not exist, Gauntlet creates `~/.gauntlet/` with owner-only directory permissions and generates a key using Linux `getrandom()`. Key files are created with mode `0600`. The original project-local `./gauntlet.key` is detected and imported into `~/.gauntlet/` when its byte length matches the chosen key size. It is not deleted from the project directory.

Gauntlet prints the complete message envelope as hexadecimal. Copy the entire line. Choose **Decrypt a message** and paste the envelope to recover the message. The envelope stores its format marker, key size, round count, nonce, and ciphertext length, so decryption reads those settings from the envelope and looks up the matching local key. Decryption does not create a replacement key if the original key is missing.

The key size is selected per key file. The round count comes from the saved Gauntlet configuration at encryption time and is embedded in the envelope for decryption.

## Message envelope format

The current experimental format is:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 bytes | Magic/version marker `GNT1` |
| 4 | 2 bytes | Master-key size in bits, big-endian |
| 6 | 1 byte | Round count |
| 7 | 1 byte | Nonce length (12) |
| 8 | 12 bytes | Random nonce |
| 20 | 4 bytes | Plaintext length, big-endian |
| 24 | variable | Ciphertext bytes |

The message wrapper uses a counter-style construction: the nonce and a 32-bit big-endian counter form each 128-bit input block; the custom block transform encrypts that block to produce a keystream, which is XORed with message bytes. The last partial block is handled without padding.

**This is not authenticated encryption.** Changing ciphertext bits changes the corresponding decrypted plaintext bits, and the application cannot reliably detect tampering or a wrong key. The format is an educational stepping stone only. Do not use it to protect real data.

## Configuration defaults

| Setting | Default | Allowed values | Current effect |
|---|---:|---|---|
| Master key size | 256 bits | 128, 192, 256 | Selects the local key file used for encryption |
| Rounds | 32 | 8–64 | Controls the experimental block transform |
| Output format | `hex` | `hex`, `binary` | Controls block CLI output representation |
| Verbosity | `normal` | `quiet`, `normal`, `debug` | Controls non-secret status output |
| Interface mode | `both` | `interactive`, `cli`, `both` | Controls normal startup |
| Block size | 128 bits | Fixed | Internal block width |

These are experimental parameters, not security levels. More rounds or a larger key do not make this custom construction safe.

## Existing block-level commands

The earlier single-block commands remain available for primitive testing:

```sh
./gauntlet keygen --out ./temporary.key --key-size 256
./gauntlet encrypt-block --key-file ./temporary.key --input 00112233445566778899aabbccddeeff
./gauntlet decrypt-block --key-file ./temporary.key --input YOUR_32_HEX_CHARACTER_CIPHERTEXT
```

They operate on exactly one 16-byte block and do not use the interactive key store.

## Experimental construction

- Block width: 128 bits, split into two 64-bit halves.
- Structure: custom Feistel network.
- Master-key sizes: 128, 192, or 256 bits.
- Round count: configurable from 8 through 64.
- Round-key derivation and round function: custom non-cryptographic mixing operations.
- Message wrapper: nonce-plus-counter keystream XOR, without authentication.

The round function uses a SplitMix-style integer avalanche finalizer. That is not a cryptographic pseudorandom function or hash. The construction has not received cryptanalysis.

## Tests

`make test` runs configuration tests, block-cipher regression and round-trip tests, message envelope round-trip tests, key-store tests, CLI tests, and an interactive encrypt/decrypt integration test. These tests establish basic program behaviour, not security.

## CI

GitHub Actions runs `make` and `make test` on pushes and pull requests. The workflow can publish the Linux executable as a short-lived workflow artifact.
