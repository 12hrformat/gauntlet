# Gauntlet v0.3.0-stage03 design notes

## Interactive flow

1. User selects Encrypt or Decrypt.
2. Encryption accepts one line of UTF-8 text and displays the raw bytes as hex.
3. User selects a master-key size (128/192/256), or accepts the configured default.
4. Key storage checks `~/.gauntlet/gauntlet-<bits>.key`.
5. If the new store has no matching key, a matching legacy `./gauntlet.key` is imported. Otherwise, encryption creates a new random key in `~/.gauntlet/`.
6. Decryption reads key size and rounds from the envelope, and never silently generates a replacement key.

## Key storage

- Store directory: `$HOME/.gauntlet`, mode `0700`.
- Key files: `gauntlet-128.key`, `gauntlet-192.key`, `gauntlet-256.key`, mode `0600`.
- Key bytes are raw binary from Linux `getrandom()`.
- Creation uses exclusive file creation, preventing accidental overwrite.
- Existing keys must be regular files owned by the current user with no group/other permissions.

## Envelope

`GNT1 | key_size_u16_be | rounds_u8 | nonce_len_u8 | nonce[12] | plaintext_len_u32_be | ciphertext`

The message wrapper uses a counter-style keystream based on the current custom 128-bit Feistel transform. The nonce is generated from `getrandom()` for each message. The plaintext length is capped at 4096 bytes in this prototype.

## Known security limitations

- The Feistel round function is custom and uses a non-cryptographic integer mixer.
- The key schedule is custom and unaudited.
- The message mode is unauthenticated. Ciphertext tampering is not detected.
- Nonce management and the full message format have not been independently reviewed.
- The project is educational. Do not use it to protect real secrets or files.

The next security-related development task should not be to invent a home-grown MAC. The project should first study the requirements for authenticated encryption, nonce handling, key lifecycle, and misuse resistance. A custom authentication design must not be treated as secure without serious independent cryptanalysis.
