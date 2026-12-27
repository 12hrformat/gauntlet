# Stage 01 design notes

## Scope

Stage 01 deliberately implements configuration and user interaction only. It does not implement a cipher, key generation, nonce handling, or authentication.

## Configuration model

The application creates a configuration in this order:

1. Apply built-in defaults.
2. Load the selected configuration file, if it exists.
3. Apply command-line overrides.

`--reset-config` skips loading the file and begins with defaults. Combine it with `--save-config` to persist the defaults.

## Experimental parameters

- `key_size`: currently accepts 128, 192, or 256 as a planned master-key size.
- `rounds`: currently accepts 8 through 64 as a planned round count.
- `output_format`: controls the planned ciphertext representation.
- `verbosity`: reserves quiet, normal, and debug output levels.
- `interface_mode`: selects the default startup interface.

These settings are stored and validated but have no cryptographic effect yet.

## Next stages

Before implementing a custom cipher, specify its block transform, key schedule, padding or message framing, nonce requirements, and authentication design. The design must include a security review plan and known-answer test vectors. A reversible Feistel construction alone is not evidence of secure encryption.
