# Gauntlet — Stage 01

Gauntlet is an experimental C cryptography-learning project. This archive contains **Stage 01 only**: configuration handling, an interactive settings menu, command-line configuration overrides, and configuration tests.

**There is no encryption or decryption implementation in this stage.** The key-size and round-count settings are configuration scaffolding for future experiments. They do not currently control a cipher and must not be interpreted as security guarantees.

## Requirements

- Linux (developed for Arch Linux)
- A C compiler such as GCC or Clang
- GNU Make

No external cryptographic library is used or required for Stage 01.

## Build

From the project directory:

```sh
make
```

Run the interactive menu:

```sh
./gauntlet
```

Run the configuration tests:

```sh
make test
```

Remove generated binaries and object files:

```sh
make clean
```

## Defaults

| Setting | Default | Allowed values |
|---|---:|---|
| Master key size | 256 bits | 128, 192, 256 |
| Rounds | 32 | 8–64 |
| Output format | `hex` | `hex`, `binary` |
| Verbosity | `normal` | `quiet`, `normal`, `debug` |
| Interface mode | `both` | `interactive`, `cli`, `both` |
| Block size | 128 bits | Fixed in this prototype |

These are preliminary interface defaults, not validated cipher parameters.

## Configuration file

Gauntlet looks for its user configuration at:

```text
$XDG_CONFIG_HOME/gauntlet/config.conf
```

If `XDG_CONFIG_HOME` is not set, it uses:

```text
$HOME/.config/gauntlet/config.conf
```

An example is provided at `config/gauntlet.conf.example`. The application creates missing parent directories when saving from the menu or with `--save-config`.

Example configuration:

```ini
key_size = 256
rounds = 32
output_format = hex
verbosity = normal
interface_mode = both
```

Precedence is: built-in defaults, then the configuration file, then command-line overrides.

## Command-line options

```sh
./gauntlet --help
./gauntlet --version
./gauntlet --show-config
./gauntlet --key-size 192 --rounds 40 --show-config
./gauntlet --format binary --verbosity debug --show-config
./gauntlet --reset-config --show-config
./gauntlet --reset-config --save-config
./gauntlet --config ./my-gauntlet.conf --show-config
```

Settings changed through command-line options are temporary unless `--save-config` is also supplied.

The `interface_mode` setting controls startup behavior when Gauntlet is launched without command-line options. `cli` skips the interactive menu; `interactive` and `both` start it. Command-line configuration options remain available in every mode.

## Current menu

- View configuration
- Edit key size, rounds, output format, verbosity, and interface mode
- Save configuration
- Restore built-in defaults in memory

Restoring defaults in the menu does not write the file until **Save configuration** is selected.

## Project status

| Component | Status |
|---|---|
| Configuration defaults and validation | Implemented |
| Configuration file load/save | Implemented |
| Interactive settings menu | Implemented |
| Command-line overrides | Implemented |
| Configuration tests | Implemented |
| Secure entropy and key generation | Not implemented |
| Key schedule | Not implemented |
| Feistel cipher | Not implemented |
| Message/file encryption | Not implemented |
| Decryption | Not implemented |
| Authentication | Not implemented |

## Security note

This is a learning scaffold, not an encryption program. Do not use it to protect real data. A custom cipher needs careful design, test vectors, independent review, and substantial cryptanalysis before any security claim is justified. Debug output must never expose secret key material when cryptographic functionality is added.
