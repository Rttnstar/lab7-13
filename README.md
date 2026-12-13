# Cryptography Labs

## Requirements

- Rust and Cargo

## Run

Open a terminal in this directory and run the lab you need:

```bash
cargo run --offline --bin lab_7_8
cargo run --offline --bin lab_9
cargo run --offline --bin lab_10
cargo run --offline --bin lab_11
cargo run --offline --bin lab_12
cargo run --offline --bin lab_13
```

### AES file arguments

Run AES with the default files:

```bash
cargo run --offline --bin lab_7_8
```

Or provide an input path and an output path:

```bash
cargo run --offline --bin lab_7_8 -- plaintext.txt encrypted.hex
```

The program prompts for an AES-128 key. Press Enter to use its sample key.
