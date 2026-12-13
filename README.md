# Cryptography Labs (Rust)

Small Rust programs for the selected cryptography lab assignments. The project has no third-party crate dependencies.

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

You can check that all programs compile with:

```bash
cargo check --offline
```

## Programs

| Binary | Contents |
| --- | --- |
| `lab_7_8` | AES-128 encryption, round-by-round state output, and file input. By default it reads `input.txt` and writes hexadecimal ciphertext to `ciphertext.txt`. Optional arguments set input and output paths. |
| `lab_9` | RSA key generation, encryption and decryption; fast modular exponentiation; textbook exercises 9.2–9.4. Press Enter at prompts to use the sample values. |
| `lab_10` | Menu for LCG, BBS, RC4, and ANSI X9.17-style PRNG using AES EDE. |
| `lab_11` | Diffie–Hellman primitive-root check and a man-in-the-middle example. |
| `lab_12` | ElGamal examples, 64-bit safe-prime generation with Miller–Rabin, text block encryption, and the multiplicative homomorphism example. |
| `lab_13` | Elliptic-curve point arithmetic and ECC ElGamal encryption/decryption over a small prime field. |# Cryptography Labs (Rust)

Small Rust programs for the selected cryptography lab assignments. The project has no third-party crate dependencies.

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

The program prompts for an AES-128 key. Press Enter to use its sample key. It applies PKCS#7 padding and writes the ciphertext as hexadecimal text.

### Notes

- Lab 10 and Lab 12 use randomly selected values in some demonstrations, so those outputs change between runs.
- The small RSA and ECC parameters are for learning and demonstration only.
- Lab 12 uses `/dev/urandom` for random bytes on Linux. Its fallback source is only intended for demonstration.
