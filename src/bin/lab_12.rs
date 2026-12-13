use std::{
    fs::File,
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};

// Lab 12, task 2: ElGamal encryption, including the requested examples.

fn mod_pow(mut base: u128, mut exponent: u128, modulus: u128) -> u128 {
    let mut result = 1 % modulus;
    base %= modulus;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = result * base % modulus;
        }
        base = base * base % modulus;
        exponent >>= 1;
    }
    result
}

fn mod_inverse(value: u128, modulus: u128) -> u128 {
    // Extended Euclid, using signed intermediates for the coefficients.
    let (mut old_r, mut r) = (value as i128, modulus as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let quotient = old_r / r;
        (old_r, r) = (r, old_r - quotient * r);
        (old_s, s) = (s, old_s - quotient * s);
    }
    assert_eq!(old_r, 1, "inverse exists only when gcd(value, modulus)=1");
    old_s.rem_euclid(modulus as i128) as u128
}

fn encrypt(message: u128, public_y: u128, alpha: u128, q: u128, k: u128) -> (u128, u128) {
    let c1 = mod_pow(alpha, k, q);
    let shared = mod_pow(public_y, k, q);
    let c2 = message * shared % q;
    (c1, c2)
}

fn decrypt(cipher: (u128, u128), private_x: u128, q: u128) -> u128 {
    let shared = mod_pow(cipher.0, private_x, q);
    cipher.1 * mod_inverse(shared, q) % q
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    if File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        u64::from_le_bytes(bytes)
    } else {
        // Fallback for systems without /dev/urandom; suitable only for this demo.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }
}

fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for small in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n == small {
            return true;
        }
        if n % small == 0 {
            return false;
        }
    }

    // Deterministic Miller-Rabin bases for all 64-bit integers.
    let mut d = n - 1;
    let mut shifts = 0;
    while d % 2 == 0 {
        d /= 2;
        shifts += 1;
    }
    for base in [2u64, 325, 9_375, 28_178, 450_775, 9_780_504, 1_795_265_022] {
        if base % n == 0 {
            continue;
        }
        let mut x = mod_pow(base as u128, d as u128, n as u128) as u64;
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut witness_passed = false;
        for _ in 1..shifts {
            x = (x as u128 * x as u128 % n as u128) as u64;
            if x == n - 1 {
                witness_passed = true;
                break;
            }
        }
        if !witness_passed {
            return false;
        }
    }
    true
}

fn make_safe_prime() -> (u64, u64) {
    loop {
        // q=2r+1; choosing prime r makes q-1 easy to factor for a primitive root test.
        let r = (random_u64() & ((1u64 << 63) - 1)) | (1u64 << 62) | 1;
        let q = 2 * r + 1;
        if is_prime(r) && is_prime(q) {
            return (q, r);
        }
    }
}

fn primitive_root_for_safe_prime(q: u64, r: u64) -> u64 {
    for g in 2..q {
        if mod_pow(g as u128, 2, q as u128) != 1 && mod_pow(g as u128, r as u128, q as u128) != 1 {
            return g;
        }
    }
    unreachable!()
}

fn random_secret(q: u64) -> u64 {
    2 + random_u64() % (q - 3)
}

fn bytes_to_number(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0, |n, b| (n << 8) | *b as u128)
}

fn number_to_bytes(mut n: u128, width: usize) -> Vec<u8> {
    let mut out = vec![0; width];
    for i in (0..width).rev() {
        out[i] = n as u8;
        n >>= 8;
    }
    out
}

fn main() {
    println!("Lab 12: ElGamal");
    let (q, alpha, public_y) = (71u128, 7u128, 3u128);

    // A1. Encrypt M=30 with k=2.
    let cipher1 = encrypt(30, public_y, alpha, q, 2);
    println!("\nA1: M=30, k=2 -> (C1,C2) = ({},{})", cipher1.0, cipher1.1);

    // A2. Find k from C1=59, then find C2 for M=30.
    let k = (1..q)
        .find(|&candidate| mod_pow(alpha, candidate, q) == 59)
        .unwrap();
    let cipher2 = encrypt(30, public_y, alpha, q, k);
    println!(
        "A2: C1=59 -> k={k}; ciphertext=({},{})",
        cipher2.0, cipher2.1
    );

    // A3. Recover Bob's private key by exhaustive search and decrypt (47,10).
    let bob_x = (1..q).find(|&x| mod_pow(alpha, x, q) == public_y).unwrap();
    let recovered = decrypt((47, 10), bob_x, q);
    println!("A3: Bob private key X={bob_x}; decrypt (47,10) -> M={recovered}");

    // A4. Reusing k reuses C1 and the shared multiplier, exposing the message ratio.
    let reused_c2 = 52u128;
    let message2 = 30 * reused_c2 % q * mod_inverse(cipher1.1, q) % q;
    println!("A4: reused k; M2 = M1*C2'/C2 mod q = {message2}");

    println!("\nGenerate a 64-bit safe prime and a primitive root (Miller-Rabin):");
    let (large_q, r) = make_safe_prime();
    let large_alpha = primitive_root_for_safe_prime(large_q, r);
    let private_x = random_secret(large_q);
    let large_y = mod_pow(large_alpha as u128, private_x as u128, large_q as u128);
    println!("q={large_q}, alpha={large_alpha}, private X={private_x}, public Y={large_y}");

    // Six-byte blocks are safely smaller than the generated 64-bit prime.
    let text = b"MUST SICT";
    let mut recovered_text = Vec::new();
    println!("Encrypt/decrypt text: MUST SICT");
    for (i, block) in text.chunks(6).enumerate() {
        let m = bytes_to_number(block);
        let k = random_secret(large_q);
        let cipher = encrypt(
            m,
            large_y as u128,
            large_alpha as u128,
            large_q as u128,
            k as u128,
        );
        let plain = decrypt(cipher, private_x as u128, large_q as u128);
        println!(
            "Block {}: M={m}, C=({},{}), decrypted={plain}",
            i + 1,
            cipher.0,
            cipher.1
        );
        recovered_text.extend(number_to_bytes(plain, block.len()));
    }
    println!(
        "Recovered text: {}",
        String::from_utf8_lossy(&recovered_text)
    );

    // ElGamal is multiplicatively homomorphic: multiplying two ciphertexts multiplies messages.
    let m1 = 30u128;
    let m2 = 5u128;
    let c1 = encrypt(
        m1,
        large_y as u128,
        large_alpha as u128,
        large_q as u128,
        random_secret(large_q) as u128,
    );
    let c2 = encrypt(
        m2,
        large_y as u128,
        large_alpha as u128,
        large_q as u128,
        random_secret(large_q) as u128,
    );
    let combined = (c1.0 * c2.0 % large_q as u128, c1.1 * c2.1 % large_q as u128);
    let product_plain = decrypt(combined, private_x as u128, large_q as u128);
    println!(
        "Homomorphic check: decrypt(C1*C2)={product_plain}, M1*M2 mod q={}",
        m1 * m2 % large_q as u128
    );
}
