use std::io::{self, Write};

fn mod_pow(mut base: u128, mut exp: u128, modulus: u128) -> u128 {
    assert!(modulus > 0);
    let mut result = 1 % modulus;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * base % modulus;
        }
        base = base * base % modulus;
        exp >>= 1;
    }
    result
}
fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}
fn is_prime(n: u128) -> bool {
    if n < 2 {
        return false;
    }
    let mut d = 2u128;
    while d <= n / d {
        if n % d == 0 {
            return false;
        }
        d += 1;
    }
    true
}
fn inverse(a: i128, m: i128) -> Option<i128> {
    let (mut old_r, mut r) = (a, m);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
    }
    if old_r != 1 {
        None
    } else {
        Some(old_s.rem_euclid(m))
    }
}
fn rsa(p: u128, q: u128, e: u128, m: u128) -> Result<(u128, u128, u128, u128, u128), String> {
    if !is_prime(p) || !is_prime(q) || p == q {
        return Err("p and q must be distinct prime numbers".into());
    }
    let n = p * q;
    let phi = (p - 1) * (q - 1);
    if m >= n {
        return Err("message must be smaller than n".into());
    }
    if e <= 1 || e >= phi || gcd(e, phi) != 1 {
        return Err("e must satisfy 1 < e < phi(n) and gcd(e,phi(n))=1".into());
    }
    let d = inverse(e as i128, phi as i128).ok_or("e has no inverse modulo phi")? as u128;
    let c = mod_pow(m, e, n);
    let decoded = mod_pow(c, d, n);
    Ok((n, phi, d, c, decoded))
}
fn read_num(prompt: &str, default: u128) -> u128 {
    loop {
        print!("{prompt} [{default}]: ");
        let _ = io::stdout().flush();
        let mut s = String::new();
        if io::stdin().read_line(&mut s).is_err() {
            continue;
        }
        if s.trim().is_empty() {
            return default;
        }
        if let Ok(n) = s.trim().parse() {
            return n;
        }
        println!("Enter a nonnegative integer.");
    }
}
fn run_custom_rsa() {
    println!("\nTask 1: RSA key generation, encryption, and decryption");
    let p = read_num("Prime p", 17);
    let q = read_num("Prime q", 11);
    let e = read_num("Public exponent e", 7);
    let m = read_num("Message M (< n)", 88);
    match rsa(p,q,e,m) { Ok((n,phi,d,c,decoded))=>println!("n=pq={n}\nphi(n)={phi}\nPublic key (e,n)=({e},{n})\nPrivate key (d,n)=({d},{n})\nCiphertext C=M^e mod n={c}\nDecrypted M=C^d mod n={decoded}"), Err(err)=>println!("Invalid parameters: {err}") }
}
fn run_modexp() {
    println!("\nTask 2: fast modular exponentiation");
    let a = read_num("Base a", 7);
    let b = read_num("Exponent b", 560);
    let n = read_num("Modulus n", 561);
    if n > 1 {
        println!("{a}^{b} mod {n} = {}", mod_pow(a, b, n));
    } else {
        println!("Modulus must be greater than one.");
    }
}
fn run_textbook_problems() {
    println!("\nTask 3: textbook problems 9.2, 9.3, and 9.4");
    for (label, p, q, e, m) in [
        ("9.2(a)", 3, 7, 5, 10),
        ("9.2(b)", 5, 13, 5, 8),
        ("9.2(c)", 7, 17, 11, 11),
        ("9.2(d)", 7, 13, 11, 2),
        ("9.2(e)", 17, 23, 9, 7),
    ] {
        let (n, phi, d, c, decoded) = rsa(p, q, e, m).expect("valid textbook example");
        println!("{label}: p={p}, q={q}, n={n}, phi={phi}, e={e}, d={d}, M={m}, C={c}, decrypted={decoded}");
    }
    let (p, q, e, c) = (7u128, 11u128, 13u128, 20u128);
    let n = p * q;
    let phi = (p - 1) * (q - 1);
    let d = inverse(e as i128, phi as i128).unwrap() as u128;
    println!(
        "9.3: factor n=77 as 7*11; phi=60; d=37; M=20^37 mod 77 = {}",
        mod_pow(c, d, n)
    );
    let (p, q, e, n) = (43u128, 67u128, 65u128, 2881u128);
    let phi = (p - 1) * (q - 1);
    let d = inverse(e as i128, phi as i128).unwrap() as u128;
    println!("9.4: p={p}, q={q}, phi={phi}, e={e}, d={d}; private key (d,n)=({d},{n})");
}
fn main() {
    run_custom_rsa();
    run_modexp();
    run_textbook_problems();
}
