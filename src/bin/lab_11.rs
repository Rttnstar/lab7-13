// Lab 11, task 1: Diffie-Hellman key exchange and a man-in-the-middle demo.

fn mod_pow(mut base: u128, mut exponent: u128, modulus: u128) -> u128 {
    let mut result = 1;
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

fn prime_factors(mut number: u128) -> Vec<u128> {
    let mut factors = Vec::new();
    let mut divisor = 2;

    while divisor <= number / divisor {
        if number % divisor == 0 {
            factors.push(divisor);
            while number % divisor == 0 {
                number /= divisor;
            }
        }
        divisor += 1;
    }
    if number > 1 {
        factors.push(number);
    }
    factors
}

fn is_primitive_root(g: u128, q: u128) -> bool {
    if q < 3 || g == 0 || g >= q {
        return false;
    }

    // g primitive root mod q iff g^((q-1)/r) != 1 for every prime factor r of q-1.
    prime_factors(q - 1)
        .iter()
        .all(|&factor| mod_pow(g, (q - 1) / factor, q) != 1)
}

fn main() {
    let (q, alpha) = (71u128, 7u128);
    let (alice_secret, bob_secret) = (5u128, 12u128);

    println!("Lab 11: Diffie-Hellman and MITM demonstration");
    println!("q={q}, alpha={alpha}");
    println!("Prime factors of q-1: {:?}", prime_factors(q - 1));
    println!("alpha is primitive: {}", is_primitive_root(alpha, q));
    for exponent in [35, 14, 10] {
        println!(
            "{alpha}^{exponent} mod {q} = {}",
            mod_pow(alpha, exponent, q)
        );
    }

    let alice_public = mod_pow(alpha, alice_secret, q);
    let bob_public = mod_pow(alpha, bob_secret, q);
    let alice_shared = mod_pow(bob_public, alice_secret, q);
    let bob_shared = mod_pow(alice_public, bob_secret, q);
    println!("\nNormal exchange:");
    println!("Alice public YA = {alice_public}");
    println!("Bob public   YB = {bob_public}");
    println!("Alice shared key = {alice_shared}");
    println!("Bob shared key   = {bob_shared}");

    // Darth uses one private value for each side so Alice and Bob get different keys.
    let (darth_secret_for_alice, darth_secret_for_bob) = (3u128, 8u128);
    let darth_public_for_alice = mod_pow(alpha, darth_secret_for_alice, q);
    let darth_public_for_bob = mod_pow(alpha, darth_secret_for_bob, q);
    let alice_darth_key = mod_pow(darth_public_for_alice, alice_secret, q);
    let bob_darth_key = mod_pow(darth_public_for_bob, bob_secret, q);

    println!("\nMan-in-the-middle exchange:");
    println!("Darth XD1=3 -> YD1 = {darth_public_for_alice}");
    println!("Darth XD2=8 -> YD2 = {darth_public_for_bob}");
    println!("Alice-Darth shared key K2 = {alice_darth_key}");
    println!("Bob-Darth shared key   K1 = {bob_darth_key}");
    println!("Alice and Bob do not detect this from the exchanged values alone.");
}
