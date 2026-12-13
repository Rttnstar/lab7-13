use std::io::{self, Write};

type State = [[u8; 4]; 4];

// Хоосон мөр өгвөл жишээний утгыг ашиглана.
fn read_line(prompt: &str, default: &str) -> String {
    print!("{prompt} [{default}]: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() || line.trim().is_empty() {
        default.to_string()
    } else {
        line.trim().to_string()
    }
}

fn read_num(prompt: &str, default: u128) -> u128 {
    loop {
        let input = read_line(prompt, &default.to_string());
        if let Ok(value) = input.parse() {
            return value;
        }
        println!("Бүхэл тоо оруулна уу.");
    }
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            out ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    out
}

// AES-ийн S-box-ийг GF(2^8) дээрх урвуу болон affine хувиргалтаар олно.
fn sbox(x: u8) -> u8 {
    let mut inv = 0;
    if x != 0 {
        let (mut base, mut exp, mut value) = (x, 254u16, 1u8);
        while exp > 0 {
            if exp & 1 != 0 {
                value = mul(value, base);
            }
            base = mul(base, base);
            exp >>= 1;
        }
        inv = value;
    }
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn make_inverse_sbox() -> [u8; 256] {
    let mut table = [0; 256];
    for value in 0..=255 {
        table[sbox(value) as usize] = value;
    }
    table
}

// AES state-г оролтын байтуудаас баганаар байгуулна.
fn from_block(block: &[u8; 16]) -> State {
    let mut state = [[0; 4]; 4];
    for row in 0..4 {
        for col in 0..4 {
            state[row][col] = block[4 * col + row];
        }
    }
    state
}

fn to_block(state: &State) -> [u8; 16] {
    let mut block = [0; 16];
    for row in 0..4 {
        for col in 0..4 {
            block[4 * col + row] = state[row][col];
        }
    }
    block
}

fn expand_key(key: &[u8; 16]) -> [[u8; 4]; 44] {
    let mut words = [[0; 4]; 44];
    for i in 0..4 {
        words[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    let mut rcon = 1;
    for i in 4..44 {
        let mut temp = words[i - 1];
        if i % 4 == 0 {
            temp.rotate_left(1);
            for value in &mut temp {
                *value = sbox(*value);
            }
            temp[0] ^= rcon;
            rcon = mul(rcon, 2);
        }
        for j in 0..4 {
            words[i][j] = words[i - 4][j] ^ temp[j];
        }
    }
    words
}

// Тухайн round-ийн 16 байтыг түлхүүрийн байтуудтай XOR хийнэ.
fn add_round_key(state: &mut State, words: &[[u8; 4]; 44], round: usize) {
    for col in 0..4 {
        for row in 0..4 {
            state[row][col] ^= words[round * 4 + col][row];
        }
    }
}

fn aes_encrypt(block: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let words = expand_key(key);
    let mut state = from_block(block);
    add_round_key(&mut state, &words, 0);
    for round in 1..=10 {
        // SubBytes, дараа нь ShiftRows.
        for row in &mut state {
            for byte in row {
                *byte = sbox(*byte);
            }
        }
        for row in 1..4 {
            state[row].rotate_left(row);
        }
        if round < 10 {
            // Сүүлийн round-д MixColumns байхгүй.
            for col in 0..4 {
                let a = [state[0][col], state[1][col], state[2][col], state[3][col]];
                state[0][col] = mul(2, a[0]) ^ mul(3, a[1]) ^ a[2] ^ a[3];
                state[1][col] = a[0] ^ mul(2, a[1]) ^ mul(3, a[2]) ^ a[3];
                state[2][col] = a[0] ^ a[1] ^ mul(2, a[2]) ^ mul(3, a[3]);
                state[3][col] = mul(3, a[0]) ^ a[1] ^ a[2] ^ mul(2, a[3]);
            }
        }
        add_round_key(&mut state, &words, round);
    }
    to_block(&state)
}

fn aes_decrypt(block: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let words = expand_key(key);
    let inverse_sbox = make_inverse_sbox();
    let mut state = from_block(block);
    add_round_key(&mut state, &words, 10);
    for round in (1..10).rev() {
        for row in 1..4 {
            state[row].rotate_right(row);
        }
        for row in &mut state {
            for byte in row {
                *byte = inverse_sbox[*byte as usize];
            }
        }
        add_round_key(&mut state, &words, round);
        for col in 0..4 {
            let a = [state[0][col], state[1][col], state[2][col], state[3][col]];
            state[0][col] = mul(14, a[0]) ^ mul(11, a[1]) ^ mul(13, a[2]) ^ mul(9, a[3]);
            state[1][col] = mul(9, a[0]) ^ mul(14, a[1]) ^ mul(11, a[2]) ^ mul(13, a[3]);
            state[2][col] = mul(13, a[0]) ^ mul(9, a[1]) ^ mul(14, a[2]) ^ mul(11, a[3]);
            state[3][col] = mul(11, a[0]) ^ mul(13, a[1]) ^ mul(9, a[2]) ^ mul(14, a[3]);
        }
    }
    for row in 1..4 {
        state[row].rotate_right(row);
    }
    for row in &mut state {
        for byte in row {
            *byte = inverse_sbox[*byte as usize];
        }
    }
    add_round_key(&mut state, &words, 0);
    to_block(&state)
}

fn parse_hex<const N: usize>(label: &str, default: &str) -> [u8; N] {
    loop {
        let text = read_line(label, default);
        let clean: String = text
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect();
        if clean.len() == 2 * N && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = [0; N];
            for i in 0..N {
                out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).unwrap();
            }
            return out;
        }
        println!("Буруу утга байна. Жишээ форматыг ашиглана уу.");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn lcg() {
    println!("\n Linear Congruential Generator (LCG) ");
    let m = read_num("m modulus (> 0)", 32);
    if m == 0 {
        println!("m нь 0-ээс их байна.");
        return;
    }
    let a = read_num("a multiplier (0 < a < m)", 7);
    let c = read_num("c increment (0 <= c < m)", 0);
    let mut x = read_num("X0 seed (0 <= X0 < m)", 1);
    let count = read_num("How many values?", 10) as usize;
    if a == 0 || a >= m || c >= m || x >= m {
        println!("Параметрүүд LCG-ийн хүрээний нөхцөл хангахгүй байна.");
        return;
    }
    println!("X0 = {x}");
    // Өмнөх утгаар дараагийн гишүүнийг тооцно.
    for i in 1..=count {
        x = (a * x + c) % m;
        println!("X{i} = {x}");
    }
}

fn is_prime(n: u128) -> bool {
    if n < 2 {
        return false;
    }
    let mut d = 2;
    while d <= n / d {
        if n % d == 0 {
            return false;
        }
        d += 1;
    }
    true
}

fn bbs() {
    println!("\n Blum, Blum, Shub (BBS) ");
    let p = read_num("Prime p (p mod 4 = 3)", 383);
    let q = read_num("Prime q (q mod 4 = 3)", 503);
    let s = read_num("Seed s (0 < s < n)", 101355);
    let count = read_num("How many output bits?", 20) as usize;
    if !is_prime(p) || !is_prime(q) || p % 4 != 3 || q % 4 != 3 || p == q {
        println!("p, q ялгаатай анхны тоо бөгөөд тус бүр 4-т хуваахад 3 үлдэгдэлтэй байх ёстой.");
        return;
    }
    let n = p * q;
    if s == 0 || s >= n {
        println!("Seed 0 < s < n нөхцөл хангахгүй байна.");
        return;
    }
    let mut x = s * s % n;
    println!("n = {p} * {q} = {n}; X0 = s^2 mod n = {x}");
    let mut bits = String::new();
    // BBS-ийн гаралт нь дараалал бүрийн хамгийн бага бит.
    for i in 1..=count {
        x = x * x % n;
        let bit = x & 1;
        bits.push(if bit == 0 { '0' } else { '1' });
        println!("X{i} = {x}, B{i} = {bit}");
    }
    println!("Output bitstream: {bits}");
}

fn rc4(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0usize;
    // KSA: түлхүүрээр S хүснэгтийг холих.
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 255;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    input
        .iter()
        .map(|byte| {
            // PRGA: keystream гаргаж оролтын байттай XOR хийнэ.
            i = (i + 1) & 255;
            j = (j + s[i] as usize) & 255;
            s.swap(i, j);
            let k = s[(s[i] as usize + s[j] as usize) & 255];
            byte ^ k
        })
        .collect()
}

fn rc4_menu() {
    println!("\n RC4 stream cipher ");
    println!("1) Encrypt plaintext, 2) Decrypt hex ciphertext");
    let mode = read_num("Choose", 1);
    let key = read_line("Key", "Key");
    if key.is_empty() {
        println!("RC4 key хоосон байж болохгүй.");
        return;
    }
    if mode == 1 {
        let plaintext = read_line("Plaintext", "Plaintext");
        let cipher = rc4(key.as_bytes(), plaintext.as_bytes());
        println!("Ciphertext (hex): {}", hex(&cipher));
    } else if mode == 2 {
        let input = read_line("Ciphertext hex", "");
        let clean: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect();
        if clean.len() % 2 != 0 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            println!("Ciphertext нь зөв hexadecimal байт мөр биш байна.");
            return;
        }
        let cipher: Vec<u8> = clean
            .as_bytes()
            .chunks_exact(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        let plain = rc4(key.as_bytes(), &cipher);
        println!("Plaintext: {}", String::from_utf8_lossy(&plain));
    } else {
        println!("Сонголт 1 эсвэл 2 байна.");
    }
}

fn ede(input: &[u8; 16], k1: &[u8; 16], k2: &[u8; 16]) -> [u8; 16] {
    // EDE(K1,K2,X) = E(K1, D(K2, E(K1,X))).
    let first = aes_encrypt(input, k1);
    let second = aes_decrypt(&first, k2);
    aes_encrypt(&second, k1)
}

fn increment(block: &mut [u8; 16]) {
    for byte in block.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

fn x917() {
    println!("\n ANSI X9.17 PRNG with AES-128 EDE ");
    let k1 = parse_hex::<16>("K1 key", "0F1571C947D9E8590CB7ADD6AF7F6798");
    let k2 = parse_hex::<16>("K2 key", "00112233445566778899AABBCCDDEEFF");
    let mut v = parse_hex::<16>("Initial V", "1234567890ABCDEFFEDCBA0987654321");
    let mut dt = parse_hex::<16>("Initial DT", "20261212000000000000000000000001");
    let count = read_num("Number of generated blocks", 4) as usize;
    for i in 1..=count {
        // Эхлээд DT-г хувиргаад Ri, дараа нь дараагийн Vi-г гаргана.
        let encrypted_dt = ede(&dt, &k1, &k2);
        let r_input: [u8; 16] = std::array::from_fn(|j| v[j] ^ encrypted_dt[j]);
        let r = ede(&r_input, &k1, &k2);
        let v_input: [u8; 16] = std::array::from_fn(|j| r[j] ^ encrypted_dt[j]);
        v = ede(&v_input, &k1, &k2);
        println!("R{i} = {}", hex(&r));
        println!("V{i} = {}", hex(&v));
        increment(&mut dt);
    }
}

fn main() {
    loop {
        println!("\n Cryptography Lab 10 ");
        println!("1) LCG   2) BBS   3) RC4   4) ANSI X9.17 (AES EDE)   0) Exit");
        match read_num("Choose", 1) {
            1 => lcg(),
            2 => bbs(),
            3 => rc4_menu(),
            4 => x917(),
            0 => break,
            _ => println!("please choose 1-4."),
        }
    }
}
