use std::{
    env, fs,
    io::{self, Write},
};

type State = [[u8; 4]; 4];

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn sbox(x: u8) -> u8 {
    let inv = if x == 0 {
        0
    } else {
        let mut base = x;
        let mut exp = 254u16;
        let mut out = 1u8;
        while exp > 0 {
            if exp & 1 != 0 {
                out = mul(out, base);
            }
            base = mul(base, base);
            exp >>= 1;
        }
        out
    };
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn from_block(block: &[u8; 16]) -> State {
    let mut s = [[0; 4]; 4];
    for r in 0..4 {
        for c in 0..4 {
            s[r][c] = block[4 * c + r];
        }
    }
    s
}

fn show(title: &str, s: &State) {
    println!("{title}");
    for row in s {
        println!(
            "{:02X} {:02X} {:02X} {:02X}",
            row[0], row[1], row[2], row[3]
        );
    }
}

fn sub_bytes(s: &mut State) {
    for row in s {
        for x in row {
            *x = sbox(*x);
        }
    }
}
fn shift_rows(s: &mut State) {
    for r in 1..4 {
        s[r].rotate_left(r);
    }
}
fn mix_columns(s: &mut State) {
    for c in 0..4 {
        let a = [s[0][c], s[1][c], s[2][c], s[3][c]];
        s[0][c] = mul(2, a[0]) ^ mul(3, a[1]) ^ a[2] ^ a[3];
        s[1][c] = a[0] ^ mul(2, a[1]) ^ mul(3, a[2]) ^ a[3];
        s[2][c] = a[0] ^ a[1] ^ mul(2, a[2]) ^ mul(3, a[3]);
        s[3][c] = mul(3, a[0]) ^ a[1] ^ a[2] ^ mul(2, a[3]);
    }
}

fn expand_key(key: &[u8; 16]) -> [[u8; 4]; 44] {
    let mut w = [[0; 4]; 44];
    for i in 0..4 {
        w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
    }
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t.rotate_left(1);
            for b in &mut t {
                *b = sbox(*b);
            }
            t[0] ^= rcon;
            rcon = mul(rcon, 2);
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    w
}

fn add_key(s: &mut State, w: &[[u8; 4]; 44], round: usize) {
    for c in 0..4 {
        for r in 0..4 {
            s[r][c] ^= w[round * 4 + c][r];
        }
    }
}

fn encrypt_trace(block: &[u8; 16], key: &[u8; 16], trace: bool) -> [u8; 16] {
    let words = expand_key(key);
    let mut s = from_block(block);
    if trace {
        show("Plaintext:", &s);
    }
    add_key(&mut s, &words, 0);
    if trace {
        show("Initial AddRoundKey:", &s);
    }
    for round in 1..=10 {
        sub_bytes(&mut s);
        if trace {
            show(&format!("Round {round} SubBytes:"), &s);
        }
        shift_rows(&mut s);
        if trace {
            show(&format!("Round {round} ShiftRows:"), &s);
        }
        if round < 10 {
            mix_columns(&mut s);
            if trace {
                show(&format!("Round {round} MixColumns:"), &s);
            }
        }
        add_key(&mut s, &words, round);
        if trace {
            show(&format!("Round {round} AddRoundKey:"), &s);
        }
    }
    let mut out = [0; 16];
    for r in 0..4 {
        for c in 0..4 {
            out[4 * c + r] = s[r][c];
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}
fn parse_key(s: &str) -> Result<[u8; 16], String> {
    let compact: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if compact.len() != 32 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("AES key must contain 32 hex digits".into());
    }
    let mut out = [0; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&compact[2 * i..2 * i + 2], 16).map_err(|_| "invalid key")?;
    }
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let input_path = args.get(1).map(String::as_str).unwrap_or("input.txt");
    let output_path = args.get(2).map(String::as_str).unwrap_or("ciphertext.txt");
    print!("AES-128 key: ");
    io::stdout().flush()?;
    let mut key_text = String::new();
    io::stdin().read_line(&mut key_text)?;
    let key = parse_key(if key_text.trim().is_empty() {
        "0f1571c947d9e8590cb7add6af7f6798"
    } else {
        key_text.trim()
    })?;
    let plaintext = fs::read(input_path)?;
    if plaintext.is_empty() {
        return Err("Input file is empty".into());
    }
    let input_len = plaintext.len();
    let pad = (16 - plaintext.len() % 16) as u8;
    let mut data = plaintext;
    data.extend(std::iter::repeat(pad).take(pad as usize));
    let mut ciphertext = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks_exact(16).enumerate() {
        let block: [u8; 16] = chunk.try_into().unwrap();
        println!("\n Block {} ", i + 1);
        if i == 0 {
            let _ = encrypt_trace(&block, &key, true);
        }
        let result = encrypt_trace(&block, &key, false);
        println!("Cipher block: {}", hex(&result));
        ciphertext.extend_from_slice(&result);
    }
    fs::write(output_path, hex(&ciphertext))?;
    println!(
        "Encrypted {input_len} input bytes into {} padded bytes.",
        ciphertext.len()
    );
    println!("Hex ciphertext saved to {output_path}");
    Ok(())
}
