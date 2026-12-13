// Lab 13, task 3: elliptic-curve ElGamal over a small prime field.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Point {
    x: i64,
    y: i64,
}

type MaybePoint = Option<Point>; // None represents the point at infinity O.

fn modulo(value: i128, p: i64) -> i64 {
    value.rem_euclid(p as i128) as i64
}

fn inverse(value: i64, p: i64) -> i64 {
    let (mut old_r, mut r) = (value as i128, p as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
    }
    assert_eq!(old_r, 1, "denominator has no inverse modulo p");
    old_s.rem_euclid(p as i128) as i64
}

fn on_curve(point: Point, p: i64, a: i64, b: i64) -> bool {
    modulo((point.y as i128).pow(2), p)
        == modulo(
            (point.x as i128).pow(3) + a as i128 * point.x as i128 + b as i128,
            p,
        )
}

fn add_points(p1: MaybePoint, p2: MaybePoint, p: i64, a: i64) -> MaybePoint {
    match (p1, p2) {
        (None, point) | (point, None) => point,
        (Some(p1), Some(p2)) => {
            if p1.x == p2.x && modulo(p1.y as i128 + p2.y as i128, p) == 0 {
                return None;
            }

            let slope = if p1 == p2 {
                let numerator = 3 * p1.x * p1.x + a;
                let denominator = modulo(2 * p1.y as i128, p);
                modulo(numerator as i128 * inverse(denominator, p) as i128, p)
            } else {
                let numerator = modulo(p2.y as i128 - p1.y as i128, p);
                let denominator = modulo(p2.x as i128 - p1.x as i128, p);
                modulo(numerator as i128 * inverse(denominator, p) as i128, p)
            };

            let x3 = modulo(
                slope as i128 * slope as i128 - p1.x as i128 - p2.x as i128,
                p,
            );
            let y3 = modulo(
                slope as i128 * (p1.x as i128 - x3 as i128) - p1.y as i128,
                p,
            );
            Some(Point { x: x3, y: y3 })
        }
    }
}

fn multiply_point(mut point: MaybePoint, mut scalar: u64, p: i64, a: i64) -> MaybePoint {
    let mut result = None;
    while scalar > 0 {
        if scalar & 1 == 1 {
            result = add_points(result, point, p, a);
        }
        point = add_points(point, point, p, a);
        scalar >>= 1;
    }
    result
}

fn negate(point: MaybePoint, p: i64) -> MaybePoint {
    point.map(|point| Point {
        x: point.x,
        y: modulo(-(point.y as i128), p),
    })
}

fn show(label: &str, point: MaybePoint) {
    match point {
        Some(point) => println!("{label}=({}, {})", point.x, point.y),
        None => println!("{label}=O"),
    }
}

fn main() {
    let (p, a, b) = (23i64, 1i64, 1i64);
    let g = Some(Point { x: 3, y: 10 });
    assert!(on_curve(g.unwrap(), p, a, b));

    println!("Lab 13: elliptic curve ElGamal");
    println!("Curve: y^2 = x^3 + {a}x + {b} mod {p}");

    // Show the curve's points, as in the handout's example program.
    let mut points = Vec::new();
    for x in 0..p {
        for y in 0..p {
            let point = Point { x, y };
            if on_curve(point, p, a, b) {
                points.push(point);
            }
        }
    }
    println!("Curve points ({} plus O): {:?}", points.len(), points);

    let two_g = multiply_point(g, 2, p, a);
    show("G", g);
    show("2G", two_g);

    // Alice's public key Q=xG. Encrypt message point M using ephemeral k.
    let private_x = 7u64;
    let public_q = multiply_point(g, private_x, p, a);
    let message = two_g;
    let k = 3u64;
    let c1 = multiply_point(g, k, p, a);
    let shared = multiply_point(public_q, k, p, a);
    let c2 = add_points(message, shared, p, a);

    println!("\nECC ElGamal:");
    println!("x={private_x}");
    show("Alice public key Q=xG", public_q);
    show("Message point M", message);
    println!("Ephemeral k={k}");
    show("Cipher C1=kG", c1);
    show("Cipher C2=M+kQ", c2);

    let private_shared = multiply_point(c1, private_x, p, a);
    let decoded = add_points(c2, negate(private_shared, p), p, a);
    show("Decrypted M=C2-xC1", decoded);
    assert_eq!(decoded, message);
}
