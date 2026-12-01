//! Property test: wherever a token-shaped secret sits in a command line or
//! finding detail, nothing of it reaches storage. Deterministic pseudo-random
//! surroundings, so it runs in every `cargo test`.

use lk_store::redact::redact_str;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn word(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| alphabet[self.below(alphabet.len())] as char)
            .collect()
    }
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// (secret as it appears, the part that must not survive)
fn secret(rng: &mut Rng) -> (String, String) {
    let tail = |rng: &mut Rng, n| rng.word(ALNUM, n);
    match rng.below(10) {
        0 => {
            let s = format!("ghp_{}", tail(rng, 36));
            (s.clone(), s)
        }
        1 => {
            let s = format!("github_pat_{}", tail(rng, 40));
            (s.clone(), s)
        }
        2 => {
            let s = format!("sk-ant-{}", tail(rng, 40));
            (s.clone(), s)
        }
        3 => {
            let s = format!("AKIA{}", rng.word(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16));
            (s.clone(), s)
        }
        4 => {
            let s = format!("eyJ{}.{}.{}", tail(rng, 20), tail(rng, 30), tail(rng, 20));
            (s.clone(), s)
        }
        5 => {
            let s = format!("xoxb-{}", tail(rng, 30));
            (s.clone(), s)
        }
        6 => {
            let v = tail(rng, 24);
            (format!("Authorization: Bearer {v}"), v)
        }
        7 => {
            let v = tail(rng, 20);
            (format!("--password={v}"), v)
        }
        8 => {
            let v = tail(rng, 20);
            (format!("GITHUB_TOKEN={v}"), v)
        }
        _ => {
            let v = tail(rng, 16);
            (format!("https://user:{v}@example.com/x"), v)
        }
    }
}

#[test]
fn no_secret_survives_redaction() {
    let mut rng = Rng(0xdead_beef_1234);
    let seps = [" ", "\t", "'", "\"", "(", "=", ",", ";", " -H ", "\n"];
    for _ in 0..20_000 {
        let (shown, core) = secret(&mut rng);
        let (n1, n2) = (rng.below(30), rng.below(30));
        let pre = rng.word(b"abc /-_.:", n1);
        let post = rng.word(b"abc /-_.:", n2);
        let sep1 = seps[rng.below(seps.len())];
        let sep2 = seps[rng.below(seps.len())];
        let line = format!("{pre}{sep1}{shown}{sep2}{post}");
        let out = redact_str(&line);
        assert!(
            !out.contains(&core),
            "leaked {core:?} from {line:?} → {out:?}"
        );
    }
}

#[test]
fn redaction_is_fast_on_hostile_input() {
    // The regex crate is linear-time (no catastrophic backtracking); keep it so.
    let line = format!(
        "--password={} {}",
        "a".repeat(1 << 20),
        "eyJ".repeat(100_000)
    );
    let t = std::time::Instant::now();
    let _ = redact_str(&line);
    assert!(
        t.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
}
