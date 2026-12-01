//! The root daemon parses text that local programs influence: eslogger JSON
//! (paths, argv, names chosen by whoever runs a program), lsof and nettop
//! output. None of it may panic, hang or misattribute. These are fuzz-style
//! tests: deterministic pseudo-random mutations of real records, so they run
//! in every `cargo test` without extra tooling.

use lk_sensors::eslogger::normalize;
use lk_sensors::netpoll::{parse_lsof, parse_nettop_line};

/// xorshift64*: tiny deterministic PRNG (no dependency).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const NASTY: &[&str] = &[
    "",
    "\0",
    "\n",
    ",",
    ".",
    "..",
    "/",
    "\\",
    "%",
    "%00",
    "%zz",
    "{}",
    "[]",
    "null",
    "-1",
    "18446744073709551616",
    "9999999999999999999999",
    "1e309",
    "\u{202e}",
    "\u{fffd}",
    "😀",
    "a,b,c",
    "->",
    "[::1]:1",
    "999.999.999.999:99999",
];

fn mutate_json(v: &mut serde_json::Value, rng: &mut Rng, depth: u32) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let keys: Vec<String> = m.keys().cloned().collect();
            for k in keys {
                match rng.below(12) {
                    0 => {
                        m.remove(&k);
                    }
                    1 => {
                        m.insert(k, Value::Null);
                    }
                    2 => {
                        m.insert(k, Value::String(NASTY[rng.below(NASTY.len())].into()));
                    }
                    3 => {
                        m.insert(k, Value::from(rng.next() as i64));
                    }
                    4 => {
                        m.insert(k, Value::Array(vec![Value::Bool(true); rng.below(3)]));
                    }
                    _ if depth < 12 => mutate_json(m.get_mut(&k).unwrap(), rng, depth + 1),
                    _ => {}
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| mutate_json(x, rng, depth + 1)),
        Value::String(s) if rng.below(4) == 0 => {
            *s = format!("{s}{}", NASTY[rng.below(NASTY.len())]);
        }
        _ => {}
    }
}

fn fixture() -> Vec<serde_json::Value> {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/eslogger/macos26.5-shapes.ndjson"
    );
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

#[test]
fn eslogger_records_never_panic() {
    let records = fixture();
    assert!(!records.is_empty());
    let mut rng = Rng(0x5eed_1eaf_6a4d);
    for round in 0..20_000 {
        let mut v = records[round % records.len()].clone();
        mutate_json(&mut v, &mut rng, 0);
        let _ = normalize(&v);
    }
    // structurally odd but valid JSON
    for s in [
        "null",
        "[]",
        "{}",
        "{\"event\":{}}",
        "{\"event\":[]}",
        "{\"event\":{\"exec\":null}}",
        "{\"process\":7,\"event\":{\"open\":{\"file\":{\"path\":7}}}}",
    ] {
        let _ = normalize(&serde_json::from_str(s).unwrap());
    }
}

#[test]
fn deeply_nested_json_does_not_overflow() {
    // serde_json's default recursion limit (128) rejects this before we see it;
    // make sure that stays true so a crafted record can't blow the stack.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(serde_json::from_str::<serde_json::Value>(&deep).is_err());
}

fn random_text(rng: &mut Rng, alphabet: &[u8], len: usize) -> String {
    (0..len)
        .map(|_| alphabet[rng.below(alphabet.len())] as char)
        .collect()
}

#[test]
fn lsof_and_nettop_lines_never_panic_or_misparse() {
    let mut rng = Rng(42);
    let alpha = b"pfnPTc0123456789:.->[]*,UDPTCP \n\tabc\xc3";
    for _ in 0..20_000 {
        let len = rng.below(200);
        let s = random_text(&mut rng, alpha, len);
        for c in parse_lsof(&s) {
            assert!(c.pid > 0, "only real pids: {c:?}");
        }
        if let Some((pid, _, _)) = parse_nettop_line(&s) {
            assert!(
                s.contains(&format!(".{pid},")),
                "pid must come from the name.pid field: {s:?}"
            );
        }
    }
    // whatever the name, the numbers are the last two fields
    for name in ["a,1,2", "x.1,5,6", ",,", "évil 2", "a.b.c"] {
        let line = format!("{name}.4242,100,200,");
        assert_eq!(parse_nettop_line(&line), Some((4242, 100, 200)), "{line}");
    }
}
