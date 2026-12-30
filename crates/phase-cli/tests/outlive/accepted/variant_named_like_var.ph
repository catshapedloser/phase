// prints: AAAA|idle
enum Mode { idle, busy(str) }
fn txt(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn main() -> i32 { let n = cli_arg_count(); let mut idle = "a"; if n > 0 { let t = tensor<u8>[64](65); idle = txt(t.as_flat()); println("{idle}") }; let m = Mode::idle; match m { Mode::idle => println("idle"), Mode::busy(s) => println("{s}") }; 0 }
