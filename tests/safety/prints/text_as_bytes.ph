// prints: hey 16
fn say(t: str) -> i64 { write_stdout_bytes(t.as_bytes()) as i64 }
pub fn main() -> i32 { let _n = say("hey\n"); println("{}", rotl32(1u32, 4u32)); 0 }
