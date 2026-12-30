// prints: 6
fn f(s: str) -> usize { s.len }
fn g(s: &str) -> usize { s.len }
fn main() -> i32 {
let s = "abc"
print_i64((f(s) + g(&s)) as i64)
return 0
}
