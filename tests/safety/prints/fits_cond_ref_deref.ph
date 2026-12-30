// prints: 1
fn f(b: &bool) -> i64 { if *b { 1 } else { 2 } }
fn main() -> i32 {
let b = true
print_i64(f(&b))
return 0
}
