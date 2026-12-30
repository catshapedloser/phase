// prints: 2
fn f(b: &bool) -> i64 { match *b { true => 1i64, _ => 2i64 } }
fn main() -> i32 {
let b = false
print_i64(f(&b))
return 0
}
