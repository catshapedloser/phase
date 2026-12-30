// prints: 1
struct S { on: bool }
fn main() -> i32 {
let s = S(true)
if s.on { print_i64(1) }
if !s.on { print_i64(2) }
return 0
}
