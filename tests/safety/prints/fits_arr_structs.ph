// prints: 2
struct S { x: i64 }
fn main() -> i32 {
let a = [S(1), S(2)]
print_i64(a[1].x)
return 0
}
