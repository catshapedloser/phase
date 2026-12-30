// refused: E_TYPE_MISMATCH
struct S { x: i64 }
fn main() -> i32 {
let a = [1i64,2i64]
let s = S(1)
print_i64(a[s])
return 0
}
