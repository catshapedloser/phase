// refused: E_TYPE_MISMATCH
struct S { n: i64 }
fn main() -> i32 {
let g = |q: &S| if q.n { 1i64 } else { 2i64 }
let s = S(5)
print_i64(g(&s))
return 0
}
