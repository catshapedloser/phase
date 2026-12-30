// refused: E_TYPE_MISMATCH
struct S { f: f64 }
fn main() -> i32 {
let xs = [1i64, 2, 3]
let g = |q: S| xs[q.f]
print_i64(g(S(1.9)))
return 0
}
