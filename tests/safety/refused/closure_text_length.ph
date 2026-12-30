// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let g = |q: str| q.len * 2.5
let n = g("abcd")
println("{n}")
return 0
}
