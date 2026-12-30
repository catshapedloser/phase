// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let n = 3i64
let x = match n { true => 1i64, _ => 2i64 }
print_i64(x)
return 0
}
