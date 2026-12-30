// refused: E_TYPE_MISMATCH
fn f() -> i64 { 1 }
fn main() -> i32 {
print_i64(f as i64)
return 0
}
