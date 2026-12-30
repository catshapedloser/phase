fn f() -> &[i64] { let a = [1, 2, 3, 4]; &a[0..4] }
fn g() -> i64 { let a = [9, 9, 9, 9]; a[1] + a[2] }
fn main() -> i32 { let s = f(); let k = g(); println("{s[1]} {k}"); 0 }
