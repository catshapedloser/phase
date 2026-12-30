// stops: index out of bounds
fn bump(p: &mut usize) -> bool { *p = 77
return true
}
fn f(a: &[i64]) -> i64 { let mut i: usize = 1
if i < a.len && bump(&mut i) { return a[i]
}
return 0
}
fn main() -> i32 { let a: [i64; 4] = [1,2,3,4]
print_i64(f(&a))
return 0
}
