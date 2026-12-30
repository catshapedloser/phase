// stops: index out of bounds
fn bump(p: &mut usize) -> bool { *p = 77
return false
}
fn main() -> i32 { let a: [i64; 4] = [1,2,3,4]
let mut i: usize = 1
if i >= 4 || bump(&mut i) { return 1
}
print_i64(a[i])
return 0
}
