// stops: index out of bounds
fn f(a: &[i64], ix: &[usize], i: usize) -> i64 { let mut s: i64 = 0
if i < a.len { for i in ix { s = s + a[i]
} }
return s
}
fn main() -> i32 { let a: [i64; 4] = [1,2,3,4]
let ix: [usize; 2] = [900, 901]
print_i64(f(&a, &ix, 1))
return 0
}
