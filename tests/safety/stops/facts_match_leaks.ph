// stops: index out of bounds
fn f(a: &[i64], w: usize, h: usize, k: i64, x: usize, y: usize) -> i64 { let mut s: i64 = 0
match k { 0 => { if x < w && y < h && w * h <= a.len { s = s + a[y * w + x]
} }, _ => { s = s + 1
} }
return s + a[y * w + x]
}
fn main() -> i32 { let a: [i64; 4] = [1,2,3,4]
print_i64(f(&a, 2, 2, 1, 90, 90))
return 0
}
