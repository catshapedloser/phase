// stops: aliasing mutable borrows: fields overlap
struct In { a: &mut [i64] }
struct Out { x: In, y: In }
fn go(o: Out, n: usize) { par for i in 0..n { o.x.a[i] = o.y.a[n - 1usize - i] + 1i64 } }
fn run(s: &mut [i64], k: usize, n: usize) -> i64 { go(Out(In(&mut s[0usize..n]), In(&mut s[k..(k+n)])), n)
  let mut bad = 0i64
  for i in 0usize..n { if s[i] != 1i64 { bad = bad + 1i64 } }
  bad }
fn main() -> i32 { region r { let a = alloc<i64>(200000) in r
  print_i64(run(a, 0usize, 100000usize)) }
  0i32 }
