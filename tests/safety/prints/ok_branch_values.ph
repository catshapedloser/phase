// prints: 150
// A branch, match or block that gives a value, inside sums, comparisons, casts and calls. A line that goes wrong prints its number.
// An older phasec took the branch in ((if x < 0.0 { -x } else { x }) * 10.0 + 0.5) as i64 for a whole number and gave 20, not 28.
enum Pick { A(f64), B(f64) }
struct P { v: f64, n: i64 }
fn half(x: f64) -> f64 { x / 2.0 }
fn halfi(x: i64) -> i64 { x / 2i64 }
fn both(a: f64, b: f64) -> f64 { a - b }
fn neg(x: f64) -> f64 { -x }
fn check(x: f64, n: i64, p: Pick, s: P, arr: [f64; 2]) -> i64 {
  let mut right = 0i64
  if (if x < 0.0 { -x } else { x }) * 10.0 + 0.5 == 28.0 { right += 1i64 } else { print_i64(0i64) }
  if 10.0 - (if x < 0.0 { -x } else { x }) == 7.25 { right += 1i64 } else { print_i64(1i64) }
  if -(if x < 0.0 { -x } else { x }) == -2.75 { right += 1i64 } else { print_i64(2i64) }
  if half((if x < 0.0 { -x } else { x })) == 1.375 { right += 1i64 } else { print_i64(3i64) }
  if both(1.0, (if x < 0.0 { -x } else { x }) + 0.25) == -2.0 { right += 1i64 } else { print_i64(4i64) }
  if ((if x < 0.0 { -x } else { x }) * 10.0 + 0.5) as i64 == 28i64 { right += 1i64 } else { print_i64(5i64) }
  if (if (if x < 0.0 { -x } else { x }) > 1.5 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(6i64) }
  if (if (if x < 0.0 { -x } else { x }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(7i64) }
  if halfi((if x < 0.0 { -x } else { x }) as i64) == 1i64 { right += 1i64 } else { print_i64(8i64) }
  if (if x > 0.0 { -x } else { x }) * 10.0 + 0.5 == -27.0 { right += 1i64 } else { print_i64(9i64) }
  if 10.0 - (if x > 0.0 { -x } else { x }) == 12.75 { right += 1i64 } else { print_i64(10i64) }
  if -(if x > 0.0 { -x } else { x }) == 2.75 { right += 1i64 } else { print_i64(11i64) }
  if half((if x > 0.0 { -x } else { x })) == -1.375 { right += 1i64 } else { print_i64(12i64) }
  if both(1.0, (if x > 0.0 { -x } else { x }) + 0.25) == 3.5 { right += 1i64 } else { print_i64(13i64) }
  if ((if x > 0.0 { -x } else { x }) * 10.0 + 0.5) as i64 == -27i64 { right += 1i64 } else { print_i64(14i64) }
  if (if (if x > 0.0 { -x } else { x }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(15i64) }
  if (if (if x > 0.0 { -x } else { x }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(16i64) }
  if halfi((if x > 0.0 { -x } else { x }) as i64) == -1i64 { right += 1i64 } else { print_i64(17i64) }
  if (if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) * 10.0 + 0.5 == 28.0 { right += 1i64 } else { print_i64(18i64) }
  if 10.0 - (if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) == 7.25 { right += 1i64 } else { print_i64(19i64) }
  if -(if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) == -2.75 { right += 1i64 } else { print_i64(20i64) }
  if half((if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x })) == 1.375 { right += 1i64 } else { print_i64(21i64) }
  if both(1.0, (if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) + 0.25) == -2.0 { right += 1i64 } else { print_i64(22i64) }
  if ((if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) * 10.0 + 0.5) as i64 == 28i64 { right += 1i64 } else { print_i64(23i64) }
  if (if (if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) > 1.5 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(24i64) }
  if (if (if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(25i64) }
  if halfi((if x < 0.0 { 1.5 } else if x < 1.0 { 2.5 } else { x }) as i64) == 1i64 { right += 1i64 } else { print_i64(26i64) }
  if (if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) * 10.0 + 0.5 == 33.0 { right += 1i64 } else { print_i64(27i64) }
  if 10.0 - (if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) == 6.75 { right += 1i64 } else { print_i64(28i64) }
  if -(if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) == -3.25 { right += 1i64 } else { print_i64(29i64) }
  if half((if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 })) == 1.625 { right += 1i64 } else { print_i64(30i64) }
  if both(1.0, (if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) + 0.25) == -2.5 { right += 1i64 } else { print_i64(31i64) }
  if ((if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) * 10.0 + 0.5) as i64 == 33i64 { right += 1i64 } else { print_i64(32i64) }
  if (if (if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) > 1.5 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(33i64) }
  if (if (if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(34i64) }
  if halfi((if x > 0.0 { if n > 5i64 { x + 0.5 } else { x } } else { 0.0 }) as i64) == 1i64 { right += 1i64 } else { print_i64(35i64) }
  if (match n { 7i64 => x, _ => 0.25 }) * 10.0 + 0.5 == 28.0 { right += 1i64 } else { print_i64(36i64) }
  if 10.0 - (match n { 7i64 => x, _ => 0.25 }) == 7.25 { right += 1i64 } else { print_i64(37i64) }
  if -(match n { 7i64 => x, _ => 0.25 }) == -2.75 { right += 1i64 } else { print_i64(38i64) }
  if half((match n { 7i64 => x, _ => 0.25 })) == 1.375 { right += 1i64 } else { print_i64(39i64) }
  if both(1.0, (match n { 7i64 => x, _ => 0.25 }) + 0.25) == -2.0 { right += 1i64 } else { print_i64(40i64) }
  if ((match n { 7i64 => x, _ => 0.25 }) * 10.0 + 0.5) as i64 == 28i64 { right += 1i64 } else { print_i64(41i64) }
  if (if (match n { 7i64 => x, _ => 0.25 }) > 1.5 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(42i64) }
  if (if (match n { 7i64 => x, _ => 0.25 }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(43i64) }
  if halfi((match n { 7i64 => x, _ => 0.25 }) as i64) == 1i64 { right += 1i64 } else { print_i64(44i64) }
  if (match n { 7i64 => -x, _ => 0.25 }) * 10.0 + 0.5 == -27.0 { right += 1i64 } else { print_i64(45i64) }
  if 10.0 - (match n { 7i64 => -x, _ => 0.25 }) == 12.75 { right += 1i64 } else { print_i64(46i64) }
  if -(match n { 7i64 => -x, _ => 0.25 }) == 2.75 { right += 1i64 } else { print_i64(47i64) }
  if half((match n { 7i64 => -x, _ => 0.25 })) == -1.375 { right += 1i64 } else { print_i64(48i64) }
  if both(1.0, (match n { 7i64 => -x, _ => 0.25 }) + 0.25) == 3.5 { right += 1i64 } else { print_i64(49i64) }
  if ((match n { 7i64 => -x, _ => 0.25 }) * 10.0 + 0.5) as i64 == -27i64 { right += 1i64 } else { print_i64(50i64) }
  if (if (match n { 7i64 => -x, _ => 0.25 }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(51i64) }
  if (if (match n { 7i64 => -x, _ => 0.25 }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(52i64) }
  if halfi((match n { 7i64 => -x, _ => 0.25 }) as i64) == -1i64 { right += 1i64 } else { print_i64(53i64) }
  if (match p { Pick::A(q) => q, Pick::B(q) => -q }) * 10.0 + 0.5 == -12.0 { right += 1i64 } else { print_i64(54i64) }
  if 10.0 - (match p { Pick::A(q) => q, Pick::B(q) => -q }) == 11.25 { right += 1i64 } else { print_i64(55i64) }
  if -(match p { Pick::A(q) => q, Pick::B(q) => -q }) == 1.25 { right += 1i64 } else { print_i64(56i64) }
  if half((match p { Pick::A(q) => q, Pick::B(q) => -q })) == -0.625 { right += 1i64 } else { print_i64(57i64) }
  if both(1.0, (match p { Pick::A(q) => q, Pick::B(q) => -q }) + 0.25) == 2.0 { right += 1i64 } else { print_i64(58i64) }
  if ((match p { Pick::A(q) => q, Pick::B(q) => -q }) * 10.0 + 0.5) as i64 == -12i64 { right += 1i64 } else { print_i64(59i64) }
  if (if (match p { Pick::A(q) => q, Pick::B(q) => -q }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(60i64) }
  if (if (match p { Pick::A(q) => q, Pick::B(q) => -q }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(61i64) }
  if halfi((match p { Pick::A(q) => q, Pick::B(q) => -q }) as i64) == 0i64 { right += 1i64 } else { print_i64(62i64) }
  if ({ let y = x + 1.0; y }) * 10.0 + 0.5 == 38.0 { right += 1i64 } else { print_i64(63i64) }
  if 10.0 - ({ let y = x + 1.0; y }) == 6.25 { right += 1i64 } else { print_i64(64i64) }
  if -({ let y = x + 1.0; y }) == -3.75 { right += 1i64 } else { print_i64(65i64) }
  if half(({ let y = x + 1.0; y })) == 1.875 { right += 1i64 } else { print_i64(66i64) }
  if both(1.0, ({ let y = x + 1.0; y }) + 0.25) == -3.0 { right += 1i64 } else { print_i64(67i64) }
  if (({ let y = x + 1.0; y }) * 10.0 + 0.5) as i64 == 38i64 { right += 1i64 } else { print_i64(68i64) }
  if (if ({ let y = x + 1.0; y }) > 1.5 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(69i64) }
  if (if ({ let y = x + 1.0; y }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(70i64) }
  if halfi(({ let y = x + 1.0; y }) as i64) == 1i64 { right += 1i64 } else { print_i64(71i64) }
  if ({ let y = x + 1.0; -y }) * 10.0 + 0.5 == -37.0 { right += 1i64 } else { print_i64(72i64) }
  if 10.0 - ({ let y = x + 1.0; -y }) == 13.75 { right += 1i64 } else { print_i64(73i64) }
  if -({ let y = x + 1.0; -y }) == 3.75 { right += 1i64 } else { print_i64(74i64) }
  if half(({ let y = x + 1.0; -y })) == -1.875 { right += 1i64 } else { print_i64(75i64) }
  if both(1.0, ({ let y = x + 1.0; -y }) + 0.25) == 4.5 { right += 1i64 } else { print_i64(76i64) }
  if (({ let y = x + 1.0; -y }) * 10.0 + 0.5) as i64 == -37i64 { right += 1i64 } else { print_i64(77i64) }
  if (if ({ let y = x + 1.0; -y }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(78i64) }
  if (if ({ let y = x + 1.0; -y }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(79i64) }
  if halfi(({ let y = x + 1.0; -y }) as i64) == -1i64 { right += 1i64 } else { print_i64(80i64) }
  if ({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) * 10.0 + 0.5 == 14.25 { right += 1i64 } else { print_i64(81i64) }
  if 10.0 - ({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) == 8.625 { right += 1i64 } else { print_i64(82i64) }
  if -({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) == -1.375 { right += 1i64 } else { print_i64(83i64) }
  if half(({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 })) == 0.6875 { right += 1i64 } else { print_i64(84i64) }
  if both(1.0, ({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) + 0.25) == -0.625 { right += 1i64 } else { print_i64(85i64) }
  if (({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) * 10.0 + 0.5) as i64 == 14i64 { right += 1i64 } else { print_i64(86i64) }
  if (if ({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(87i64) }
  if (if ({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(88i64) }
  if halfi(({ let y = if x < 0.0 { 1.0 } else { x }; y * 0.5 }) as i64) == 0i64 { right += 1i64 } else { print_i64(89i64) }
  if (if x < 0.0 { half(x) } else { neg(x) }) * 10.0 + 0.5 == -27.0 { right += 1i64 } else { print_i64(90i64) }
  if 10.0 - (if x < 0.0 { half(x) } else { neg(x) }) == 12.75 { right += 1i64 } else { print_i64(91i64) }
  if -(if x < 0.0 { half(x) } else { neg(x) }) == 2.75 { right += 1i64 } else { print_i64(92i64) }
  if half((if x < 0.0 { half(x) } else { neg(x) })) == -1.375 { right += 1i64 } else { print_i64(93i64) }
  if both(1.0, (if x < 0.0 { half(x) } else { neg(x) }) + 0.25) == 3.5 { right += 1i64 } else { print_i64(94i64) }
  if ((if x < 0.0 { half(x) } else { neg(x) }) * 10.0 + 0.5) as i64 == -27i64 { right += 1i64 } else { print_i64(95i64) }
  if (if (if x < 0.0 { half(x) } else { neg(x) }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(96i64) }
  if (if (if x < 0.0 { half(x) } else { neg(x) }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(97i64) }
  if halfi((if x < 0.0 { half(x) } else { neg(x) }) as i64) == -1i64 { right += 1i64 } else { print_i64(98i64) }
  if (if x < 0.0 { s.v } else { -s.v }) * 10.0 + 0.5 == -32.0 { right += 1i64 } else { print_i64(99i64) }
  if 10.0 - (if x < 0.0 { s.v } else { -s.v }) == 13.25 { right += 1i64 } else { print_i64(100i64) }
  if -(if x < 0.0 { s.v } else { -s.v }) == 3.25 { right += 1i64 } else { print_i64(101i64) }
  if half((if x < 0.0 { s.v } else { -s.v })) == -1.625 { right += 1i64 } else { print_i64(102i64) }
  if both(1.0, (if x < 0.0 { s.v } else { -s.v }) + 0.25) == 4.0 { right += 1i64 } else { print_i64(103i64) }
  if ((if x < 0.0 { s.v } else { -s.v }) * 10.0 + 0.5) as i64 == -32i64 { right += 1i64 } else { print_i64(104i64) }
  if (if (if x < 0.0 { s.v } else { -s.v }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(105i64) }
  if (if (if x < 0.0 { s.v } else { -s.v }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(106i64) }
  if halfi((if x < 0.0 { s.v } else { -s.v }) as i64) == -1i64 { right += 1i64 } else { print_i64(107i64) }
  if (if x < 0.0 { n as f64 } else { -(n as f64) }) * 10.0 + 0.5 == -69.5 { right += 1i64 } else { print_i64(108i64) }
  if 10.0 - (if x < 0.0 { n as f64 } else { -(n as f64) }) == 17.0 { right += 1i64 } else { print_i64(109i64) }
  if -(if x < 0.0 { n as f64 } else { -(n as f64) }) == 7.0 { right += 1i64 } else { print_i64(110i64) }
  if half((if x < 0.0 { n as f64 } else { -(n as f64) })) == -3.5 { right += 1i64 } else { print_i64(111i64) }
  if both(1.0, (if x < 0.0 { n as f64 } else { -(n as f64) }) + 0.25) == 7.75 { right += 1i64 } else { print_i64(112i64) }
  if ((if x < 0.0 { n as f64 } else { -(n as f64) }) * 10.0 + 0.5) as i64 == -69i64 { right += 1i64 } else { print_i64(113i64) }
  if (if (if x < 0.0 { n as f64 } else { -(n as f64) }) > 1.5 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(114i64) }
  if (if (if x < 0.0 { n as f64 } else { -(n as f64) }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(115i64) }
  if halfi((if x < 0.0 { n as f64 } else { -(n as f64) }) as i64) == -3i64 { right += 1i64 } else { print_i64(116i64) }
  if (if x < 0.0 { arr[0] } else { arr[1] }) * 10.0 + 0.5 == 98.0 { right += 1i64 } else { print_i64(117i64) }
  if 10.0 - (if x < 0.0 { arr[0] } else { arr[1] }) == 0.25 { right += 1i64 } else { print_i64(118i64) }
  if -(if x < 0.0 { arr[0] } else { arr[1] }) == -9.75 { right += 1i64 } else { print_i64(119i64) }
  if half((if x < 0.0 { arr[0] } else { arr[1] })) == 4.875 { right += 1i64 } else { print_i64(120i64) }
  if both(1.0, (if x < 0.0 { arr[0] } else { arr[1] }) + 0.25) == -9.0 { right += 1i64 } else { print_i64(121i64) }
  if ((if x < 0.0 { arr[0] } else { arr[1] }) * 10.0 + 0.5) as i64 == 98i64 { right += 1i64 } else { print_i64(122i64) }
  if (if (if x < 0.0 { arr[0] } else { arr[1] }) > 1.5 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(123i64) }
  if (if (if x < 0.0 { arr[0] } else { arr[1] }) + 0.5 < 0.25 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(124i64) }
  if halfi((if x < 0.0 { arr[0] } else { arr[1] }) as i64) == 4i64 { right += 1i64 } else { print_i64(125i64) }
  if (if n < 0i64 { -n } else { n }) * 10i64 + 5i64 == 75i64 { right += 1i64 } else { print_i64(126i64) }
  if ((if n < 0i64 { -n } else { n }) as f64 * 2.5) as i64 == 17i64 { right += 1i64 } else { print_i64(127i64) }
  if halfi((if n < 0i64 { -n } else { n })) == 3i64 { right += 1i64 } else { print_i64(128i64) }
  if (if (if n < 0i64 { -n } else { n }) > 3i64 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(129i64) }
  if (if n > 0i64 { -n } else { n }) * 10i64 + 5i64 == -65i64 { right += 1i64 } else { print_i64(130i64) }
  if ((if n > 0i64 { -n } else { n }) as f64 * 2.5) as i64 == -17i64 { right += 1i64 } else { print_i64(131i64) }
  if halfi((if n > 0i64 { -n } else { n })) == -3i64 { right += 1i64 } else { print_i64(132i64) }
  if (if (if n > 0i64 { -n } else { n }) > 3i64 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(133i64) }
  if (match n { 7i64 => -n, _ => 3i64 }) * 10i64 + 5i64 == -65i64 { right += 1i64 } else { print_i64(134i64) }
  if ((match n { 7i64 => -n, _ => 3i64 }) as f64 * 2.5) as i64 == -17i64 { right += 1i64 } else { print_i64(135i64) }
  if halfi((match n { 7i64 => -n, _ => 3i64 })) == -3i64 { right += 1i64 } else { print_i64(136i64) }
  if (if (match n { 7i64 => -n, _ => 3i64 }) > 3i64 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(137i64) }
  if ({ let y = n + 1i64; -y }) * 10i64 + 5i64 == -75i64 { right += 1i64 } else { print_i64(138i64) }
  if (({ let y = n + 1i64; -y }) as f64 * 2.5) as i64 == -20i64 { right += 1i64 } else { print_i64(139i64) }
  if halfi(({ let y = n + 1i64; -y })) == -4i64 { right += 1i64 } else { print_i64(140i64) }
  if (if ({ let y = n + 1i64; -y }) > 3i64 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(141i64) }
  if (if x < 0.0 { 1i64 } else { x as i64 }) * 10i64 + 5i64 == 25i64 { right += 1i64 } else { print_i64(142i64) }
  if ((if x < 0.0 { 1i64 } else { x as i64 }) as f64 * 2.5) as i64 == 5i64 { right += 1i64 } else { print_i64(143i64) }
  if halfi((if x < 0.0 { 1i64 } else { x as i64 })) == 1i64 { right += 1i64 } else { print_i64(144i64) }
  if (if (if x < 0.0 { 1i64 } else { x as i64 }) > 3i64 { 1i64 } else { 0i64 }) == 0i64 { right += 1i64 } else { print_i64(145i64) }
  if (if (if x > 1.0 { x } else { 0.5 }) > 2.0 { 11i64 } else { 12i64 }) * 10i64 + 5i64 == 115i64 { right += 1i64 } else { print_i64(146i64) }
  if ((if (if x > 1.0 { x } else { 0.5 }) > 2.0 { 11i64 } else { 12i64 }) as f64 * 2.5) as i64 == 27i64 { right += 1i64 } else { print_i64(147i64) }
  if halfi((if (if x > 1.0 { x } else { 0.5 }) > 2.0 { 11i64 } else { 12i64 })) == 5i64 { right += 1i64 } else { print_i64(148i64) }
  if (if (if (if x > 1.0 { x } else { 0.5 }) > 2.0 { 11i64 } else { 12i64 }) > 3i64 { 1i64 } else { 0i64 }) == 1i64 { right += 1i64 } else { print_i64(149i64) }
  right
}
pub fn main() { print_i64(check(2.75, 7i64, Pick::B(1.25), P { v: 3.25, n: 4i64 }, [8.5, 9.75])) }
