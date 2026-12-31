// std/live.ph: counts that stay right while things change, so nothing has to be counted again.
//
//   use std::live::{LiveCounts, live_bytes};
//   let mut live = live_bytes(pixels)       // or live_counts(numbers, 1000) for whole numbers 0 to 999
//   live.change(old, new)                   // tell it about every edit
//   live.at_least(200)                      // how many are 200 or more, right now
//   live.nth(live.total() / 2)              // the median, right now
//
// An edit takes four additions, however many things there are. Asking the same question again takes none. A new
// question adds up about two square roots of the number of kinds: 32 numbers for bytes. The one promise it needs is
// that every edit is told to it. Counting from the start is still quicker for a handful of questions about a list
// that's never asked about again.

// `most` is how many different numbers there can be. `width` numbers share a group, and `group` holds their sums.
// `hits` always answers "how many are `cut` or more", for the last `cut` somebody asked about.
pub struct LiveCounts {
  pub most: i64, pub width: i64, pub all: i64, pub cut: i64, pub hits: i64,
  pub one: tensor<i64>[0], pub group: tensor<i64>[0]
}

const LIVE_MOST: i64 = 16777216

fn live_empty(most: i64) -> LiveCounts {
  if most < 1 || most > LIVE_MOST { stop("live counts can keep 1 to 16777216 different numbers") }
  let mut width = 1
  while width * width < most { width *= 2 }
  let ones = most as usize
  let groups = (most / width + 1) as usize
  LiveCounts(most, width, 0, 0, 0, tensor<i64>[ones](0), tensor<i64>[groups](0))
}

fn live_sum_groups(live: &mut LiveCounts) {
  let one = live.one.as_flat()
  let sums = live.group.as_flat_mut()
  let mut all = 0
  for i in 0..live.most { sums[i / live.width] += one[i]; all += one[i] }
  live.all = all
  live.hits = all
}

// Counts a list of bytes.
pub fn live_bytes(data: &[u8]) -> LiveCounts {
  let mut live = live_empty(256)
  let one = live.one.as_flat_mut()
  for i in 0..data.len() { one[data[i] as i64] += 1 }
  live_sum_groups(&mut live)
  live
}

// Counts whole numbers from 0 up to but not including `most`.
pub fn live_counts(data: &[i64], most: i64) -> LiveCounts {
  let mut live = live_empty(most)
  let one = live.one.as_flat_mut()
  for i in 0..data.len() {
    let v = data[i]
    if v < 0 || v >= most { stop("a number is outside what these live counts keep") }
    one[v] += 1
  }
  live_sum_groups(&mut live)
  live
}

fn live_check(live: &LiveCounts, v: i64) {
  if v < 0 || v >= live.most { stop("a number is outside what these live counts keep") }
}

pub fn LiveCounts__add(self: &mut LiveCounts, v: i64) {
  live_check(self, v)
  let g = v / self.width
  self.one[v] += 1
  self.group[g] += 1
  self.all += 1
  if v >= self.cut { self.hits += 1 }
}

pub fn LiveCounts__remove(self: &mut LiveCounts, v: i64) {
  live_check(self, v)
  if self.one[v] < 1 { stop("that number isn't there to take away") }
  let g = v / self.width
  self.one[v] -= 1
  self.group[g] -= 1
  self.all -= 1
  if v >= self.cut { self.hits -= 1 }
}

// One thing went from `old` to `new`.
pub fn LiveCounts__change(self: &mut LiveCounts, old: i64, new: i64) {
  live_check(self, new)
  LiveCounts__remove(self, old)
  LiveCounts__add(self, new)
}

pub fn LiveCounts__total(self: &LiveCounts) -> i64 { self.all }

pub fn LiveCounts__count(self: &LiveCounts, v: i64) -> i64 { if v < 0 || v >= self.most { 0 } else { self.one[v] } }

// How many are `cut` or more.
pub fn LiveCounts__at_least(self: &mut LiveCounts, cut: i64) -> i64 {
  if cut == self.cut { return self.hits }
  if cut <= 0 { return self.all }
  if cut >= self.most { return 0 }
  let one = self.one.as_flat()
  let sums = self.group.as_flat()
  let next = cut / self.width + 1
  let mut hits = 0
  for i in cut..min(next * self.width, self.most) { hits += one[i] }
  for g in next..sums.len() as i64 { hits += sums[g] }
  self.cut = cut
  self.hits = hits
  hits
}

pub fn LiveCounts__below(self: &mut LiveCounts, cut: i64) -> i64 { self.all - LiveCounts__at_least(self, cut) }

// The number in place `k` if they stood in order, smallest first and starting at 0.
pub fn LiveCounts__nth(self: &LiveCounts, k: i64) -> i64 {
  if k < 0 || k >= self.all { stop("there aren't that many numbers") }
  let mut left = k
  let mut g = 0
  while left >= self.group[g] { left -= self.group[g]; g += 1 }
  let mut v = g * self.width
  while left >= self.one[v] { left -= self.one[v]; v += 1 }
  v
}
