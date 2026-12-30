// Count one shipment in a shared list of box quantities. The end is exclusive.
// phasec verify examples/onboarding_inventory_loop.ph
// phasec test examples/onboarding_inventory_loop.ph

fn units(boxes: &[u8], first: usize, end: usize) -> i64
  requires first <= end
  requires end <= boxes.len
  requires end <= 1000000
{
  let mut total: i64 = 0
  for i in first..end {
    total += boxes[i] as i64
  }
  total
}

#test
fn split_delivery() -> bool {
  let boxes = [18u8, 12u8, 25u8, 8u8]
  let early = units(&boxes, 0, 3)
  let late = units(&boxes, 3, 4)
  early == 55 && late == 8 && early + late == units(&boxes, 0, 4)
}

#test
fn end_of_list() -> i32 {
  let boxes = [0u8, 255u8, 255u8]
  if units(&boxes, 3, 3) != 0 { return 1i32 }
  if units(&boxes, 1, 3) != 510 { return 1i32 }
  0i32
}

fn main() {
  let boxes = [18u8, 12u8, 25u8, 8u8]
  print_i64(units(&boxes, 0, 3))
}
