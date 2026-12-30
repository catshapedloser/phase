//! Growing lists of the program's own things: `let mut xs = []` and then `xs.push(Seat(1, 2))`.
//!
//! The library can't know `Seat`, so a list of them is written here, in Phase, for each struct a
//! program keeps in a list. It is checked and built like the rest of the program.
//!
//! Each field is kept in its own row of memory, so a question about one field reads only that field.
//! `settle.rs` decides which lists a program needs and asks for their words by name:
//! `List_Seat__push`, `List_Seat__filter` and so on.

use phase_ast::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;

const PREFIX: &str = "List_";

/// The name of a list that holds `thing`.
pub(crate) fn list_of(thing: &str) -> String {
    format!("{PREFIX}{thing}")
}

/// What a list made here holds: `Seat` for `List_Seat`.
pub(crate) fn held_by(list: &str) -> Option<&str> {
    list.strip_prefix(PREFIX).filter(|thing| !thing.is_empty() && !thing.contains("__"))
}

/// The row that holds one field. Never clashes with `n` and `cap`, which every list has.
pub(crate) fn row_of(field: &str) -> String {
    format!("of_{field}")
}

/// How one field is kept.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Row {
    /// Side by side: numbers, `true` and `false`, `str`, and things made only of those.
    Flat { ty: String, zero: String },
    /// Text the program made.
    Text,
    /// A struct that owns text itself, in a list of its own.
    Thing(String),
}

/// The structs and enums a program has.
#[derive(Default)]
pub(crate) struct Things {
    structs: HashMap<String, Vec<(String, TypeExpr)>>,
    enums: HashMap<String, Vec<(String, Vec<TypeExpr>)>>,
}

impl Things {
    pub(crate) fn of(prog: &Program) -> Things {
        let mut things = Things::default();
        for item in &prog.items {
            match &item.body {
                ItemBody::Struct(d) if d.type_params.is_empty() && d.mode != Some(Mode::Lin) => {
                    let fields = d.fields.iter().map(|f| (f.name.clone(), f.ty.clone())).collect();
                    things.structs.insert(d.name.clone(), fields);
                }
                ItemBody::Enum(d) if d.type_params.is_empty() && d.mode != Some(Mode::Lin) => {
                    let cases = d.variants.iter().map(|v| (v.name.clone(), v.payload.clone())).collect();
                    things.enums.insert(d.name.clone(), cases);
                }
                _ => {}
            }
        }
        things
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.structs.contains_key(name) || self.enums.contains_key(name)
    }

    /// How a list keeps each field of `thing`, or `None` when a list can't hold it.
    pub(crate) fn rows(&self, thing: &str) -> Option<Vec<(String, Row)>> {
        self.rows_within(thing, 0)
    }

    fn rows_within(&self, thing: &str, depth: usize) -> Option<Vec<(String, Row)>> {
        let fields = self.structs.get(thing).filter(|f| !f.is_empty())?;
        fields
            .iter()
            .map(|(name, ty)| {
                let row = match (is_text(ty), self.zero(ty, 0)) {
                    (true, _) => Row::Text,
                    (_, Some(zero)) => Row::Flat { ty: written(ty)?, zero },
                    _ if ty.mode.is_some() || ty.region.is_some() || depth > 8 => return None,
                    _ => {
                        let inner = written(ty)?;
                        self.rows_within(&inner, depth + 1)?;
                        Row::Thing(inner)
                    }
                };
                Some((name.clone(), row))
            })
            .collect()
    }

    /// Something to fill new memory with until a real value goes in.
    fn zero(&self, ty: &TypeExpr, depth: usize) -> Option<String> {
        if depth > 8 || ty.mode.is_some() || ty.region.is_some() {
            return None;
        }
        match &ty.base {
            BaseType::Named { path, type_args } if path.segments.len() == 1 && type_args.is_empty() => {
                let name = path.segments[0].as_str();
                let all = |tys: &mut dyn Iterator<Item = &TypeExpr>| {
                    let parts: Option<Vec<_>> = tys.map(|t| self.zero(t, depth + 1)).collect();
                    parts.map(|p| p.join(", "))
                };
                if let Some(fields) = self.structs.get(name) {
                    return all(&mut fields.iter().map(|(_, t)| t)).map(|parts| format!("{name}({parts})"));
                }
                if let Some(cases) = self.enums.get(name) {
                    return cases.iter().find_map(|(case, holds)| match holds.is_empty() {
                        true => Some(format!("{name}::{case}")),
                        false => all(&mut holds.iter()).map(|parts| format!("{name}::{case}({parts})")),
                    });
                }
                match name {
                    "i64" => Some("0".to_string()),
                    "i32" | "i16" | "i8" | "u64" | "u32" | "u16" | "u8" | "usize" | "f32" => Some(format!("0 as {name}")),
                    "f64" => Some("0.0".to_string()),
                    "bool" => Some("false".to_string()),
                    "str" => Some("\"\"".to_string()),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The Phase source for every word in `wanted` that belongs to a list of the program's own things.
    pub(crate) fn source(&self, wanted: &BTreeSet<String>) -> String {
        let mut lists: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for word in wanted {
            let Some((list, action)) = word.split_once("__") else { continue };
            if let Some(thing) = held_by(list) {
                lists.entry(thing).or_default().insert(action);
            }
        }
        // A list of things that hold things keeps those in a list too.
        let mut left: Vec<String> = lists.keys().map(|t| t.to_string()).collect();
        let mut inner = BTreeSet::new();
        while let Some(thing) = left.pop() {
            for (_, row) in self.rows(&thing).unwrap_or_default() {
                if let Row::Thing(x) = row {
                    if inner.insert(x.clone()) {
                        left.push(x);
                    }
                }
            }
        }
        for thing in &inner {
            lists.entry(thing).or_default();
        }
        let mut out = String::new();
        for (thing, actions) in lists {
            if let Some(rows) = self.rows(thing) {
                write_list(&mut out, thing, &rows);
                for other in actions.iter().filter_map(|a| a.strip_prefix("map_")).filter_map(held_by) {
                    write_map(&mut out, lending(&rows), thing, &format!("map_{}", list_of(other)), other, &list_of(other));
                }
            }
        }
        out
    }
}

fn is_text(ty: &TypeExpr) -> bool {
    match &ty.base {
        BaseType::Tensor { elem, .. } => {
            ty.mode.is_none() && ty.region.is_none() && written(elem).as_deref() == Some("u8")
        }
        _ => false,
    }
}

fn written(ty: &TypeExpr) -> Option<String> {
    match &ty.base {
        BaseType::Named { path, type_args } if type_args.is_empty() && path.segments.len() == 1 => {
            Some(path.segments[0].clone())
        }
        _ => None,
    }
}

/// How a rule such as `|s| s.price > 3` gets the thing it looks at. A thing that owns its text is
/// lent out, and any other is handed over whole, so what the rule gives back never looks into it.
fn lending(rows: &[(String, Row)]) -> &'static str {
    if rows.iter().any(|(_, r)| !matches!(r, Row::Flat { .. })) { "&" } else { "" }
}

fn write_map(out: &mut String, lend: &str, thing: &str, word: &str, gives: &str, into: &str) {
    let list = list_of(thing);
    let start = match held_by(into) {
        Some(_) => format!("{into}__new()"),
        None => match into {
            "VecF64" => "fvec()".to_string(),
            "StrList" => "list()".to_string(),
            _ => "vec()".to_string(),
        },
    };
    let _ = write!(
        out,
        "fn {list}__{word}(v: &{list}, f: fn({lend}{thing}) -> {gives}) -> {into} {{
  let mut out = {start}
  for i in 0..v.n {{
    let x = {list}__index(v, i)
    out.push(f({lend}x))
  }}
  out
}}
"
    );
}

fn write_list(out: &mut String, thing: &str, rows: &[(String, Row)]) {
    let list = list_of(thing);
    let lend = lending(rows);
    let flat = || rows.iter().filter_map(|(f, r)| match r {
        Row::Flat { ty, zero } => Some((row_of(f), ty, zero)),
        Row::Text | Row::Thing(_) => None,
    });
    let each = |flat: &str, text: &str, thing: &str, between: &str| -> String {
        let one = |(f, r): &(String, Row)| {
            let line = match r {
                Row::Flat { .. } => flat,
                Row::Text => text,
                Row::Thing(_) => thing,
            };
            line.replace("ROW", &row_of(f)).replace("FIELD", f)
        };
        rows.iter().map(one).collect::<Vec<_>>().join(between)
    };
    let types: String = rows
        .iter()
        .map(|(f, r)| match r {
            Row::Flat { ty, .. } => format!(", {}: tensor<{ty}>[0]", row_of(f)),
            Row::Text => format!(", {}: StrList", row_of(f)),
            Row::Thing(x) => format!(", {}: {}", row_of(f), list_of(x)),
        })
        .collect();
    let empty: String = rows
        .iter()
        .map(|(f, r)| match r {
            Row::Flat { ty, zero } => format!(", {}: tensor<{ty}>[0]({zero})", row_of(f)),
            Row::Text => format!(", {}: list()", row_of(f)),
            Row::Thing(x) => format!(", {}: {}__new()", row_of(f), list_of(x)),
        })
        .collect();
    let grow: String = flat()
        .map(|(row, ty, zero)| {
            format!(
                "    let mut {row} = tensor<{ty}>[cap]({zero})\n    for i in 0..v.n {{ {row}[i] = v.{row}[i] }}\n    v.{row} = {row}\n"
            )
        })
        .collect();
    let put = each("  v.ROW[v.n] = x.FIELD\n", "  v.ROW.push(x.FIELD)\n", "  v.ROW.push(x.FIELD)\n", "");
    let set = each("  v.ROW[at] = x.FIELD\n", "  v.ROW.set(at, x.FIELD)\n", "  v.ROW.set(at, x.FIELD)\n", "");
    let get = each("v.ROW[at]", "v.ROW[at]", "v.ROW[at]", ", ");
    // Rows of plain values move up one by one. Rows that own something take theirs out themselves.
    let close_up = each("  for j in i + 1..v.n { v.ROW[j - 1] = v.ROW[j] }\n", "  v.ROW.take_off(i)\n", "  v.ROW.take_off(i)\n", "");
    let drop_last = each("", "  sl_drop_last(&mut v.ROW)\n", "  let _ = v.ROW.pop()\n", "");
    let _ = write!(
        out,
        "struct {list} {{ n: usize, cap: usize{types} }}
fn {list}__new() -> {list} {{ {list} {{ n: 0, cap: 0{empty} }} }}
fn {list}__len(v: &{list}) -> usize {{ v.n }}
fn {list}__at(v: &{list}, i: usize) -> usize {{
  if i >= v.n {{ __phase_std_stop(\"there is no number {{i as i64}}, the list has {{v.n}}\") }}
  i
}}
fn {list}__push(v: &mut {list}, x: {thing}) {{
  if v.n >= v.cap {{
    let cap = if v.cap < 16 {{ 16 }} else {{ v.cap * 2 }}
{grow}    v.cap = cap
  }}
{put}  v.n += 1
}}
fn {list}__index(v: &{list}, i: usize) -> {thing} {{
  let at = {list}__at(v, i)
  {thing}({get})
}}
fn {list}__set(v: &mut {list}, i: usize, x: {thing}) {{
  let at = {list}__at(v, i)
{set}}}
fn {list}__first(v: &{list}) -> {thing} {{
  __phase_std_need(v.n, \"first\")
  {list}__index(v, 0)
}}
fn {list}__last(v: &{list}) -> {thing} {{
  __phase_std_need(v.n, \"last\")
  {list}__index(v, v.n - 1)
}}
fn {list}__pop(v: &mut {list}) -> {thing} {{
  __phase_std_need(v.n, \"pop\")
  let x = {list}__index(v, v.n - 1)
{drop_last}  v.n -= 1
  x
}}
fn {list}__take_off(v: &mut {list}, i: usize) {{
  if i >= v.n {{ __phase_std_stop(\"can't remove number {{i as i64}}, the list has {{v.n}}\") }}
{close_up}  v.n -= 1
}}
fn {list}__pick(v: &{list}, order: &[usize]) -> {list} {{
  let mut out = {list}__new()
  for i in 0..order.len {{ {list}__push(&mut out, {list}__index(v, order[i])) }}
  out
}}
fn {list}__reversed(v: &{list}) -> {list} {{
  let mut out = {list}__new()
  for i in 0..v.n {{ {list}__push(&mut out, {list}__index(v, v.n - 1 - i)) }}
  out
}}
fn {list}__filter(v: &{list}, f: fn({lend}{thing}) -> bool) -> {list} {{
  let mut out = {list}__new()
  for i in 0..v.n {{
    let x = {list}__index(v, i)
    if f({lend}x) {{ {list}__push(&mut out, x) }}
  }}
  out
}}
fn {list}__count(v: &{list}, f: fn({lend}{thing}) -> bool) -> i64 {{
  let mut n = 0
  for i in 0..v.n {{
    let x = {list}__index(v, i)
    if f({lend}x) {{ n += 1 }}
  }}
  n
}}
fn {list}__any(v: &{list}, f: fn({lend}{thing}) -> bool) -> bool {{ {list}__count(v, f) > 0 }}
fn {list}__all(v: &{list}, f: fn({lend}{thing}) -> bool) -> bool {{ {list}__count(v, f) == v.n as i64 }}
fn {list}__sorted_by(v: &{list}, f: fn({lend}{thing}) -> i64) -> {list} {{
  let keys = {list}__map(v, f)
  let order = Ints__order(&keys.data.as_flat()[0..keys.n])
  {list}__pick(v, order.as_flat())
}}
fn {list}__sorted_by_floats(v: &{list}, f: fn({lend}{thing}) -> f64) -> {list} {{
  let keys = {list}__map_floats(v, f)
  let order = Floats__order(&keys.data.as_flat()[0..keys.n])
  {list}__pick(v, order.as_flat())
}}
fn {list}__sorted_by_texts(v: &{list}, f: fn({lend}{thing}) -> tensor<u8>[0]) -> {list} {{
  let keys = {list}__map_texts(v, f)
  let order = StrList__order(&keys)
  {list}__pick(v, order.as_flat())
}}
"
    );
    write_map(out, lend, thing, "map", "i64", "VecI64");
    write_map(out, lend, thing, "map_floats", "f64", "VecF64");
    write_map(out, lend, thing, "map_texts", "tensor<u8>[0]", "StrList");
}
