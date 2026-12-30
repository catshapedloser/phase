//! Which value does a `match` forget? Works on whole patterns, so a case hidden inside another
//! (`Some(Free)` without `Some(Held(_))`) is found too. The method is the usual one from
//! Maranget, "Warnings for pattern matching" (JFP 2007), and it hands back an example to show.

use crate::HirType;
use phase_ast::{Expr, ExprKind, Literal, Pattern, PatternKind};
use std::collections::HashSet;

/// What the walk needs to know about names.
pub trait Names {
    fn resolve(&self, ty: &HirType) -> HirType;
    /// A plain name in a pattern can be a constant's value, not a new name for whatever is there.
    /// `Some(Some(case))` is a constant that is one bare case, `Some(None)` any other constant.
    fn constant(&self, name: &str) -> Option<Option<String>>;
}

/// A pattern reduced to what decides if it fits.
#[derive(Clone)]
enum Shape {
    Any,
    /// A variant, `true`, `false`, or the one shape a tuple has.
    Made(String, Vec<Shape>),
    /// A number, letter, text or constant: one value out of too many to list.
    One,
}

/// An example that no arm covers, written as a pattern, or `None` when every value has an arm.
pub fn forgotten(names: &dyn Names, ty: &HirType, arms: &[&Pattern]) -> Option<String> {
    if arms.is_empty() {
        return None;
    }
    let rows: Vec<Vec<Shape>> = arms.iter().map(|p| vec![shape(names, p, ty)]).collect();
    walk(names, &rows, std::slice::from_ref(ty), 0).map(|mut found| found.remove(0))
}

/// The case a constant's value is, when it is one with nothing inside: `Shade::Dark`, `true`.
pub fn bare_case(value: &Expr) -> Option<String> {
    match &value.kind {
        ExprKind::Path(path) => path.segments.last().cloned(),
        ExprKind::Literal(Literal::Bool(b)) => Some(b.to_string()),
        _ => None,
    }
}

fn under_refs(names: &dyn Names, ty: &HirType) -> HirType {
    match names.resolve(ty) {
        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => under_refs(names, &inner),
        other => other,
    }
}

/// Every way a value of this type can be made, or `None` when there are too many to list.
fn makers(ty: &HirType) -> Option<Vec<(String, Vec<HirType>)>> {
    match ty {
        HirType::Bool => Some(vec![("true".into(), vec![]), ("false".into(), vec![])]),
        HirType::Tuple(parts) => Some(vec![(String::new(), parts.clone())]),
        HirType::Enum { variants, .. } if !variants.is_empty() => Some(variants.clone()),
        _ => None,
    }
}

fn shape(names: &dyn Names, pat: &Pattern, ty: &HirType) -> Shape {
    let ty = under_refs(names, ty);
    let parts_of = |maker: &str| {
        makers(&ty).and_then(|all| all.into_iter().find(|(n, _)| n == maker)).map(|(_, parts)| parts)
    };
    let inside = |pats: &[Pattern], tys: Vec<HirType>| -> Vec<Shape> {
        let part = |i: usize| tys.get(i).cloned().unwrap_or(HirType::Infer(0));
        pats.iter().enumerate().map(|(i, p)| shape(names, p, &part(i))).collect()
    };
    match &pat.kind {
        PatternKind::Wildcard => Shape::Any,
        PatternKind::Bool(b) => Shape::Made(b.to_string(), vec![]),
        PatternKind::Int { .. } | PatternKind::Char(_) | PatternKind::Str(_) => Shape::One,
        PatternKind::Tuple(pats) => Shape::Made(String::new(), inside(pats, parts_of("").unwrap_or_default())),
        PatternKind::VariantTuple { path, patterns } => {
            let name = path.segments.last().cloned().unwrap_or_default();
            let tys = parts_of(&name).unwrap_or_default();
            Shape::Made(name, inside(patterns, tys))
        }
        PatternKind::Path(path) => {
            let name = path.segments.last().cloned().unwrap_or_default();
            match parts_of(&name) {
                Some(parts) => Shape::Made(name, vec![Shape::Any; parts.len()]),
                None if path.segments.len() > 1 => Shape::One,
                None => match names.constant(&name) {
                    Some(Some(case)) if parts_of(&case).is_some() => Shape::Made(case, vec![]),
                    Some(_) => Shape::One,
                    None => Shape::Any,
                },
            }
        }
    }
}

/// `rows` are the arms, one shape for each type in `tys`. Finds one value for each type that no row fits.
fn walk(names: &dyn Names, rows: &[Vec<Shape>], tys: &[HirType], deep: usize) -> Option<Vec<String>> {
    let Some((first, rest)) = tys.split_first() else {
        return if rows.is_empty() { Some(vec![]) } else { None };
    };
    // A type that holds itself can go down forever, but only as deep as the arms are written.
    if deep > 64 {
        return None;
    }
    let first = under_refs(names, first);
    let used: HashSet<&str> = rows
        .iter()
        .filter_map(|r| match &r[0] {
            Shape::Made(name, _) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    // Nobody looks inside, or it can't be listed: only the arms that take anything count.
    // Numbers and letters are the exception. A match on them with no `_` is allowed and stops the program
    // when nothing fits (tests/safety/stops/match_no_arm_*.ph), so an arm for one number counts here too.
    let stops_itself = matches!(first, HirType::Int(_) | HirType::UInt(_) | HirType::Char | HirType::Infer(_));
    let takes = |s: &Shape| matches!(s, Shape::Any) || (stops_itself && matches!(s, Shape::One));
    let open = |rows: &[Vec<Shape>]| -> Vec<Vec<Shape>> {
        rows.iter().filter(|r| takes(&r[0])).map(|r| r[1..].to_vec()).collect()
    };
    let all = match makers(&first) {
        Some(all) if !used.is_empty() => all,
        // The type isn't known yet, so neither are its cases. Say nothing, and the program still stops if it gets there.
        None if !used.is_empty() => return None,
        _ => {
            let mut found = walk(names, &open(rows), rest, deep + 1)?;
            found.insert(0, "_".into());
            return Some(found);
        }
    };
    for (name, parts) in &all {
        let fits: Vec<Vec<Shape>> = rows
            .iter()
            .filter_map(|r| {
                let mut inner = match &r[0] {
                    Shape::Any => vec![Shape::Any; parts.len()],
                    Shape::Made(n, inner) if n == name && inner.len() == parts.len() => inner.clone(),
                    _ => return None,
                };
                inner.extend_from_slice(&r[1..]);
                Some(inner)
            })
            .collect();
        let mut next = parts.clone();
        next.extend_from_slice(rest);
        if let Some(mut found) = walk(names, &fits, &next, deep + 1) {
            let after = found.split_off(parts.len());
            let written = match (name.is_empty(), found.is_empty()) {
                (false, true) => name.clone(),
                _ => format!("{name}({})", found.join(", ")),
            };
            return Some(std::iter::once(written).chain(after).collect());
        }
    }
    None
}
