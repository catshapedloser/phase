//! Inline `mod name { ... }` resolution, privacy checks, and flattening for `phase-hir`.
//!
//! When a program has no `ItemBody::InlineMod`, `check_and_flatten` does a single linear scan
//! and returns immediately with zero cloning. When inline modules are present, it:
//! - rejects duplicate module names and duplicate item names inside each module (`E_DUPLICATE_NAME`),
//! - resolves `use m::item` and `use m::{a, b}` against inline modules (`E_UNBOUND_MOD_ITEM`, `E_PRIVATE_ITEM`),
//! - rewrites module-qualified paths (`m::item`, `m::Type::method`) and module-local references
//!   to uniquely mangled flat names while respecting local variable shadowing,
//! - leaves `super::...` paths unresolved so existing `E_UNKNOWN_TYPE` behavior is preserved,
//! - records `(owner_mod, display_name, private_fields)` for structs/soa tables declared inside
//!   inline modules and `owner_mod` for functions/qkernels so `Checker` enforces `E_PRIVATE_ITEM`
//!   on field reads, borrows, writes, calls, and struct constructors from outside the owning module.

use std::collections::{HashMap, HashSet};

use phase_ast::*;
use phase_lexer::Span;

use crate::TypeDiag;

pub struct InlineModInfo {
    pub flattened: Option<Program>,
    pub struct_privacy: HashMap<String, (String, String, HashSet<String>)>,
    pub fn_owner_mod: HashMap<String, String>,
    pub diags: Vec<TypeDiag>,
}

#[derive(Clone)]
struct ModEntry {
    mangled: String,
    is_pub: bool,
    is_type: bool,
    is_struct_or_enum: bool,
}

#[derive(Default)]
struct ModScope {
    child_mods: HashMap<String, bool>, // child_name -> is_pub
    types: HashMap<String, ModEntry>,
    values: HashMap<String, ModEntry>,
    use_types: HashMap<String, String>,  // local_name -> mangled
    use_values: HashMap<String, String>, // local_name -> mangled
    use_mods: HashMap<String, String>,   // local_name -> target_mod_path
}

fn join_mod(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}::{name}")
    }
}

fn mangle(mod_path: &str, name: &str) -> String {
    if mod_path.is_empty() {
        name.to_string()
    } else {
        format!("__mod_{}__{}", mod_path.replace("::", "__"), name)
    }
}

fn is_same_or_child_mod(cur_mod: &str, owner_mod: &str) -> bool {
    if owner_mod.is_empty() {
        return true;
    }
    cur_mod == owner_mod
        || (cur_mod.starts_with(owner_mod) && cur_mod.as_bytes().get(owner_mod.len()) == Some(&b':'))
}

fn has_inline_mod(prog: &Program) -> bool {
    prog.items
        .iter()
        .any(|it| matches!(it.body, ItemBody::InlineMod { .. }))
}

struct Flattener {
    mods: HashMap<String, ModScope>,
    struct_privacy: HashMap<String, (String, String, HashSet<String>)>,
    fn_owner_mod: HashMap<String, String>,
    diags: Vec<TypeDiag>,
}

impl Flattener {
    fn new() -> Self {
        let mut mods = HashMap::new();
        mods.insert(String::new(), ModScope::default());
        Self {
            mods,
            struct_privacy: HashMap::new(),
            fn_owner_mod: HashMap::new(),
            diags: Vec::new(),
        }
    }

    fn diag(&mut self, code: &str, msg: impl Into<String>, span: Span, node_id: Option<NodeId>) {
        self.diags.push(TypeDiag {
            code: code.to_string(),
            message: msg.into(),
            span,
            node_id,
        });
    }

    fn collect_scope(&mut self, mod_path: &str, items: &[Item]) {
        self.mods.entry(mod_path.to_string()).or_default();

        let mut local_types: HashMap<String, ModEntry> = HashMap::new();
        let mut local_values: HashMap<String, ModEntry> = HashMap::new();
        let mut local_child_mods: HashMap<String, bool> = HashMap::new();

        for item in items {
            match &item.body {
                ItemBody::InlineMod { name, items: sub } => {
                    let child_path = join_mod(mod_path, name);
                    if local_child_mods.contains_key(name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate module `{name}`"),
                            item.span,
                            Some(item.id),
                        );
                    } else {
                        local_child_mods.insert(name.clone(), item.is_pub);
                        self.collect_scope(&child_path, sub);
                    }
                }
                ItemBody::TypeAlias { name, .. } => {
                    let mangled = mangle(mod_path, name);
                    if local_types.contains_key(name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate type name `{name}`"),
                            item.span,
                            Some(item.id),
                        );
                    } else {
                        local_types.insert(
                            name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: true,
                                is_struct_or_enum: false,
                            },
                        );
                    }
                }
                ItemBody::Struct(s) => {
                    let mangled = mangle(mod_path, &s.name);
                    if local_types.contains_key(&s.name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate type name `{}`", s.name),
                            item.span,
                            Some(item.id),
                        );
                    } else {
                        if !mod_path.is_empty() {
                            let priv_fields: HashSet<String> = s
                                .fields
                                .iter()
                                .filter(|f| !f.is_pub)
                                .map(|f| f.name.clone())
                                .collect();
                            if !priv_fields.is_empty() {
                                self.struct_privacy.insert(
                                    mangled.clone(),
                                    (mod_path.to_string(), s.name.clone(), priv_fields),
                                );
                            }
                        }
                        local_types.insert(
                            s.name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: true,
                                is_struct_or_enum: true,
                            },
                        );
                    }
                }
                ItemBody::SoaTable(s) => {
                    let mangled = mangle(mod_path, &s.name);
                    if local_types.contains_key(&s.name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate type name `{}`", s.name),
                            item.span,
                            Some(item.id),
                        );
                    } else {
                        if !mod_path.is_empty() {
                            let priv_fields: HashSet<String> = s
                                .fields
                                .iter()
                                .filter(|f| !f.is_pub)
                                .map(|f| f.name.clone())
                                .collect();
                            if !priv_fields.is_empty() {
                                self.struct_privacy.insert(
                                    mangled.clone(),
                                    (mod_path.to_string(), s.name.clone(), priv_fields),
                                );
                            }
                        }
                        local_types.insert(
                            s.name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: true,
                                is_struct_or_enum: true,
                            },
                        );
                    }
                }
                ItemBody::Enum(e) => {
                    let mangled = mangle(mod_path, &e.name);
                    if local_types.contains_key(&e.name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate type name `{}`", e.name),
                            item.span,
                            Some(item.id),
                        );
                    } else {
                        local_types.insert(
                            e.name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: true,
                                is_struct_or_enum: true,
                            },
                        );
                    }
                }
                ItemBody::Const { name, .. } => {
                    let mangled = mangle(mod_path, name);
                    if local_values.contains_key(name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate name `{name}`"),
                            item.span,
                            Some(item.id),
                        );
                    } else {
                        local_values.insert(
                            name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: false,
                                is_struct_or_enum: false,
                            },
                        );
                    }
                }
                ItemBody::Fn(f) => {
                    let mangled = mangle(mod_path, &f.sig.name);
                    if local_values.contains_key(&f.sig.name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate name `{}`", f.sig.name),
                            f.sig.span,
                            Some(item.id),
                        );
                    } else {
                        if !mod_path.is_empty() {
                            self.fn_owner_mod
                                .insert(mangled.clone(), mod_path.to_string());
                        }
                        local_values.insert(
                            f.sig.name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: false,
                                is_struct_or_enum: false,
                            },
                        );
                    }
                }
                ItemBody::QKernel(qk) => {
                    let mangled = mangle(mod_path, &qk.name);
                    if local_values.contains_key(&qk.name) {
                        self.diag(
                            "E_DUPLICATE_NAME",
                            format!("duplicate name `{}`", qk.name),
                            qk.span,
                            Some(item.id),
                        );
                    } else {
                        if !mod_path.is_empty() {
                            self.fn_owner_mod
                                .insert(mangled.clone(), mod_path.to_string());
                        }
                        local_values.insert(
                            qk.name.clone(),
                            ModEntry {
                                mangled,
                                is_pub: item.is_pub,
                                is_type: false,
                                is_struct_or_enum: false,
                            },
                        );
                    }
                }
                ItemBody::Extern(ext) => {
                    for sig in &ext.sigs {
                        local_values.insert(
                            sig.name.clone(),
                            ModEntry {
                                mangled: sig.name.clone(),
                                is_pub: item.is_pub,
                                is_type: false,
                                is_struct_or_enum: false,
                            },
                        );
                    }
                }
                ItemBody::Mod { .. } | ItemBody::Use(_) => {}
            }
        }

        let scope = self.mods.get_mut(mod_path).expect("scope created");
        scope.child_mods = local_child_mods;
        scope.types = local_types;
        scope.values = local_values;
    }

    fn collect_uses_in_scope(&mut self, mod_path: &str, items: &[Item]) {
        for item in items {
            match &item.body {
                ItemBody::InlineMod { name, items: sub } => {
                    let child = join_mod(mod_path, name);
                    if self.mods.contains_key(&child) {
                        self.collect_uses_in_scope(&child, sub);
                    }
                }
                ItemBody::Use(up) => {
                    let segs = &up.path.segments;
                    if segs.is_empty() || segs[0] == "super" {
                        continue;
                    }
                    if let Some(group) = &up.group {
                        let Some(target_mod) =
                            self.resolve_mod_path_checked(mod_path, segs, item.span, item.id)
                        else {
                            continue;
                        };
                        for member in group {
                            self.bind_use_member(mod_path, &target_mod, member, item.span, item.id);
                        }
                    } else if segs.len() >= 2 {
                        let prefix = &segs[..segs.len() - 1];
                        let member = &segs[segs.len() - 1];
                        let Some(target_mod) =
                            self.resolve_mod_path_checked(mod_path, prefix, item.span, item.id)
                        else {
                            continue;
                        };
                        self.bind_use_member(mod_path, &target_mod, member, item.span, item.id);
                    }
                }
                _ => {}
            }
        }
    }

    fn resolve_mod_path_exact(&self, cur_mod: &str, segs: &[String]) -> Option<String> {
        if segs.is_empty() || segs[0] == "super" {
            return None;
        }
        let first = &segs[0];
        let mut path = if self
            .mods
            .get(cur_mod)
            .is_some_and(|s| s.child_mods.contains_key(first))
        {
            join_mod(cur_mod, first)
        } else if self
            .mods
            .get("")
            .is_some_and(|s| s.child_mods.contains_key(first))
        {
            first.clone()
        } else {
            return None;
        };
        if !self.mods.contains_key(&path) {
            return None;
        }
        for seg in &segs[1..] {
            if self
                .mods
                .get(&path)
                .is_some_and(|s| s.child_mods.contains_key(seg))
            {
                let next = join_mod(&path, seg);
                if self.mods.contains_key(&next) {
                    path = next;
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        Some(path)
    }

    fn bind_use_member(
        &mut self,
        cur_mod: &str,
        target_mod: &str,
        member: &str,
        span: Span,
        id: NodeId,
    ) {
        let Some(tscope) = self.mods.get(target_mod) else {
            return;
        };
        let ty_entry = tscope.types.get(member).cloned();
        let val_entry = tscope.values.get(member).cloned();
        let child_pub = tscope.child_mods.get(member).copied();
        if ty_entry.is_none() && val_entry.is_none() && child_pub.is_none() {
            self.diag(
                "E_UNBOUND_MOD_ITEM",
                format!("module `{target_mod}` has no item `{member}`"),
                span,
                Some(id),
            );
            return;
        }
        let allowed = is_same_or_child_mod(cur_mod, target_mod);
        if let Some(e) = ty_entry {
            if !e.is_pub && !allowed {
                self.diag(
                    "E_PRIVATE_ITEM",
                    format!("item `{target_mod}::{member}` is private"),
                    span,
                    Some(id),
                );
            }
            if let Some(cur) = self.mods.get_mut(cur_mod) {
                cur.use_types.insert(member.to_string(), e.mangled);
            }
        }
        if let Some(e) = val_entry {
            if !e.is_pub && !allowed {
                self.diag(
                    "E_PRIVATE_ITEM",
                    format!("item `{target_mod}::{member}` is private"),
                    span,
                    Some(id),
                );
            }
            if let Some(cur) = self.mods.get_mut(cur_mod) {
                cur.use_values.insert(member.to_string(), e.mangled);
            }
        }
        if let Some(is_pub) = child_pub {
            if !is_pub && !allowed {
                self.diag(
                    "E_PRIVATE_ITEM",
                    format!("module `{target_mod}::{member}` is private"),
                    span,
                    Some(id),
                );
            }
            if let Some(cur) = self.mods.get_mut(cur_mod) {
                cur.use_mods
                    .insert(member.to_string(), join_mod(target_mod, member));
            }
        }
    }

    fn resolve_mod_path_checked(
        &mut self,
        cur_mod: &str,
        segs: &[String],
        span: Span,
        id: NodeId,
    ) -> Option<String> {
        let target = self.resolve_mod_path_exact(cur_mod, segs)?;
        // Check visibility of every intermediate submodule hop relative to `cur_mod`.
        let mut path = if self
            .mods
            .get(cur_mod)
            .is_some_and(|s| s.child_mods.contains_key(&segs[0]))
        {
            join_mod(cur_mod, &segs[0])
        } else {
            segs[0].clone()
        };
        for seg in &segs[1..] {
            if let Some(&child_is_pub) = self
                .mods
                .get(&path)
                .and_then(|s| s.child_mods.get(seg))
            {
                if !child_is_pub && !is_same_or_child_mod(cur_mod, &path) {
                    self.diag(
                        "E_PRIVATE_ITEM",
                        format!("module `{path}::{seg}` is private"),
                        span,
                        Some(id),
                    );
                }
                path = join_mod(&path, seg);
            } else {
                break;
            }
        }
        Some(target)
    }

    fn resolve_qualified_path(
        &mut self,
        cur_mod: &str,
        segments: &[String],
        span: Span,
        id: NodeId,
        prefer_type: bool,
    ) -> Option<Vec<String>> {
        if segments.len() < 2 || segments[0] == "super" {
            return None;
        }
        let first = &segments[0];
        let mut mod_path = if self
            .mods
            .get(cur_mod)
            .is_some_and(|s| s.child_mods.contains_key(first))
        {
            join_mod(cur_mod, first)
        } else if self
            .mods
            .get("")
            .is_some_and(|s| s.child_mods.contains_key(first))
        {
            first.clone()
        } else if let Some(target) = self.mods.get(cur_mod).and_then(|s| s.use_mods.get(first)) {
            target.clone()
        } else {
            return None;
        };
        if !self.mods.contains_key(&mod_path) {
            return None;
        }

        let mut idx = 1usize;
        while idx + 1 < segments.len() {
            let seg = &segments[idx];
            if let Some(&child_is_pub) = self
                .mods
                .get(&mod_path)
                .and_then(|s| s.child_mods.get(seg))
            {
                let next = join_mod(&mod_path, seg);
                if self.mods.contains_key(&next) {
                    if !child_is_pub && !is_same_or_child_mod(cur_mod, &mod_path) {
                        self.diag(
                            "E_PRIVATE_ITEM",
                            format!("module `{mod_path}::{seg}` is private"),
                            span,
                            Some(id),
                        );
                    }
                    mod_path = next;
                    idx += 1;
                    continue;
                }
            }
            break;
        }

        let member = &segments[idx];
        let rest = &segments[idx + 1..];
        let Some(tscope) = self.mods.get(&mod_path) else {
            return None;
        };
        let entry = if prefer_type {
            tscope
                .types
                .get(member)
                .or_else(|| tscope.values.get(member))
                .cloned()
        } else {
            tscope
                .values
                .get(member)
                .or_else(|| tscope.types.get(member))
                .cloned()
        };

        let Some(entry) = entry else {
            self.diag(
                "E_UNBOUND_MOD_ITEM",
                format!("module `{mod_path}` has no item `{member}`"),
                span,
                Some(id),
            );
            return None;
        };

        let allowed = is_same_or_child_mod(cur_mod, &mod_path);
        if !entry.is_pub && !allowed {
            self.diag(
                "E_PRIVATE_ITEM",
                format!("item `{mod_path}::{member}` is private"),
                span,
                Some(id),
            );
        }

        if rest.is_empty() {
            return Some(vec![entry.mangled]);
        }

        if rest.len() == 1 && entry.is_type && entry.is_struct_or_enum {
            let method_key = format!("{member}__{}", rest[0]);
            if let Some(m_entry) = self
                .mods
                .get(&mod_path)
                .and_then(|s| s.values.get(&method_key))
                .cloned()
            {
                if !m_entry.is_pub && !allowed {
                    self.diag(
                        "E_PRIVATE_ITEM",
                        format!("method `{mod_path}::{member}::{}` is private", rest[0]),
                        span,
                        Some(id),
                    );
                }
                return Some(vec![m_entry.mangled]);
            }
            // Enum variant path like `m::Color::Red`.
            let mut out = vec![entry.mangled];
            out.push(rest[0].clone());
            return Some(out);
        }

        self.diag(
            "E_UNBOUND_MOD_ITEM",
            format!("module `{mod_path}` has no item `{}`", segments[idx..].join("::")),
            span,
            Some(id),
        );
        None
    }

    fn resolve_single_name(
        &self,
        cur_mod: &str,
        name: &str,
        prefer_type: bool,
        locals: &[HashSet<String>],
    ) -> Option<String> {
        if !prefer_type && locals.iter().any(|s| s.contains(name)) {
            return None;
        }
        let scope = self.mods.get(cur_mod)?;
        if prefer_type {
            if let Some(e) = scope.types.get(name) {
                return Some(e.mangled.clone());
            }
            if let Some(m) = scope.use_types.get(name) {
                return Some(m.clone());
            }
            None
        } else {
            if let Some(e) = scope.values.get(name) {
                return Some(e.mangled.clone());
            }
            if let Some(e) = scope.types.get(name) {
                return Some(e.mangled.clone());
            }
            if let Some(m) = scope.use_values.get(name) {
                return Some(m.clone());
            }
            if let Some(m) = scope.use_types.get(name) {
                return Some(m.clone());
            }
            None
        }
    }

    fn rewrite_type_expr(&mut self, cur_mod: &str, ty: &mut TypeExpr) {
        match &mut ty.base {
            BaseType::Named { path, type_args } => {
                if path.segments.len() >= 2 {
                    if path.segments[0] == "super" {
                        self.diag(
                            "E_UNKNOWN_TYPE",
                            format!("unknown type `{}`", path.as_joined()),
                            path.span,
                            Some(ty.id),
                        );
                    } else if let Some(new_segs) =
                        self.resolve_qualified_path(cur_mod, &path.segments, path.span, ty.id, true)
                    {
                        path.segments = new_segs;
                    }
                } else if path.segments.len() == 1 {
                    if let Some(mangled) =
                        self.resolve_single_name(cur_mod, &path.segments[0], true, &[])
                    {
                        path.segments[0] = mangled;
                    }
                }
                for ta in type_args {
                    self.rewrite_type_expr(cur_mod, ta);
                }
            }
            BaseType::Ref { inner, .. } => match inner.as_mut() {
                RefInner::Type(t) | RefInner::Slice { elem: t, .. } => {
                    self.rewrite_type_expr(cur_mod, t)
                }
            },
            BaseType::Ptr { inner, .. } => self.rewrite_type_expr(cur_mod, inner),
            BaseType::Array { elem, .. } => self.rewrite_type_expr(cur_mod, elem),
            BaseType::Tensor { elem, .. } | BaseType::Mps { elem, .. } => {
                self.rewrite_type_expr(cur_mod, elem);
            }
            BaseType::Tuple(ts) => {
                for t in ts {
                    self.rewrite_type_expr(cur_mod, t);
                }
            }
            BaseType::Fn { params, ret, .. } => {
                for p in params {
                    self.rewrite_type_expr(cur_mod, p);
                }
                if let Some(r) = ret {
                    self.rewrite_type_expr(cur_mod, r);
                }
            }
            _ => {}
        }
    }

    fn bind_pattern_names(pat: &Pattern, frame: &mut HashSet<String>) {
        match &pat.kind {
            PatternKind::Path(p) if p.segments.len() == 1 => {
                frame.insert(p.segments[0].clone());
            }
            PatternKind::VariantTuple { patterns, .. } | PatternKind::Tuple(patterns) => {
                for p in patterns {
                    Self::bind_pattern_names(p, frame);
                }
            }
            _ => {}
        }
    }

    fn rewrite_pattern(&mut self, cur_mod: &str, pat: &mut Pattern, id: NodeId) {
        match &mut pat.kind {
            PatternKind::Path(p) => {
                if p.segments.len() >= 2 {
                    if let Some(new_segs) =
                        self.resolve_qualified_path(cur_mod, &p.segments, p.span, id, false)
                    {
                        p.segments = new_segs;
                    }
                } else if p.segments.len() == 1 {
                    let is_const = self
                        .mods
                        .get(cur_mod)
                        .is_some_and(|s| s.values.contains_key(&p.segments[0]) || s.use_values.contains_key(&p.segments[0]));
                    if is_const {
                        if let Some(mangled) =
                            self.resolve_single_name(cur_mod, &p.segments[0], false, &[])
                        {
                            p.segments[0] = mangled;
                        }
                    }
                }
            }
            PatternKind::VariantTuple { path, patterns } => {
                if path.segments.len() >= 2 {
                    if let Some(new_segs) =
                        self.resolve_qualified_path(cur_mod, &path.segments, path.span, id, true)
                    {
                        path.segments = new_segs;
                    }
                } else if path.segments.len() == 1 {
                    if let Some(mangled) =
                        self.resolve_single_name(cur_mod, &path.segments[0], true, &[])
                    {
                        path.segments[0] = mangled;
                    }
                }
                for p in patterns {
                    self.rewrite_pattern(cur_mod, p, id);
                }
            }
            PatternKind::Tuple(patterns) => {
                for p in patterns {
                    self.rewrite_pattern(cur_mod, p, id);
                }
            }
            _ => {}
        }
    }

    fn rewrite_block(&mut self, cur_mod: &str, block: &mut Block, locals: &mut Vec<HashSet<String>>) {
        locals.push(HashSet::new());
        for stmt in &mut block.stmts {
            self.rewrite_stmt(cur_mod, stmt, locals);
        }
        if let Some(tail) = &mut block.tail {
            self.rewrite_tail(cur_mod, tail, locals);
        }
        locals.pop();
    }

    fn rewrite_stmt(&mut self, cur_mod: &str, stmt: &mut Stmt, locals: &mut Vec<HashSet<String>>) {
        match stmt {
            Stmt::Tail(t) => self.rewrite_tail(cur_mod, t, locals),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                self.rewrite_block(cur_mod, body, locals);
            }
            Stmt::ParFor { var, iter, body, .. } => {
                self.rewrite_expr(cur_mod, iter, locals);
                let mut f = HashSet::new();
                f.insert(var.clone());
                locals.push(f);
                self.rewrite_block(cur_mod, body, locals);
                locals.pop();
            }
            Stmt::For {
                var,
                pair_var,
                iter,
                body,
                ..
            } => {
                self.rewrite_expr(cur_mod, iter, locals);
                let mut f = HashSet::new();
                f.insert(var.clone());
                if let Some((_, pv, _)) = pair_var {
                    f.insert(pv.clone());
                }
                locals.push(f);
                self.rewrite_block(cur_mod, body, locals);
                locals.pop();
            }
            Stmt::While { cond, body, .. } => {
                self.rewrite_expr(cur_mod, cond, locals);
                self.rewrite_block(cur_mod, body, locals);
            }
        }
    }

    fn rewrite_tail(
        &mut self,
        cur_mod: &str,
        tail: &mut TailStmt,
        locals: &mut Vec<HashSet<String>>,
    ) {
        match tail {
            TailStmt::Let {
                pattern, ty, init, ..
            } => {
                if let Some(t) = ty {
                    self.rewrite_type_expr(cur_mod, t);
                }
                self.rewrite_expr(cur_mod, init, locals);
                if let Some(frame) = locals.last_mut() {
                    Self::bind_pattern_names(pattern, frame);
                }
            }
            TailStmt::Assign { lhs, rhs, .. } => {
                self.rewrite_expr(cur_mod, lhs, locals);
                self.rewrite_expr(cur_mod, rhs, locals);
            }
            TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
                if let Some(v) = value {
                    self.rewrite_expr(cur_mod, v, locals);
                }
            }
            TailStmt::Continue { .. } => {}
            TailStmt::Invariant { cond, .. }
            | TailStmt::Assert { cond, .. }
            | TailStmt::Expr(cond) => {
                self.rewrite_expr(cur_mod, cond, locals);
            }
        }
    }

    fn rewrite_expr(&mut self, cur_mod: &str, expr: &mut Expr, locals: &mut Vec<HashSet<String>>) {
        match &mut expr.kind {
            ExprKind::Path(p) => {
                if p.segments.len() >= 2 {
                    if let Some(new_segs) =
                        self.resolve_qualified_path(cur_mod, &p.segments, p.span, expr.id, false)
                    {
                        p.segments = new_segs;
                    }
                } else if p.segments.len() == 1 {
                    if let Some(mangled) =
                        self.resolve_single_name(cur_mod, &p.segments[0], false, locals)
                    {
                        p.segments[0] = mangled;
                    }
                }
            }
            ExprKind::Tuple(es) | ExprKind::Array(es) => {
                for e in es {
                    self.rewrite_expr(cur_mod, e, locals);
                }
            }
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                self.rewrite_block(cur_mod, b, locals);
            }
            ExprKind::Alloc { ty, size, .. } => {
                self.rewrite_type_expr(cur_mod, ty);
                self.rewrite_expr(cur_mod, size, locals);
            }
            ExprKind::TensorNew { elem_ty, dims, args } => {
                self.rewrite_type_expr(cur_mod, elem_ty);
                for d in dims {
                    self.rewrite_expr(cur_mod, d, locals);
                }
                for a in args {
                    self.rewrite_expr(cur_mod, &mut a.value, locals);
                }
            }
            ExprKind::MpsNew {
                elem_ty,
                length,
                chi,
                args,
            } => {
                self.rewrite_type_expr(cur_mod, elem_ty);
                self.rewrite_expr(cur_mod, length, locals);
                self.rewrite_expr(cur_mod, chi, locals);
                for a in args {
                    self.rewrite_expr(cur_mod, &mut a.value, locals);
                }
            }
            ExprKind::Unary { expr: inner, .. } | ExprKind::Cast { expr: inner, .. } => {
                self.rewrite_expr(cur_mod, inner, locals);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.rewrite_expr(cur_mod, lhs, locals);
                self.rewrite_expr(cur_mod, rhs, locals);
            }
            ExprKind::Range { start, end, .. } => {
                self.rewrite_expr(cur_mod, start, locals);
                self.rewrite_expr(cur_mod, end, locals);
            }
            ExprKind::FieldAccess { target, .. } => {
                self.rewrite_expr(cur_mod, target, locals);
            }
            ExprKind::Index { target, indices } => {
                self.rewrite_expr(cur_mod, target, locals);
                for idx in indices {
                    self.rewrite_expr(cur_mod, idx, locals);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                self.rewrite_expr(cur_mod, callee, locals);
                for a in args {
                    self.rewrite_expr(cur_mod, &mut a.value, locals);
                }
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.rewrite_expr(cur_mod, cond, locals);
                self.rewrite_block(cur_mod, then_block, locals);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => self.rewrite_block(cur_mod, b, locals),
                        ElseBranch::If(e) => self.rewrite_expr(cur_mod, e, locals),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.rewrite_expr(cur_mod, scrutinee, locals);
                for arm in arms {
                    let is_const = matches!(&arm.pattern.kind, PatternKind::Path(p) if p.segments.len() >= 2 || self.mods.get(cur_mod).is_some_and(|s| s.values.contains_key(&p.segments[0]) || s.use_values.contains_key(&p.segments[0])));
                    self.rewrite_pattern(cur_mod, &mut arm.pattern, arm.id);
                    let mut f = HashSet::new();
                    if !is_const {
                        Self::bind_pattern_names(&arm.pattern, &mut f);
                    }
                    locals.push(f);
                    self.rewrite_expr(cur_mod, &mut arm.body, locals);
                    locals.pop();
                }
            }
            ExprKind::ParReduce {
                init,
                var,
                iter,
                body,
                ..
            } => {
                self.rewrite_expr(cur_mod, init, locals);
                self.rewrite_expr(cur_mod, iter, locals);
                let mut f = HashSet::new();
                f.insert(var.clone());
                locals.push(f);
                self.rewrite_block(cur_mod, body, locals);
                locals.pop();
            }
            ExprKind::Closure { params, body, .. } => {
                let mut f = HashSet::new();
                for p in params {
                    if let Some(t) = &mut p.ty {
                        self.rewrite_type_expr(cur_mod, t);
                    }
                    f.insert(p.name.clone());
                }
                locals.push(f);
                self.rewrite_expr(cur_mod, body, locals);
                locals.pop();
            }
            ExprKind::Literal(_) | ExprKind::Unit | ExprKind::QRegNew { .. } | ExprKind::TensorContract { .. } => {}
        }
    }

    fn flatten_items(&mut self, cur_mod: &str, items: &[Item], out: &mut Vec<Item>) {
        for orig in items {
            match &orig.body {
                ItemBody::InlineMod { name, items: sub } => {
                    let child = join_mod(cur_mod, name);
                    if self.mods.contains_key(&child) {
                        self.flatten_items(&child, sub, out);
                    }
                }
                ItemBody::Use(up) => {
                    let segs = &up.path.segments;
                    let is_inline = if up.group.is_some() {
                        self.resolve_mod_path_exact(cur_mod, segs).is_some()
                    } else if segs.len() >= 2 {
                        self.resolve_mod_path_exact(cur_mod, &segs[..segs.len() - 1])
                            .is_some()
                    } else {
                        false
                    };
                    if !is_inline {
                        out.push(orig.clone());
                    }
                }
                _ => {
                    let mut item = orig.clone();
                    match &mut item.body {
                        ItemBody::TypeAlias { name, ty, .. } => {
                            *name = mangle(cur_mod, name);
                            self.rewrite_type_expr(cur_mod, ty);
                        }
                        ItemBody::Struct(s) => {
                            s.name = mangle(cur_mod, &s.name);
                            for f in &mut s.fields {
                                self.rewrite_type_expr(cur_mod, &mut f.ty);
                            }
                        }
                        ItemBody::SoaTable(s) => {
                            s.name = mangle(cur_mod, &s.name);
                            for f in &mut s.fields {
                                self.rewrite_type_expr(cur_mod, &mut f.ty);
                            }
                        }
                        ItemBody::Enum(e) => {
                            e.name = mangle(cur_mod, &e.name);
                            for v in &mut e.variants {
                                for p in &mut v.payload {
                                    self.rewrite_type_expr(cur_mod, p);
                                }
                            }
                        }
                        ItemBody::Const { name, ty, value } => {
                            *name = mangle(cur_mod, name);
                            self.rewrite_type_expr(cur_mod, ty);
                            let mut locals = Vec::new();
                            self.rewrite_expr(cur_mod, value, &mut locals);
                        }
                        ItemBody::Fn(f) => {
                            f.sig.name = mangle(cur_mod, &f.sig.name);
                            let mut locals = vec![HashSet::new()];
                            for p in &mut f.sig.params {
                                self.rewrite_type_expr(cur_mod, &mut p.ty);
                                locals[0].insert(p.name.clone());
                            }
                            if let Some(r) = &mut f.sig.ret_type {
                                self.rewrite_type_expr(cur_mod, r);
                            }
                            for cl in &mut f.contracts {
                                self.rewrite_expr(cur_mod, &mut cl.expr, &mut locals);
                            }
                            self.rewrite_block(cur_mod, &mut f.body, &mut locals);
                        }
                        ItemBody::QKernel(qk) => {
                            qk.name = mangle(cur_mod, &qk.name);
                            let mut locals = vec![HashSet::new()];
                            for p in &mut qk.params {
                                self.rewrite_type_expr(cur_mod, &mut p.ty);
                                locals[0].insert(p.name.clone());
                            }
                            if let Some(r) = &mut qk.ret_type {
                                self.rewrite_type_expr(cur_mod, r);
                            }
                            for cl in &mut qk.contracts {
                                self.rewrite_expr(cur_mod, &mut cl.expr, &mut locals);
                            }
                            self.rewrite_block(cur_mod, &mut qk.body, &mut locals);
                        }
                        ItemBody::Extern(ext) => {
                            for sig in &mut ext.sigs {
                                for p in &mut sig.params {
                                    self.rewrite_type_expr(cur_mod, &mut p.ty);
                                }
                                if let Some(r) = &mut sig.ret_type {
                                    self.rewrite_type_expr(cur_mod, r);
                                }
                            }
                        }
                        ItemBody::Mod { .. } | ItemBody::InlineMod { .. } | ItemBody::Use(_) => {}
                    }
                    out.push(item);
                }
            }
        }
    }
}

pub fn check_and_flatten(prog: &Program) -> InlineModInfo {
    if !has_inline_mod(prog) {
        return InlineModInfo {
            flattened: None,
            struct_privacy: HashMap::new(),
            fn_owner_mod: HashMap::new(),
            diags: Vec::new(),
        };
    }

    let mut fl = Flattener::new();
    fl.collect_scope("", &prog.items);
    fl.collect_uses_in_scope("", &prog.items);
    let mut flat_items = Vec::new();
    fl.flatten_items("", &prog.items, &mut flat_items);

    let flattened = Program {
        id: prog.id,
        span: prog.span,
        items: flat_items,
    };

    InlineModInfo {
        flattened: Some(flattened),
        struct_privacy: fl.struct_privacy,
        fn_owner_mod: fl.fn_owner_mod,
        diags: fl.diags,
    }
}
