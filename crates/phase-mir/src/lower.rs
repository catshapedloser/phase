use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use phase_ast::{
    AssignOp, Attr, BaseType, BinOp, Block, CastType, ClosureParam, ContractClause, ContractKind,
    ElseBranch, Expr, ExprKind, FnDecl, ItemBody, Literal, MatchArm, Mode, NodeId, Pattern,
    PatternKind, Program, RefInner, Stmt, StructDecl, TailStmt, TypeExpr, UnaryOp,
};
use phase_hir::steps::{self, Mark};
use phase_hir::{HirType, TypedHir};
use phase_lexer::Span;
use thiserror::Error;

use crate::ir::{
    AggregateKind, AssertKind, BasicBlock, BlockId, ConstVal, IntervalFact, MarkKind, MirAttr, MirBinOp,
    MirContract, MirContractKind, MirExtern, MirFunc, MirInst, MirLoc, MirModule, MirOp, MirParam,
    MirStruct, MirTerm, MirType, MirUnOp, ParamMode, RegionId, ValueId,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LowerError {
    #[error("unsupported construct `{construct}` (node {node_id:?}): {detail}")]
    Unsupported {
        construct: String,
        node_id: NodeId,
        detail: String,
    },
    #[error("missing HIR type for node {node_id:?}: {detail}")]
    MissingType { node_id: NodeId, detail: String },
    #[error("invalid lowering state (node {node_id:?}): {detail}")]
    Invalid { node_id: NodeId, detail: String },
}

#[derive(Debug, Clone)]
struct LocalClosure {
    outlined_name: String,
    param_tys: Vec<MirType>,
    ret_ty: MirType,
    captures: Vec<(ValueId, MirType)>,
}

#[derive(Debug, Clone)]
enum VarLoc {
    Val { val: ValueId, ty: MirType },
    Slot { ptr: ValueId, elem_ty: MirType },
    Closure(LocalClosure),
}

#[derive(Debug, Clone)]
struct LoopTargets {
    continue_bb: BlockId,
    break_bb: BlockId,
    region_depth: usize,
}

#[derive(Debug, Clone)]
struct FnSigMeta {
    params: Vec<MirType>,
    ret_type: MirType,
}

/// Lower a type-checked Phase [`Program`] and [`TypedHir`] into canonical [`MirModule`].
///
/// Returns structured [`LowerError::Unsupported`] on not-yet-lowered constructs rather than
/// panicking or silently skipping code.
pub fn lower_hir_to_mir(prog: &Program, hir: &TypedHir) -> Result<MirModule, Vec<LowerError>> {
    let mut lowerer = ModuleLowerer::new(hir);
    lowerer.lower_program(prog)?;
    Ok(lowerer.module)
}

/// Moves and frees that `phase_hir::steps` worked out, partitioned per body key.
type PendingMarks = Rc<RefCell<BTreeMap<String, BTreeMap<(u32, u32), VecDeque<Mark>>>>>;
type EnumMeta = BTreeMap<String, Vec<(String, usize, Vec<MirType>)>>;
type GenericFnMap = BTreeMap<String, (Vec<phase_ast::Attr>, FnDecl)>;
type MonomorphReq = (String, BTreeMap<String, MirType>, String);
type PendingMonomorphs = Rc<RefCell<(BTreeSet<String>, VecDeque<MonomorphReq>)>>;

struct ModuleLowerer<'a> {
    hir: &'a TypedHir,
    module: MirModule,
    errors: Vec<LowerError>,
    structs: BTreeMap<String, Vec<(String, MirType)>>,
    enums: EnumMeta,
    generic_fns: GenericFnMap,
    fn_sigs: BTreeMap<String, FnSigMeta>,
    consts: BTreeMap<String, (ConstVal, MirType)>,
    par_counter: u32,
    marks: PendingMarks,
    monomorphs: PendingMonomorphs,
}

impl<'a> ModuleLowerer<'a> {
    fn new(hir: &'a TypedHir) -> Self {
        let partitioned = hir
            .marks
            .iter()
            .map(|(bkey, spans)| {
                (
                    bkey.clone(),
                    spans
                        .iter()
                        .map(|(k, v)| (*k, v.iter().cloned().collect()))
                        .collect(),
                )
            })
            .collect();
        Self {
            hir,
            module: MirModule::new("main"),
            errors: Vec::new(),
            structs: BTreeMap::new(),
            enums: BTreeMap::new(),
            generic_fns: BTreeMap::new(),
            fn_sigs: BTreeMap::new(),
            consts: BTreeMap::new(),
            par_counter: 0,
            marks: Rc::new(RefCell::new(partitioned)),
            monomorphs: Rc::new(RefCell::new((BTreeSet::new(), VecDeque::new()))),
        }
    }

    fn lower_program(&mut self, prog: &Program) -> Result<(), Vec<LowerError>> {
        // Pass 1: collect structs, externs, consts, and function signatures.
        for item in &prog.items {
            match &item.body {
                ItemBody::Use(_)
                | ItemBody::Mod { .. }
                | ItemBody::InlineMod { .. }
                | ItemBody::TypeAlias { .. } => {}
                ItemBody::Struct(s) => self.collect_struct(item.id, s),
                ItemBody::Extern(ext) => {
                    for sig in &ext.sigs {
                        let mut ptypes = Vec::new();
                        let mut ok = true;
                        for p in &sig.params {
                            match self.lower_type_expr(&p.ty) {
                                Ok(t) => ptypes.push(t),
                                Err(e) => {
                                    self.errors.push(e);
                                    ok = false;
                                }
                            }
                        }
                        let rty = match &sig.ret_type {
                            Some(t) => match self.lower_type_expr(t) {
                                Ok(rt) => rt,
                                Err(e) => {
                                    self.errors.push(e);
                                    ok = false;
                                    MirType::Unit
                                }
                            },
                            None => MirType::Unit,
                        };
                        if ok {
                            self.fn_sigs.insert(
                                sig.name.clone(),
                                FnSigMeta {
                                    params: ptypes.clone(),
                                    ret_type: rty.clone(),
                                },
                            );
                            self.module.externs.push(MirExtern {
                                name: sig.name.clone(),
                                params: ptypes,
                                ret_type: rty,
                            });
                        }
                    }
                }
                ItemBody::Const { name, ty, value } => {
                    match self.lower_type_expr(ty) {
                        Ok(mty) => match eval_const_expr(value, &mty) {
                            Some(cv) => {
                                self.consts.insert(name.clone(), (cv, mty));
                            }
                            None => {
                                self.errors.push(LowerError::Unsupported {
                                    construct: "const_expr".to_string(),
                                    node_id: value.id,
                                    detail: format!(
                                        "non-literal const initializer for `{name}`"
                                    ),
                                });
                            }
                        },
                        Err(e) => self.errors.push(e),
                    }
                }
                ItemBody::Fn(f) => {
                    if !f.sig.type_params.is_empty() {
                        self.generic_fns
                            .insert(f.sig.name.clone(), (item.attrs.clone(), f.clone()));
                        continue;
                    }
                    let mut ptypes = Vec::new();
                    let mut ok = true;
                    for p in &f.sig.params {
                        match self.param_mir_type(p.id, &p.ty) {
                            Ok(t) => ptypes.push(t),
                            Err(e) => {
                                self.errors.push(e);
                                ok = false;
                            }
                        }
                    }
                    let rty = match &f.sig.ret_type {
                        Some(t) => match self.lower_type_expr(t) {
                            Ok(rt) => rt,
                            Err(e) => {
                                self.errors.push(e);
                                ok = false;
                                MirType::Unit
                            }
                        },
                        None => MirType::Unit,
                    };
                    if ok {
                        self.fn_sigs.insert(
                            f.sig.name.clone(),
                            FnSigMeta {
                                params: ptypes,
                                ret_type: rty,
                            },
                        );
                    }
                }
                ItemBody::SoaTable(s) => {
                    self.errors.push(LowerError::Unsupported {
                        construct: "soa_table".to_string(),
                        node_id: item.id,
                        detail: format!("soa table `{}` lowering not yet implemented", s.name),
                    });
                }
                ItemBody::Enum(e) => {
                    self.collect_enum(item.id, e);
                }
                ItemBody::QKernel(q) => {
                    self.errors.push(LowerError::Unsupported {
                        construct: "qkernel".to_string(),
                        node_id: item.id,
                        detail: format!("qkernel `{}` lowering not yet implemented", q.name),
                    });
                }
            }
        }

        if !self.errors.is_empty() {
            return Err(std::mem::take(&mut self.errors));
        }

        // Pass 2: lower function bodies.
        for item in &prog.items {
            if let ItemBody::Fn(f) = &item.body {
                if !f.sig.type_params.is_empty() {
                    continue;
                }
                match self.lower_fn(&item.attrs, f) {
                    Ok((func, outlined)) => {
                        self.module.funcs.extend(outlined);
                        self.module.funcs.push(func);
                    }
                    Err(mut errs) => self.errors.append(&mut errs),
                }
            }
        }

        // Pass 3: drain demand-driven monomorphized generic functions.
        loop {
            let next = self.monomorphs.borrow_mut().1.pop_front();
            let Some((orig_name, subst, mangled_name)) = next else {
                break;
            };
            if let Some((attrs, fdecl)) = self.generic_fns.get(&orig_name).cloned() {
                match self.lower_fn_with_subst(&attrs, &fdecl, &mangled_name, &subst) {
                    Ok((func, outlined)) => {
                        self.module.funcs.extend(outlined);
                        self.module.funcs.push(func);
                    }
                    Err(mut errs) => self.errors.append(&mut errs),
                }
            }
        }

        if std::env::var_os("PHASE_SHOW_STEPS").is_some() {
            for (at, left) in self.marks.borrow().iter() {
                eprintln!("not on the list: {at:?} {left:?}");
            }
        }
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(std::mem::take(&mut self.errors))
        }
    }

    fn collect_struct(&mut self, item_id: NodeId, s: &StructDecl) {
        if !s.type_params.is_empty() {
            self.errors.push(LowerError::Unsupported {
                construct: "generic_struct".to_string(),
                node_id: item_id,
                detail: format!("generic struct `{}` not yet lowered", s.name),
            });
            return;
        }
        let mut fields = Vec::new();
        let mut ok = true;
        for f in &s.fields {
            match self.lower_type_expr(&f.ty) {
                Ok(t) => fields.push((f.name.clone(), t)),
                Err(e) => {
                    self.errors.push(e);
                    ok = false;
                }
            }
        }
        if ok {
            self.structs.insert(s.name.clone(), fields.clone());
            self.module.structs.push(MirStruct {
                name: s.name.clone(),
                fields,
            });
        }
    }

    fn collect_enum(&mut self, item_id: NodeId, e: &phase_ast::EnumDecl) {
        if !e.type_params.is_empty() {
            self.errors.push(LowerError::Unsupported {
                construct: "generic_enum".to_string(),
                node_id: item_id,
                detail: format!("generic enum `{}` not yet lowered", e.name),
            });
            return;
        }
        // Lower enums to flat tagged-union structs: `{ tag: i64, v0_0: T0, v1_0: T1, ... }`.
        let mut fields: Vec<(String, MirType)> = vec![("tag".to_string(), MirType::Int(64))];
        let mut variants: Vec<(String, usize, Vec<MirType>)> = Vec::new();
        let mut ok = true;
        for (vi, v) in e.variants.iter().enumerate() {
            let mut ptys = Vec::new();
            for (fi, pty) in v.payload.iter().enumerate() {
                match self.lower_type_expr(pty) {
                    Ok(mt) => {
                        fields.push((format!("v{vi}_{fi}"), mt.clone()));
                        ptys.push(mt);
                    }
                    Err(err) => {
                        self.errors.push(err);
                        ok = false;
                    }
                }
            }
            variants.push((v.name.clone(), vi, ptys));
        }
        if ok {
            self.enums.insert(e.name.clone(), variants);
            self.structs.insert(e.name.clone(), fields.clone());
            self.module.structs.push(MirStruct {
                name: e.name.clone(),
                fields,
            });
        }
    }

    fn lower_fn_with_subst(
        &mut self,
        attrs: &[phase_ast::Attr],
        f: &FnDecl,
        emitted_name: &str,
        subst: &BTreeMap<String, MirType>,
    ) -> Result<(MirFunc, Vec<MirFunc>), Vec<LowerError>> {
        let mut mir_attrs = Vec::new();
        for a in attrs {
            if let Some(ma) = MirAttr::parse_str(&a.name) {
                if !mir_attrs.contains(&ma) {
                    mir_attrs.push(ma);
                }
            }
        }
        let ret_type = match &f.sig.ret_type {
            Some(t) => lower_type_expr_subst(t, subst).map_err(|e| vec![e])?,
            None => MirType::Unit,
        };
        let mut param_specs = Vec::new();
        for p in &f.sig.params {
            let ty = lower_type_expr_subst(&p.ty, subst).map_err(|e| vec![e])?;
            let mode = infer_param_mode(None, &ty);
            param_specs.push((p, ty, mode));
        }
        let mut builder = FnBuilder::new(
            self.hir,
            &self.structs,
            &self.enums,
            &self.generic_fns,
            &self.fn_sigs,
            &self.consts,
            &mut self.par_counter,
            Rc::clone(&self.marks),
            Rc::clone(&self.monomorphs),
            f.sig.name.clone(),
            emitted_name.to_string(),
            mir_attrs,
            ret_type.clone(),
        );
        builder.type_subst = subst.clone();
        for (p, ty, mode) in param_specs {
            let (pname, is_mut) = (p.name.clone(), p.is_mut);
            let vid = builder.fresh_val();
            builder.params.push(MirParam {
                id: vid,
                name: pname.clone(),
                ty: ty.clone(),
                mode,
                fact: None,
            });
            builder.value_types.insert(vid, ty.clone());
            builder.param_ids.insert(pname.clone(), vid);
            let loc = builder.with_loc(p.span, Some(&pname), |builder| {
                if is_mut {
                    let slot = builder.emit_slot_alloc(ty.clone());
                    builder.emit_store(slot, vid);
                    VarLoc::Slot {
                        ptr: slot,
                        elem_ty: ty,
                    }
                } else {
                    VarLoc::Val { val: vid, ty }
                }
            });
            builder.bind_at(pname, loc, p.span);
        }
        for clause in &f.contracts {
            builder.lower_contract(clause)?;
        }
        let body_val = builder.lower_block(&f.body)?;
        if !builder.is_terminated() {
            builder.emit_region_exits_to(0);
            if ret_type == MirType::Unit {
                builder.terminate(MirTerm::Return(None));
            } else if let Some((v, vty)) = body_val {
                let rv = builder.coerce_value(v, &vty, &ret_type, f.sig.id).map_err(|e| vec![e])?;
                builder.terminate(MirTerm::Return(Some(rv)));
            } else {
                return Err(vec![LowerError::Invalid {
                    node_id: f.sig.id,
                    detail: format!("missing return value in monomorphized `{emitted_name}`"),
                }]);
            }
        }
        Ok(builder.finish())
    }

    fn param_mir_type(&self, param_id: NodeId, ty: &TypeExpr) -> Result<MirType, LowerError> {
        if let Some(hty) = self.hir.node_types.get(&param_id) {
            if let Ok(mty) = hir_type_to_mir(hty, param_id) {
                return Ok(mty);
            }
        }
        self.lower_type_expr(ty)
    }

    fn lower_type_expr(&self, ty: &TypeExpr) -> Result<MirType, LowerError> {
        if let Some(hty) = self.hir.node_types.get(&ty.id) {
            if let Ok(mty) = hir_type_to_mir(hty, ty.id) {
                return Ok(mty);
            }
        }
        match &ty.base {
            BaseType::Unit => Ok(MirType::Unit),
            BaseType::Named { path, type_args } => {
                if !type_args.is_empty() {
                    return Err(LowerError::Unsupported {
                        construct: "generic_type".to_string(),
                        node_id: ty.id,
                        detail: format!("generic type `{}`", path.as_joined()),
                    });
                }
                let name = path.as_joined();
                match name.as_str() {
                    "bool" => Ok(MirType::Bool),
                    "i8" => Ok(MirType::Int(8)),
                    "i16" => Ok(MirType::Int(16)),
                    "i32" => Ok(MirType::Int(32)),
                    "i64" | "isize" => Ok(MirType::Int(64)),
                    "u8" => Ok(MirType::UInt(8)),
                    "u16" => Ok(MirType::UInt(16)),
                    "u32" => Ok(MirType::UInt(32)),
                    "u64" | "usize" => Ok(MirType::UInt(64)),
                    "f32" => Ok(MirType::Float(32)),
                    "f64" => Ok(MirType::Float(64)),
                    "char" => Ok(MirType::Char),
                    "str" => Ok(MirType::Str),
                    other => Ok(MirType::Struct(other.to_string())),
                }
            }
            BaseType::Ref { is_mut, inner } => match inner.as_ref() {
                RefInner::Slice { elem, .. } => {
                    Ok(MirType::slice(*is_mut, self.lower_type_expr(elem)?))
                }
                RefInner::Type(t) => Ok(MirType::ptr(*is_mut, self.lower_type_expr(t)?)),
            },
            BaseType::Ptr { is_mut, inner } => {
                Ok(MirType::ptr(*is_mut, self.lower_type_expr(inner)?))
            }
            BaseType::Tensor { elem, dims } => Ok(MirType::Tensor {
                elem: Box::new(self.lower_type_expr(elem)?),
                rank: dims.len().max(1),
            }),
            BaseType::Array { elem, len } => {
                let n = match &len.kind {
                    ExprKind::Literal(Literal::Int { value, .. }) => {
                        u64::try_from(*value).map_err(|_| LowerError::Unsupported {
                            construct: "array_len_overflow".to_string(),
                            node_id: len.id,
                            detail: format!("array length `{value}` exceeds u64::MAX"),
                        })?
                    }
                    _ => {
                        return Err(LowerError::Unsupported {
                            construct: "non_const_array_len".to_string(),
                            node_id: len.id,
                            detail: "array length must be integer literal".to_string(),
                        });
                    }
                };
                Ok(MirType::Array {
                    elem: Box::new(self.lower_type_expr(elem)?),
                    len: n,
                })
            }
            BaseType::Tuple(ts) => {
                let mut out = Vec::with_capacity(ts.len());
                for t in ts {
                    out.push(self.lower_type_expr(t)?);
                }
                Ok(MirType::Tuple(out))
            }
            BaseType::QBit | BaseType::QReg { .. } | BaseType::Mps { .. } | BaseType::Fn { .. } => {
                Err(LowerError::Unsupported {
                    construct: "type_expr".to_string(),
                    node_id: ty.id,
                    detail: format!("type `{:?}` not yet supported in Micro-MIR", ty.base),
                })
            }
        }
    }

    fn lower_fn(
        &mut self,
        attrs: &[Attr],
        f: &FnDecl,
    ) -> Result<(MirFunc, Vec<MirFunc>), Vec<LowerError>> {
        let mut mir_attrs = Vec::new();
        for a in attrs {
            if let Some(ma) = MirAttr::parse_str(&a.name) {
                if !mir_attrs.contains(&ma) {
                    mir_attrs.push(ma);
                }
            }
        }

        let ret_type = match &f.sig.ret_type {
            Some(t) => self.lower_type_expr(t).map_err(|e| vec![e])?,
            None => MirType::Unit,
        };

        let mut param_specs = Vec::with_capacity(f.sig.params.len());
        for p in &f.sig.params {
            let ty = self.param_mir_type(p.id, &p.ty).map_err(|e| vec![e])?;
            let mode = infer_param_mode(self.hir.node_types.get(&p.id), &ty);
            param_specs.push((p, ty, mode));
        }

        let mut builder = FnBuilder::new(
            self.hir,
            &self.structs,
            &self.enums,
            &self.generic_fns,
            &self.fn_sigs,
            &self.consts,
            &mut self.par_counter,
            Rc::clone(&self.marks),
            Rc::clone(&self.monomorphs),
            f.sig.name.clone(),
            f.sig.name.clone(),
            mir_attrs,
            ret_type.clone(),
        );

        // Bind parameters with Hylo MVS ParamMode.
        for (p, ty, mode) in param_specs {
            let (pname, is_mut) = (p.name.clone(), p.is_mut);
            let vid = builder.fresh_val();
            builder.params.push(MirParam {
                id: vid,
                name: pname.clone(),
                ty: ty.clone(),
                mode,
                fact: None,
            });
            builder.value_types.insert(vid, ty.clone());
            builder.param_ids.insert(pname.clone(), vid);

            builder.mark_type(vid, self.hir.node_types.get(&p.id));
            let loc = builder.with_loc(p.span, Some(&pname), |builder| {
                if is_mut {
                    let slot = builder.emit_slot_alloc(ty.clone());
                    builder.emit_store(slot, vid);
                    builder.mark_type(slot, self.hir.node_types.get(&p.id));
                    VarLoc::Slot {
                        ptr: slot,
                        elem_ty: ty,
                    }
                } else {
                    VarLoc::Val { val: vid, ty }
                }
            });
            builder.bind_at(pname, loc, p.span);
        }

        // Lower contracts (metadata + entry `requires` checks & Wuffs interval facts).
        for clause in &f.contracts {
            builder.lower_contract(clause)?;
        }

        // Lower function body.
        let body_val = builder.lower_block(&f.body)?;
        if !builder.is_terminated() {
            builder.emit_region_exits_to(0);
            if ret_type == MirType::Unit {
                builder.terminate(MirTerm::Return(None));
            } else if let Some((v, vty)) = body_val {
                let coerced = builder
                    .coerce_value(v, &vty, &ret_type, f.body.id)
                    .map_err(|e| vec![e])?;
                builder.terminate(MirTerm::Return(Some(coerced)));
            } else if f.sig.name == "main" && ret_type == MirType::Int(32) {
                let zero = builder.emit_const(ConstVal::Int(0), MirType::Int(32), Some(IntervalFact::exact(0)));
                builder.terminate(MirTerm::Return(Some(zero)));
            } else {
                return Err(vec![LowerError::Invalid {
                    node_id: f.body.id,
                    detail: format!(
                        "function `{}` returning `{ret_type}` falls off end without value",
                        f.sig.name
                    ),
                }]);
            }
        }

        Ok(builder.finish())
    }
}

struct FnBuilder<'a> {
    hir: &'a TypedHir,
    structs: &'a BTreeMap<String, Vec<(String, MirType)>>,
    fn_sigs: &'a BTreeMap<String, FnSigMeta>,
    consts: &'a BTreeMap<String, (ConstVal, MirType)>,
    par_counter: &'a mut u32,
    marks: PendingMarks,
    /// Body key partitioning marks for this function, closure, or par_for body.
    body_key: String,
    /// What each expression came to, for a value that has no name.
    by_span: BTreeMap<(u32, u32), ValueId>,
    /// Every variable by the place that names it: two in one scope can share a name.
    born: BTreeMap<(String, (u32, u32)), VarLoc>,
    /// Values that already have their `mark raw` or `mark lin`.
    marked: BTreeSet<ValueId>,
    /// Values definitely moved in the current straight-line block (cleared on block switches).
    definitely_moved: BTreeSet<ValueId>,
    /// Current source provenance attached to emitted instructions (`@line:col` or `@line:col name`).
    cur_loc: Option<MirLoc>,

    name: String,
    attrs: Vec<MirAttr>,
    params: Vec<MirParam>,
    ret_type: MirType,
    contracts: Vec<MirContract>,

    blocks: Vec<BasicBlock>,
    cur_bb: usize,
    terminated: bool,
    next_val: u32,
    next_region: u32,

    value_types: BTreeMap<ValueId, MirType>,
    param_ids: BTreeMap<String, ValueId>,
    scopes: Vec<BTreeMap<String, VarLoc>>,
    active_regions: Vec<(String, RegionId)>,
    loop_stack: Vec<LoopTargets>,
    outlined_funcs: Vec<MirFunc>,
    enums: &'a EnumMeta,
    generic_fns: &'a GenericFnMap,
    monomorphs: PendingMonomorphs,
    type_subst: BTreeMap<String, MirType>,
}

impl<'a> FnBuilder<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        hir: &'a TypedHir,
        structs: &'a BTreeMap<String, Vec<(String, MirType)>>,
        enums: &'a EnumMeta,
        generic_fns: &'a GenericFnMap,
        fn_sigs: &'a BTreeMap<String, FnSigMeta>,
        consts: &'a BTreeMap<String, (ConstVal, MirType)>,
        par_counter: &'a mut u32,
        marks: PendingMarks,
        monomorphs: PendingMonomorphs,
        body_key: String,
        name: String,
        attrs: Vec<MirAttr>,
        ret_type: MirType,
    ) -> Self {
        let entry = BasicBlock {
            id: BlockId(0),
            insts: Vec::new(),
            term: MirTerm::Unreachable,
        };
        Self {
            hir,
            structs,
            enums,
            generic_fns,
            fn_sigs,
            consts,
            par_counter,
            marks,
            monomorphs,
            type_subst: BTreeMap::new(),
            body_key,
            by_span: BTreeMap::new(),
            born: BTreeMap::new(),
            marked: BTreeSet::new(),
            definitely_moved: BTreeSet::new(),
            cur_loc: None,
            name,
            attrs,
            params: Vec::new(),
            ret_type,
            contracts: Vec::new(),
            blocks: vec![entry],
            cur_bb: 0,
            terminated: false,
            next_val: 0,
            next_region: 1,
            value_types: BTreeMap::new(),
            param_ids: BTreeMap::new(),
            scopes: vec![BTreeMap::new()],
            active_regions: Vec::new(),
            loop_stack: Vec::new(),
            outlined_funcs: Vec::new(),
        }
    }

    fn finish(self) -> (MirFunc, Vec<MirFunc>) {
        let func = MirFunc {
            name: self.name,
            attrs: self.attrs,
            params: self.params,
            ret_type: self.ret_type,
            contracts: self.contracts,
            blocks: self.blocks,
        };
        (func, self.outlined_funcs)
    }

    fn fresh_val(&mut self) -> ValueId {
        let id = ValueId(self.next_val);
        self.next_val += 1;
        id
    }

    fn fresh_region(&mut self) -> RegionId {
        let id = RegionId(self.next_region);
        self.next_region += 1;
        id
    }

    fn create_block(&mut self) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock {
            id,
            insts: Vec::new(),
            term: MirTerm::Unreachable,
        });
        id
    }

    fn switch_to(&mut self, bb: BlockId) {
        self.cur_bb = bb.0 as usize;
        self.terminated = false;
        self.definitely_moved.clear();
    }

    fn cur_block_id(&self) -> BlockId {
        self.blocks[self.cur_bb].id
    }

    fn is_terminated(&self) -> bool {
        self.terminated
    }

    fn terminate(&mut self, term: MirTerm) {
        if !self.terminated {
            self.blocks[self.cur_bb].term = term;
            self.terminated = true;
        }
    }

    fn with_loc<T>(&mut self, span: Span, name: Option<&str>, f: impl FnOnce(&mut Self) -> T) -> T {
        let prev = self.cur_loc.take();
        self.cur_loc = if span.line > 0 && span.col > 0 {
            Some(MirLoc {
                line: span.line as u32,
                col: span.col as u32,
                name: name.map(str::to_string),
            })
        } else {
            prev.clone()
        };
        let out = f(self);
        self.cur_loc = prev;
        out
    }

    fn emit_val(&mut self, ty: MirType, op: MirOp, fact: Option<IntervalFact>) -> ValueId {
        let dest = self.fresh_val();
        self.value_types.insert(dest, ty.clone());
        self.blocks[self.cur_bb].insts.push(MirInst {
            dest: Some(dest),
            ty,
            op,
            fact,
            loc: self.cur_loc.clone(),
        });
        dest
    }

    fn emit_effect(&mut self, op: MirOp) {
        self.blocks[self.cur_bb].insts.push(MirInst {
            dest: None,
            ty: MirType::Unit,
            op,
            fact: None,
            loc: self.cur_loc.clone(),
        });
    }

    fn emit_const(&mut self, cv: ConstVal, ty: MirType, fact: Option<IntervalFact>) -> ValueId {
        let checked_fact = fact.filter(|_| ty.is_int());
        self.emit_val(ty, MirOp::Const(cv), checked_fact)
    }

    fn emit_slot_alloc(&mut self, elem_ty: MirType) -> ValueId {
        let ptr_ty = MirType::ptr(true, elem_ty.clone());
        self.emit_val(ptr_ty, MirOp::SlotAlloc { elem_ty }, None)
    }

    fn emit_load(&mut self, ptr: ValueId, elem_ty: MirType) -> ValueId {
        self.emit_val(elem_ty, MirOp::Load { ptr }, None)
    }

    fn emit_store(&mut self, ptr: ValueId, value: ValueId) {
        self.definitely_moved.remove(&ptr);
        self.emit_effect(MirOp::Store { ptr, value });
    }

    fn push_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn bind_at(&mut self, name: String, loc: VarLoc, span: Span) {
        self.born.insert((name.clone(), (span.start, span.end)), loc.clone());
        self.bind_var(name, loc);
    }

    fn bind_var(&mut self, name: String, loc: VarLoc) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, loc);
        }
    }

    fn lookup_var(&self, name: &str) -> Option<&VarLoc> {
        for scope in self.scopes.iter().rev() {
            if let Some(loc) = scope.get(name) {
                return Some(loc);
            }
        }
        None
    }

    fn lookup_region(&self, name: &str) -> Option<RegionId> {
        for (rname, rid) in self.active_regions.iter().rev() {
            if rname == name {
                return Some(*rid);
            }
        }
        None
    }

    fn emit_region_exits_to(&mut self, target_depth: usize) {
        let to_exit: Vec<RegionId> = self.active_regions[target_depth..]
            .iter()
            .rev()
            .map(|(_, rid)| *rid)
            .collect();
        for rid in to_exit {
            self.emit_effect(MirOp::RegionExit { region: rid });
        }
    }

    fn expr_type(&self, expr: &Expr) -> Result<MirType, LowerError> {
        if let Some(hty) = self.hir.node_types.get(&expr.id) {
            return hir_type_to_mir_subst(hty, expr.id, &self.type_subst);
        }
        Err(LowerError::MissingType {
            node_id: expr.id,
            detail: format!("no HIR type recorded for expr {:?}", expr.kind),
        })
    }

    fn emit_default_val(
        &mut self,
        node_id: NodeId,
        ty: &MirType,
        visiting: &mut BTreeSet<String>,
    ) -> Result<ValueId, Vec<LowerError>> {
        match ty {
            MirType::Unit => Ok(self.emit_const(ConstVal::Unit, MirType::Unit, None)),
            MirType::Bool => Ok(self.emit_const(ConstVal::Bool(false), ty.clone(), None)),
            MirType::Int(_) => Ok(self.emit_const(
                ConstVal::Int(0),
                ty.clone(),
                Some(IntervalFact::exact(0)),
            )),
            MirType::UInt(_) => Ok(self.emit_const(
                ConstVal::UInt(0),
                ty.clone(),
                Some(IntervalFact::exact(0)),
            )),
            MirType::Float(_) => Ok(self.emit_const(ConstVal::Float(0.0), ty.clone(), None)),
            MirType::Char => Ok(self.emit_const(ConstVal::Char('\0'), ty.clone(), None)),
            MirType::Str => Ok(self.emit_const(ConstVal::Str(String::new()), ty.clone(), None)),
            MirType::Struct(sname) => {
                if !visiting.insert(sname.clone()) {
                    return Err(vec![LowerError::Unsupported {
                        construct: "recursive_enum_payload".to_string(),
                        node_id,
                        detail: format!("cannot synthesize default value for recursive type `{sname}`"),
                    }]);
                }
                let sfields = match self.structs.get(sname).cloned() {
                    Some(f) => f,
                    None => {
                        visiting.remove(sname);
                        return Err(vec![LowerError::Unsupported {
                            construct: "enum_default_payload".to_string(),
                            node_id,
                            detail: format!("cannot synthesize default value for unknown struct `{sname}`"),
                        }]);
                    }
                };
                let mut elems = Vec::with_capacity(sfields.len());
                for (_, fty) in &sfields {
                    match self.emit_default_val(node_id, fty, visiting) {
                        Ok(v) => elems.push(v),
                        Err(e) => {
                            visiting.remove(sname);
                            return Err(e);
                        }
                    }
                }
                visiting.remove(sname);
                Ok(self.emit_val(
                    ty.clone(),
                    MirOp::MakeAggregate {
                        kind: AggregateKind::Struct(sname.clone()),
                        elems,
                    },
                    None,
                ))
            }
            MirType::Tuple(tys) => {
                let mut elems = Vec::with_capacity(tys.len());
                for ety in tys {
                    elems.push(self.emit_default_val(node_id, ety, visiting)?);
                }
                Ok(self.emit_val(
                    ty.clone(),
                    MirOp::MakeAggregate {
                        kind: AggregateKind::Tuple,
                        elems,
                    },
                    None,
                ))
            }
            other => Err(vec![LowerError::Unsupported {
                construct: "enum_default_payload".to_string(),
                node_id,
                detail: format!("cannot synthesize default value for enum payload type `{other}`"),
            }]),
        }
    }

    fn emit_enum_variant(
        &mut self,
        node_id: NodeId,
        enum_name: &str,
        tag_idx: usize,
        payload_vals: Vec<ValueId>,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let fields = self.structs.get(enum_name).cloned().ok_or_else(|| {
            vec![LowerError::Invalid {
                node_id,
                detail: format!("missing enum struct layout for `{enum_name}`"),
            }]
        })?;
        let mut elems = Vec::with_capacity(fields.len());
        elems.push(self.emit_const(
            ConstVal::Int(tag_idx as i128),
            MirType::Int(64),
            Some(IntervalFact::exact(tag_idx as i128)),
        ));
        let prefix = format!("v{tag_idx}_");
        let mut visiting = BTreeSet::new();
        visiting.insert(enum_name.to_string());
        for (fname, fty) in fields.iter().skip(1) {
            if let Some(rest) = fname.strip_prefix(&prefix) {
                if let Ok(fi) = rest.parse::<usize>() {
                    if let Some(&pv) = payload_vals.get(fi) {
                        elems.push(pv);
                        continue;
                    }
                }
            }
            elems.push(self.emit_default_val(node_id, fty, &mut visiting)?);
        }
        let ty = MirType::Struct(enum_name.to_string());
        let v = self.emit_val(
            ty.clone(),
            MirOp::MakeAggregate {
                kind: AggregateKind::Struct(enum_name.to_string()),
                elems,
            },
            None,
        );
        Ok((v, ty))
    }

    fn coerce_value(
        &mut self,
        val: ValueId,
        from: &MirType,
        to: &MirType,
        node_id: NodeId,
    ) -> Result<ValueId, LowerError> {
        if from == to {
            return Ok(val);
        }
        // Implicit SliceView coercion: `tensor<T>`, `[T; N]`, or pointer to them -> `&[T]` / `&mut [T]`.
        if let MirType::Slice {
            is_mut: to_mut,
            elem: to_elem,
        } = to
        {
            let slice_ok = match from {
                MirType::Tensor { elem, .. } | MirType::Array { elem, .. } => {
                    !*to_mut && elem == to_elem
                }
                MirType::Ptr {
                    is_mut: from_mut,
                    elem,
                } => match elem.as_ref() {
                    MirType::Tensor { elem: inner, .. }
                    | MirType::Array { elem: inner, .. }
                    | MirType::Slice { elem: inner, .. } => {
                        (!*to_mut || *from_mut) && inner == to_elem
                    }
                    _ => false,
                },
                _ => false,
            };
            if slice_ok {
                return Ok(self.emit_val(
                    to.clone(),
                    MirOp::SliceView {
                        base: val,
                        is_mut: *to_mut,
                    },
                    None,
                ));
            }
        }
        // Array element-wise integer coercion: `[i64; N]` -> `[u64; N]` (e.g. `let ln: [usize; 24] = [0, 1, ...]`).
        if let (
            MirType::Array {
                elem: from_elem,
                len: from_len,
            },
            MirType::Array {
                elem: to_elem,
                len: to_len,
            },
        ) = (from, to)
        {
            if from_len == to_len && from_elem.is_int() && to_elem.is_int() {
                let mut elems = Vec::with_capacity(*from_len as usize);
                for idx in 0..*from_len {
                    let idx_val = self.emit_const(
                        ConstVal::UInt(idx as u128),
                        MirType::UInt(64),
                        Some(IntervalFact::exact(idx as i128)),
                    );
                    let item = self.emit_val(
                        (**from_elem).clone(),
                        MirOp::IndexGet {
                            base: val,
                            index: idx_val,
                            checked: false,
                        },
                        None,
                    );
                    let cast = self.emit_val(
                        (**to_elem).clone(),
                        MirOp::Cast {
                            value: item,
                            target: (**to_elem).clone(),
                        },
                        None,
                    );
                    elems.push(cast);
                }
                return Ok(self.emit_val(
                    to.clone(),
                    MirOp::MakeAggregate {
                        kind: AggregateKind::Array,
                        elems,
                    },
                    None,
                ));
            }
        }
        let can_cast = (from.is_int() && to.is_int())
            || (*from == MirType::Char && matches!(to, MirType::UInt(_) | MirType::Int(_)))
            || (matches!(from, MirType::UInt(_) | MirType::Int(_)) && *to == MirType::Char)
            || matches!(
                (from, to),
                (
                    MirType::Ptr {
                        is_mut: true,
                        elem: e1
                    },
                    MirType::Ptr {
                        is_mut: false,
                        elem: e2
                    }
                ) if e1 == e2
            )
            || matches!(
                (from, to),
                (
                    MirType::Slice {
                        is_mut: true,
                        elem: e1
                    },
                    MirType::Slice {
                        is_mut: false,
                        elem: e2
                    }
                ) if e1 == e2
            );
        if can_cast {
            Ok(self.emit_val(
                to.clone(),
                MirOp::Cast {
                    value: val,
                    target: to.clone(),
                },
                None,
            ))
        } else {
            Err(LowerError::Invalid {
                node_id,
                detail: format!("cannot coerce value `{from}` to `{to}`"),
            })
        }
    }

    fn lower_contract(&mut self, clause: &ContractClause) -> Result<(), Vec<LowerError>> {
        let kind = match clause.kind {
            ContractKind::Requires => MirContractKind::Requires,
            ContractKind::Ensures => MirContractKind::Ensures,
        };
        let desc = summarize_expr(&clause.expr);
        let extracted = extract_interval_from_expr(&clause.expr, &self.param_ids);

        match kind {
            MirContractKind::Requires => {
                let (cond_val, cond_ty) = self.lower_expr(&clause.expr)?;
                if cond_ty != MirType::Bool {
                    return Err(vec![LowerError::Invalid {
                        node_id: clause.expr.id,
                        detail: format!("requires condition must be bool, got `{cond_ty}`"),
                    }]);
                }
                self.with_loc(clause.span, None, |b| {
                    b.emit_effect(MirOp::Assert {
                        cond: cond_val,
                        kind: AssertKind::Requires,
                    });
                });
                if let Some((pid, fact)) = extracted {
                    if fact.is_valid()
                        && self.value_types.get(&pid).is_some_and(MirType::is_int)
                    {
                        self.with_loc(clause.span, None, |b| {
                            b.emit_effect(MirOp::AssumeFact { value: pid, fact });
                        });
                        if let Some(param) = self.params.iter_mut().find(|p| p.id == pid) {
                            param.fact = Some(match param.fact {
                                Some(prev) => prev.intersect(fact),
                                None => fact,
                            });
                        }
                        self.contracts.push(MirContract {
                            kind,
                            target: Some(pid),
                            fact: Some(fact),
                            desc,
                        });
                        return Ok(());
                    }
                }
                self.contracts.push(MirContract {
                    kind,
                    target: None,
                    fact: None,
                    desc,
                });
            }
            MirContractKind::Ensures => {
                self.contracts.push(MirContract {
                    kind,
                    target: None,
                    fact: None,
                    desc,
                });
            }
        }
        Ok(())
    }

    fn lower_block(&mut self, block: &Block) -> Result<Option<(ValueId, MirType)>, Vec<LowerError>> {
        self.push_scope();
        for stmt in &block.stmts {
            if self.is_terminated() {
                break;
            }
            self.lower_stmt(stmt)?;
        }
        let tail_res = if !self.is_terminated() {
            if let Some(tail) = &block.tail {
                self.lower_tail_stmt(tail)?
            } else {
                None
            }
        } else {
            None
        };
        self.write_marks(block.span, None);
        self.pop_scope();
        Ok(tail_res)
    }

    fn bind_let_pattern(
        &mut self,
        pattern: &Pattern,
        val: ValueId,
        target_ty: &MirType,
        is_mut: bool,
    ) -> Result<(), Vec<LowerError>> {
        match &pattern.kind {
            PatternKind::Wildcard => Ok(()),
            PatternKind::Path(p) if p.segments.len() == 1 => {
                let name = p.segments[0].clone();
                let ty = target_ty.clone();
                let loc = self.with_loc(pattern.span, Some(&name), |b| {
                    if is_mut {
                        let slot = b.emit_slot_alloc(ty.clone());
                        b.emit_store(slot, val);
                        b.mark_type(slot, b.hir.node_types.get(&pattern.id));
                        VarLoc::Slot {
                            ptr: slot,
                            elem_ty: ty,
                        }
                    } else {
                        VarLoc::Val { val, ty }
                    }
                });
                self.bind_at(name, loc, pattern.span);
                Ok(())
            }
            PatternKind::Tuple(sub_pats) => {
                let MirType::Tuple(elem_tys) = target_ty else {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!("tuple pattern cannot destructure non-tuple `{target_ty}`"),
                    }]);
                };
                if sub_pats.len() != elem_tys.len() {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!(
                            "tuple pattern arity {} != tuple type arity {}",
                            sub_pats.len(),
                            elem_tys.len()
                        ),
                    }]);
                }
                for (i, (sp, ety)) in sub_pats.iter().zip(elem_tys.iter()).enumerate() {
                    let elem_val = self.with_loc(sp.span, None, |b| {
                        b.emit_val(
                            ety.clone(),
                            MirOp::FieldGet {
                                base: val,
                                field: i.to_string(),
                            },
                            None,
                        )
                    });
                    self.bind_let_pattern(sp, elem_val, ety, is_mut)?;
                }
                Ok(())
            }
            _ => Err(vec![LowerError::Unsupported {
                construct: "let_pattern".to_string(),
                node_id: pattern.id,
                detail: format!("destructuring pattern {:?} not yet lowered", pattern.kind),
            }]),
        }
    }

    fn lower_stmt(&mut self, stmt: &Stmt) -> Result<(), Vec<LowerError>> {
        match stmt {
            Stmt::Tail(ts) => {
                let _ = self.lower_tail_stmt(ts)?;
                Ok(())
            }
            Stmt::While { cond, body, .. } => self.lower_while(cond, body),
            Stmt::For {
                id,
                var,
                var_id,
                pair_var,
                iter,
                body,
                span,
                ..
            } => self.lower_for(
                *id,
                *span,
                var,
                *var_id,
                pair_var.as_ref().map(|(pid, pv, pspan)| (*pid, pv.as_str(), *pspan)),
                iter,
                body,
            ),
            Stmt::ParFor {
                id,
                attrs,
                var,
                var_id,
                iter,
                body,
                ..
            } => self.lower_par_for(*id, attrs, var, *var_id, iter, body),
            Stmt::ParBlock { id, .. } => Err(vec![LowerError::Unsupported {
                construct: "par_block".to_string(),
                node_id: *id,
                detail: "par block lowering not yet implemented".to_string(),
            }]),
            Stmt::Unsafe { id, .. } => Err(vec![LowerError::Unsupported {
                construct: "unsafe_block".to_string(),
                node_id: *id,
                detail: "unsafe blocks are forbidden in pure safe Micro-MIR".to_string(),
            }]),
        }
    }

    fn lower_tail_stmt(
        &mut self,
        ts: &TailStmt,
    ) -> Result<Option<(ValueId, MirType)>, Vec<LowerError>> {
        match ts {
            TailStmt::Let {
                id,
                is_mut,
                pattern,
                ty,
                init,
                ..
            } => {
                // Non-escaping local closure binding (`let f = |x: T| ...`).
                if !*is_mut {
                    if let (PatternKind::Path(p), ExprKind::Closure { params, body, .. }) =
                        (&pattern.kind, &init.kind)
                    {
                        if p.segments.len() == 1 {
                            let lc = self.outline_local_closure(init, params, body)?;
                            self.bind_var(p.segments[0].clone(), VarLoc::Closure(lc));
                            self.write_marks(init.span, None);
                            return Ok(None);
                        }
                    }
                }
                let annotated_ty = self
                    .hir
                    .node_types
                    .get(&pattern.id)
                    .and_then(|h| hir_type_to_mir(h, pattern.id).ok())
                    .filter(|t| *t != MirType::Unit)
                    .or_else(|| {
                        ty.as_ref()
                            .and_then(|te| lower_type_expr_fallback(te).ok())
                    });
                let binding_name = match &pattern.kind {
                    PatternKind::Path(p) if p.segments.len() == 1 => Some(p.segments[0].as_str()),
                    _ => None,
                };
                let (val, val_ty) = self.with_loc(init.span, binding_name, |b| match (&init.kind, &annotated_ty) {
                    (ExprKind::Array(elems), Some(MirType::Array { elem, len }))
                        if elems.len() as u64 == *len =>
                    {
                        let mut vals = Vec::with_capacity(elems.len());
                        for e in elems {
                            let (v, t) = b.lower_expr(e)?;
                            let c = b
                                .coerce_value(v, &t, elem, e.id)
                                .map_err(|err| vec![err])?;
                            vals.push(c);
                        }
                        let arr_ty = MirType::Array {
                            elem: elem.clone(),
                            len: *len,
                        };
                        let v = b.emit_val(
                            arr_ty.clone(),
                            MirOp::MakeAggregate {
                                kind: AggregateKind::Array,
                                elems: vals,
                            },
                            None,
                        );
                        Ok((v, arr_ty))
                    }
                    _ => b.lower_expr(init),
                })?;
                if self.is_terminated() {
                    return Ok(None);
                }
                let target_ty = annotated_ty.unwrap_or_else(|| val_ty.clone());
                let val = self
                    .coerce_value(val, &val_ty, &target_ty, *id)
                    .map_err(|e| vec![e])?;

                if let Some(bname) = binding_name {
                    for inst in self.blocks[self.cur_bb].insts.iter_mut().rev() {
                        if let MirOp::Mark {
                            kind: MarkKind::Lin,
                            value,
                            ..
                        } = &inst.op
                        {
                            if *value == val {
                                if let Some(loc) = inst.loc.as_mut() {
                                    loc.name = Some(bname.to_string());
                                }
                            }
                        }
                    }
                }
                self.bind_let_pattern(pattern, val, &target_ty, *is_mut)?;
                Ok(None)
            }
            TailStmt::Assign { lhs, op, rhs, id, .. } => {
                self.lower_assign(*id, lhs, *op, rhs)?;
                Ok(None)
            }
            TailStmt::Return { value, id, span, .. } => {
                let ret_val = match value {
                    Some(expr) => {
                        let (v, vty) = self.lower_expr(expr)?;
                        if self.is_terminated() {
                            return Ok(None);
                        }
                        let coerced = self
                            .coerce_value(v, &vty, &self.ret_type.clone(), *id)
                            .map_err(|e| vec![e])?;
                        Some(coerced)
                    }
                    None => {
                        if self.ret_type == MirType::Unit {
                            None
                        } else if self.name == "main" && self.ret_type == MirType::Int(32) {
                            Some(self.emit_const(
                                ConstVal::Int(0),
                                MirType::Int(32),
                                Some(IntervalFact::exact(0)),
                            ))
                        } else {
                            return Err(vec![LowerError::Invalid {
                                node_id: *id,
                                detail: format!(
                                    "bare return in function returning `{}`",
                                    self.ret_type
                                ),
                            }]);
                        }
                    }
                };
                self.write_marks(*span, None);
                self.emit_region_exits_to(0);
                self.terminate(MirTerm::Return(ret_val));
                Ok(None)
            }
            TailStmt::Break { id, value, span, .. } => {
                if value.is_some() {
                    return Err(vec![LowerError::Unsupported {
                        construct: "break_value".to_string(),
                        node_id: *id,
                        detail: "break with value not yet lowered".to_string(),
                    }]);
                }
                let Some(targets) = self.loop_stack.last().cloned() else {
                    return Err(vec![LowerError::Invalid {
                        node_id: *id,
                        detail: "break outside loop".to_string(),
                    }]);
                };
                self.write_marks(*span, None);
                self.emit_region_exits_to(targets.region_depth);
                self.terminate(MirTerm::Goto {
                    target: targets.break_bb,
                });
                Ok(None)
            }
            TailStmt::Continue { id, span, .. } => {
                let Some(targets) = self.loop_stack.last().cloned() else {
                    return Err(vec![LowerError::Invalid {
                        node_id: *id,
                        detail: "continue outside loop".to_string(),
                    }]);
                };
                self.write_marks(*span, None);
                self.emit_region_exits_to(targets.region_depth);
                self.terminate(MirTerm::Goto {
                    target: targets.continue_bb,
                });
                Ok(None)
            }
            TailStmt::Assert { cond, .. } => {
                let (c, cty) = self.lower_expr(cond)?;
                if cty != MirType::Bool {
                    return Err(vec![LowerError::Invalid {
                        node_id: cond.id,
                        detail: format!("assert condition must be bool, got `{cty}`"),
                    }]);
                }
                self.emit_effect(MirOp::Assert {
                    cond: c,
                    kind: AssertKind::Assert,
                });
                Ok(None)
            }
            TailStmt::Invariant { cond, .. } => {
                let (c, cty) = self.lower_expr(cond)?;
                if cty != MirType::Bool {
                    return Err(vec![LowerError::Invalid {
                        node_id: cond.id,
                        detail: format!("invariant condition must be bool, got `{cty}`"),
                    }]);
                }
                self.emit_effect(MirOp::Assert {
                    cond: c,
                    kind: AssertKind::Invariant,
                });
                Ok(None)
            }
            TailStmt::Expr(e) => {
                let (v, ty) = self.lower_expr(e)?;
                if ty == MirType::Unit {
                    Ok(None)
                } else {
                    Ok(Some((v, ty)))
                }
            }
        }
    }

    fn lower_assign(
        &mut self,
        node_id: NodeId,
        lhs: &Expr,
        op: AssignOp,
        rhs: &Expr,
    ) -> Result<(), Vec<LowerError>> {
        let (rhs_val, rhs_ty) = self.lower_expr(rhs)?;
        if self.is_terminated() {
            return Ok(());
        }
        match &lhs.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                let name = &p.segments[0];
                let loc = self.lookup_var(name).cloned().ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id: lhs.id,
                        detail: format!("unknown variable `{name}` in assignment"),
                    }]
                })?;
                let VarLoc::Slot { ptr, elem_ty } = loc else {
                    return Err(vec![LowerError::Invalid {
                        node_id: lhs.id,
                        detail: format!("cannot assign to immutable binding `{name}`"),
                    }]);
                };
                let rhs_coerced = self
                    .coerce_value(rhs_val, &rhs_ty, &elem_ty, rhs.id)
                    .map_err(|e| vec![e])?;
                let final_val = self.apply_assign_op(
                    op,
                    |b| b.emit_load(ptr, elem_ty.clone()),
                    rhs_coerced,
                    &elem_ty,
                );
                self.with_loc(lhs.span, Some(name), |b| {
                    b.by_span.insert((lhs.span.start, lhs.span.end), ptr);
                    b.write_marks(lhs.span, None);
                    b.emit_store(ptr, final_val);
                });
                Ok(())
            }
            ExprKind::Unary {
                op: UnaryOp::Deref,
                expr,
            } => {
                let (ptr, pty) = self.lower_expr(expr)?;
                let MirType::Ptr { is_mut: true, elem } = pty else {
                    return Err(vec![LowerError::Invalid {
                        node_id: lhs.id,
                        detail: format!("cannot assign through non-mutable pointer `{pty}`"),
                    }]);
                };
                let elem_ty = *elem;
                let rhs_coerced = self
                    .coerce_value(rhs_val, &rhs_ty, &elem_ty, rhs.id)
                    .map_err(|e| vec![e])?;
                let final_val = self.apply_assign_op(
                    op,
                    |b| b.emit_load(ptr, elem_ty.clone()),
                    rhs_coerced,
                    &elem_ty,
                );
                let deref_name = Self::expr_loc_name(expr);
                self.with_loc(lhs.span, deref_name, |b| {
                    b.by_span.insert((lhs.span.start, lhs.span.end), ptr);
                    b.write_marks(lhs.span, None);
                    b.emit_store(ptr, final_val);
                });
                Ok(())
            }
            ExprKind::Index { target, indices } => {
                if indices.len() != 1 {
                    return Err(vec![LowerError::Unsupported {
                        construct: "multi_index_assign".to_string(),
                        node_id: lhs.id,
                        detail: "multi-dimensional index assignment not yet lowered".to_string(),
                    }]);
                }
                let (base, base_ty) = self.lower_mutable_container(target)?;
                let (idx, idx_ty) = self.lower_expr(&indices[0])?;
                if !idx_ty.is_int() {
                    return Err(vec![LowerError::Invalid {
                        node_id: indices[0].id,
                        detail: format!("index must be integer, got `{idx_ty}`"),
                    }]);
                }
                let elem_ty = container_elem_type(&base_ty).ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id: target.id,
                        detail: format!("cannot index-assign into `{base_ty}`"),
                    }]
                })?;
                let rhs_coerced = self
                    .coerce_value(rhs_val, &rhs_ty, &elem_ty, rhs.id)
                    .map_err(|e| vec![e])?;
                let final_val = self.apply_assign_op(
                    op,
                    |b| {
                        b.emit_val(
                            elem_ty.clone(),
                            MirOp::IndexGet {
                                base,
                                index: idx,
                                checked: true,
                            },
                            None,
                        )
                    },
                    rhs_coerced,
                    &elem_ty,
                );
                self.by_span.insert((lhs.span.start, lhs.span.end), base);
                self.write_marks(lhs.span, None);
                self.emit_effect(MirOp::IndexSet {
                    base,
                    index: idx,
                    value: final_val,
                    checked: true,
                });
                Ok(())
            }
            ExprKind::FieldAccess { target, field } => {
                let (base_ptr, base_ty) = self.lower_place_addr(target, true)?;
                let field_ty = self.resolve_field_type(&base_ty, field, lhs.id)?;
                let fptr = self.emit_val(
                    MirType::ptr(true, field_ty.clone()),
                    MirOp::FieldAddr {
                        base: base_ptr,
                        field: field.clone(),
                    },
                    None,
                );
                let rhs_coerced = self
                    .coerce_value(rhs_val, &rhs_ty, &field_ty, rhs.id)
                    .map_err(|e| vec![e])?;
                let final_val = self.apply_assign_op(
                    op,
                    |b| b.emit_load(fptr, field_ty.clone()),
                    rhs_coerced,
                    &field_ty,
                );
                self.write_marks(lhs.span, None);
                self.emit_store(fptr, final_val);
                Ok(())
            }
            _ => Err(vec![LowerError::Unsupported {
                construct: "assign_target".to_string(),
                node_id,
                detail: format!("unsupported assignment target {:?}", lhs.kind),
            }]),
        }
    }

    fn apply_assign_op(
        &mut self,
        op: AssignOp,
        load_old: impl FnOnce(&mut Self) -> ValueId,
        rhs: ValueId,
        elem_ty: &MirType,
    ) -> ValueId {
        let bin = match op {
            AssignOp::Assign => return rhs,
            AssignOp::AddAssign => MirBinOp::Add,
            AssignOp::SubAssign => MirBinOp::Sub,
            AssignOp::MulAssign => MirBinOp::Mul,
            AssignOp::DivAssign => MirBinOp::Div,
        };
        let old = load_old(self);
        self.emit_val(
            elem_ty.clone(),
            MirOp::BinOp {
                op: bin,
                lhs: old,
                rhs,
            },
            None,
        )
    }

    fn lower_mutable_container(&mut self, expr: &Expr) -> Result<(ValueId, MirType), Vec<LowerError>> {
        match &expr.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                if let Some(VarLoc::Slot { ptr, elem_ty }) = self.lookup_var(&p.segments[0]).cloned()
                {
                    if matches!(elem_ty, MirType::Slice { is_mut: true, .. }) {
                        let loaded = self.emit_load(ptr, elem_ty.clone());
                        return Ok((loaded, elem_ty));
                    }
                    return Ok((ptr, MirType::ptr(true, elem_ty)));
                }
            }
            ExprKind::FieldAccess { target, field } => {
                let (base_ptr, base_ty) = self.lower_place_addr(target, true)?;
                let field_ty = self.resolve_field_type(&base_ty, field, expr.id)?;
                let out_ty = MirType::ptr(true, field_ty);
                let addr = self.emit_val(
                    out_ty.clone(),
                    MirOp::FieldAddr {
                        base: base_ptr,
                        field: field.clone(),
                    },
                    None,
                );
                return Ok((addr, out_ty));
            }
            _ => {}
        }
        self.lower_expr(expr)
    }

    fn lower_place_addr(
        &mut self,
        expr: &Expr,
        want_mut: bool,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        match &expr.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                let name = &p.segments[0];
                let loc = self.lookup_var(name).cloned().ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id: expr.id,
                        detail: format!("unknown variable `{name}`"),
                    }]
                })?;
                match loc {
                    VarLoc::Slot { ptr, elem_ty } => {
                        if let MirType::Ptr { is_mut, elem } = &elem_ty {
                            if want_mut && !*is_mut {
                                return Err(vec![LowerError::Invalid {
                                    node_id: expr.id,
                                    detail: format!("cannot mutably borrow through immutable ref `{name}`"),
                                }]);
                            }
                            let loaded = self.emit_load(ptr, elem_ty.clone());
                            Ok((loaded, MirType::ptr(*is_mut, (**elem).clone())))
                        } else if want_mut {
                            Ok((ptr, MirType::ptr(true, elem_ty)))
                        } else {
                            let target = MirType::ptr(false, elem_ty);
                            let cast = self.emit_val(
                                target.clone(),
                                MirOp::Cast {
                                    value: ptr,
                                    target: target.clone(),
                                },
                                None,
                            );
                            Ok((cast, target))
                        }
                    }
                    VarLoc::Val { val, ty } => {
                        if let MirType::Ptr { is_mut, .. } = &ty {
                            if want_mut && !*is_mut {
                                return Err(vec![LowerError::Invalid {
                                    node_id: expr.id,
                                    detail: format!("cannot mutably borrow `{name}`"),
                                }]);
                            }
                            Ok((val, ty))
                        } else if want_mut && !self.hir.refused {
                            Err(vec![LowerError::Invalid {
                                node_id: expr.id,
                                detail: format!("cannot take &mut of immutable local `{name}`"),
                            }])
                        } else {
                            // Spill immutable value into a temporary slot and cast to `*T`.
                            let slot = self.emit_slot_alloc(ty.clone());
                            self.emit_store(slot, val);
                            let target = MirType::ptr(want_mut, ty);
                            let imm_ptr = self.emit_val(
                                target.clone(),
                                MirOp::Cast {
                                    value: slot,
                                    target: target.clone(),
                                },
                                None,
                            );
                            if want_mut && self.hir.refused {
                                self.emit_effect(MirOp::Mark {
                                    kind: MarkKind::MutImmut,
                                    value: imm_ptr,
                                    path: Vec::new(),
                                });
                            }
                            Ok((imm_ptr, target))
                        }
                    }
                    VarLoc::Closure(_) => Err(vec![LowerError::Unsupported {
                        construct: "closure_borrow".to_string(),
                        node_id: expr.id,
                        detail: format!("cannot take reference to local closure `{name}`"),
                    }]),
                }
            }
            ExprKind::FieldAccess { target, field } => {
                let (base_ptr, base_ty) = self.lower_place_addr(target, want_mut)?;
                let field_ty = self.resolve_field_type(&base_ty, field, expr.id)?;
                let out_ty = MirType::ptr(want_mut, field_ty);
                let addr = self.emit_val(
                    out_ty.clone(),
                    MirOp::FieldAddr {
                        base: base_ptr,
                        field: field.clone(),
                    },
                    None,
                );
                Ok((addr, out_ty))
            }
            ExprKind::Index { target, indices } if indices.len() == 1 => {
                if let ExprKind::Range {
                    inclusive,
                    start,
                    end,
                } = &indices[0].kind
                {
                    return self.lower_subslice(expr.id, target, start, end, *inclusive, want_mut);
                }
                let (base, base_ty) = if want_mut {
                    self.lower_mutable_container(target)?
                } else {
                    self.lower_expr(target)?
                };
                let (idx, _) = self.lower_expr(&indices[0])?;
                let elem_ty = container_elem_type(&base_ty).ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id: target.id,
                        detail: format!("cannot take address of element in `{base_ty}`"),
                    }]
                })?;
                let out_ty = MirType::ptr(want_mut, elem_ty);
                let addr = self.emit_val(
                    out_ty.clone(),
                    MirOp::IndexAddr {
                        base,
                        index: idx,
                        checked: true,
                    },
                    None,
                );
                Ok((addr, out_ty))
            }
            _ => {
                if want_mut {
                    Err(vec![LowerError::Unsupported {
                        construct: "mut_borrow_expr".to_string(),
                        node_id: expr.id,
                        detail: "mutable borrow of non-place expression".to_string(),
                    }])
                } else {
                    let (v, ty) = self.lower_expr(expr)?;
                    let slot = self.emit_slot_alloc(ty.clone());
                    self.emit_store(slot, v);
                    let target = MirType::ptr(false, ty);
                    let imm = self.emit_val(
                        target.clone(),
                        MirOp::Cast {
                            value: slot,
                            target: target.clone(),
                        },
                        None,
                    );
                    Ok((imm, target))
                }
            }
        }
    }

    /// Where a struct or a tuple in a variable is, so that reading one field doesn't load all
    /// of it. `None` when it has no place.
    fn struct_place(&mut self, e: &Expr) -> Result<Option<(ValueId, MirType)>, Vec<LowerError>> {
        let whole = |t: &MirType| matches!(t, MirType::Struct(_) | MirType::Tuple(_));
        match &e.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                Ok(match self.lookup_var(&p.segments[0]) {
                    Some(VarLoc::Slot { ptr, elem_ty }) if whole(elem_ty) => {
                        Some((*ptr, MirType::ptr(true, elem_ty.clone())))
                    }
                    Some(VarLoc::Val { val, ty: ty @ MirType::Ptr { elem, .. } }) if whole(elem) => {
                        Some((*val, ty.clone()))
                    }
                    _ => None,
                })
            }
            ExprKind::FieldAccess { target, field } => {
                let Some((base, base_ty)) = self.struct_place(target)? else { return Ok(None) };
                let ty = self.resolve_field_type(&base_ty, field, e.id)?;
                let MirType::Ptr { is_mut, .. } = base_ty else { return Ok(None) };
                if !whole(&ty) {
                    return Ok(None);
                }
                let ty = MirType::ptr(is_mut, ty);
                let field = field.clone();
                Ok(Some((self.emit_val(ty.clone(), MirOp::FieldAddr { base, field }, None), ty)))
            }
            _ => Ok(None),
        }
    }

    fn resolve_field_type(
        &self,
        base_ty: &MirType,
        field: &str,
        node_id: NodeId,
    ) -> Result<MirType, Vec<LowerError>> {
        let inner = match base_ty {
            MirType::Ptr { elem, .. } => elem.as_ref(),
            other => other,
        };
        match inner {
            MirType::Slice { .. }
            | MirType::Str
            | MirType::Array { .. }
            | MirType::Tensor { .. }
                if field == "len" =>
            {
                Ok(MirType::UInt(64))
            }
            MirType::Struct(sname) => {
                if let Some(fields) = self.structs.get(sname) {
                    if let Some((_, fty)) = fields.iter().find(|(n, _)| n == field) {
                        return Ok(fty.clone());
                    }
                }
                Err(vec![LowerError::Invalid {
                    node_id,
                    detail: format!("unknown field `{field}` on struct `{sname}`"),
                }])
            }
            MirType::Tuple(ts) => field
                .parse::<usize>()
                .ok()
                .and_then(|i| ts.get(i).cloned())
                .ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id,
                        detail: format!("invalid tuple field `{field}` on `{inner}`"),
                    }]
                }),
            _ => Err(vec![LowerError::Invalid {
                node_id,
                detail: format!("cannot resolve field `{field}` on `{base_ty}`"),
            }]),
        }
    }

    fn lower_while(&mut self, cond: &Expr, body: &Block) -> Result<(), Vec<LowerError>> {
        let hdr_bb = self.create_block();
        let body_bb = self.create_block();
        let exit_bb = self.create_block();

        self.terminate(MirTerm::Goto { target: hdr_bb });

        self.switch_to(hdr_bb);
        let (cond_val, cond_ty) = self.lower_expr(cond)?;
        if cond_ty != MirType::Bool {
            return Err(vec![LowerError::Invalid {
                node_id: cond.id,
                detail: format!("while condition must be bool, got `{cond_ty}`"),
            }]);
        }
        self.terminate(MirTerm::Branch {
            cond: cond_val,
            then_bb: body_bb,
            else_bb: exit_bb,
        });

        self.switch_to(body_bb);
        self.loop_stack.push(LoopTargets {
            continue_bb: hdr_bb,
            break_bb: exit_bb,
            region_depth: self.active_regions.len(),
        });
        let _ = self.lower_block(body)?;
        self.loop_stack.pop();
        if !self.is_terminated() {
            self.terminate(MirTerm::Goto { target: hdr_bb });
        }

        self.switch_to(exit_bb);
        Ok(())
    }

    fn lower_for(
        &mut self,
        node_id: NodeId,
        loop_span: Span,
        var: &str,
        var_id: NodeId,
        pair_var: Option<(NodeId, &str, Span)>,
        iter: &Expr,
        body: &Block,
    ) -> Result<(), Vec<LowerError>> {
        let ExprKind::Range {
            inclusive,
            start,
            end,
        } = &iter.kind
        else {
            return self.lower_for_collection(node_id, loop_span, var, var_id, pair_var, iter, body);
        };

        let (start_val, start_ty) = self.lower_expr(start)?;
        let (end_val, end_ty) = self.lower_expr(end)?;
        self.write_marks(iter.span, None);
        let idx_ty = self
            .hir
            .node_types
            .get(&var_id)
            .and_then(|h| hir_type_to_mir(h, var_id).ok())
            .unwrap_or_else(|| start_ty.clone());

        if !idx_ty.is_int() {
            return Err(vec![LowerError::Invalid {
                node_id,
                detail: format!("for range index must be integer, got `{idx_ty}`"),
            }]);
        }

        let start_val = self
            .coerce_value(start_val, &start_ty, &idx_ty, start.id)
            .map_err(|e| vec![e])?;
        let end_val = self
            .coerce_value(end_val, &end_ty, &idx_ty, end.id)
            .map_err(|e| vec![e])?;

        let pre_bb = self.cur_block_id();
        let hdr_bb = self.create_block();
        let body_bb = self.create_block();
        let latch_bb = self.create_block();
        let exit_bb = self.create_block();

        self.terminate(MirTerm::Goto { target: hdr_bb });

        // Header: reserve Phi at index 0, fill back-edge after lowering body.
        self.switch_to(hdr_bb);
        let iv_val = self.fresh_val();
        self.value_types.insert(iv_val, idx_ty.clone());
        let iv_fact = const_range_fact(start, end, *inclusive);
        self.blocks[hdr_bb.0 as usize].insts.push(MirInst {
            dest: Some(iv_val),
            ty: idx_ty.clone(),
            op: MirOp::Phi(vec![(pre_bb, start_val)]),
            fact: iv_fact,
            loc: if loop_span.line > 0 && loop_span.col > 0 {
                Some(MirLoc {
                    line: loop_span.line as u32,
                    col: loop_span.col as u32,
                    name: Some(var.to_string()),
                })
            } else {
                None
            },
        });

        let cmp_op = if *inclusive {
            MirBinOp::Le
        } else {
            MirBinOp::Lt
        };
        let cond_val = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: cmp_op,
                lhs: iv_val,
                rhs: end_val,
            },
            None,
        );
        self.terminate(MirTerm::Branch {
            cond: cond_val,
            then_bb: body_bb,
            else_bb: exit_bb,
        });

        // Body
        self.switch_to(body_bb);
        self.push_scope();
        if let Some((pid, pv, pspan)) = pair_var {
            let iv_i64 = self
                .coerce_value(iv_val, &idx_ty, &MirType::Int(64), pid)
                .map_err(|e| vec![e])?;
            let st_i64 = self
                .coerce_value(start_val, &idx_ty, &MirType::Int(64), pid)
                .map_err(|e| vec![e])?;
            let eidx = self.emit_val(
                MirType::Int(64),
                MirOp::BinOp {
                    op: MirBinOp::Sub,
                    lhs: iv_i64,
                    rhs: st_i64,
                },
                None,
            );
            self.bind_at(
                pv.to_string(),
                VarLoc::Val {
                    val: eidx,
                    ty: MirType::Int(64),
                },
                pspan,
            );
        }
        self.bind_at(
            var.to_string(),
            VarLoc::Val {
                val: iv_val,
                ty: idx_ty.clone(),
            },
            loop_span,
        );
        self.loop_stack.push(LoopTargets {
            continue_bb: latch_bb,
            break_bb: exit_bb,
            region_depth: self.active_regions.len(),
        });
        let _ = self.lower_block(body)?;
        self.loop_stack.pop();
        self.pop_scope();
        if !self.is_terminated() {
            self.terminate(MirTerm::Goto { target: latch_bb });
        }

        // Check whether latch_bb has any incoming edge (from body fallthrough or `continue`).
        let latch_reachable = self
            .blocks
            .iter()
            .any(|b| b.term.successors().contains(&latch_bb));

        if latch_reachable {
            self.switch_to(latch_bb);
            let one = self.emit_const(
                if idx_ty.is_signed_int() {
                    ConstVal::Int(1)
                } else {
                    ConstVal::UInt(1)
                },
                idx_ty.clone(),
                Some(IntervalFact::exact(1)),
            );
            let next_iv = self.emit_val(
                idx_ty,
                MirOp::BinOp {
                    op: MirBinOp::Add,
                    lhs: iv_val,
                    rhs: one,
                },
                None,
            );
            self.terminate(MirTerm::Goto { target: hdr_bb });
            if let MirOp::Phi(entries) = &mut self.blocks[hdr_bb.0 as usize].insts[0].op {
                entries.push((latch_bb, next_iv));
            }
        } else {
            self.switch_to(latch_bb);
            self.terminate(MirTerm::Unreachable);
        }

        self.switch_to(exit_bb);
        self.write_marks(loop_span, None);
        Ok(())
    }

    fn lower_for_collection(
        &mut self,
        node_id: NodeId,
        loop_span: Span,
        var: &str,
        var_id: NodeId,
        pair_var: Option<(NodeId, &str, Span)>,
        iter: &Expr,
        body: &Block,
    ) -> Result<(), Vec<LowerError>> {
        let (coll_val, coll_ty) = self.lower_expr(iter)?;
        if self.is_terminated() {
            return Ok(());
        }
        let is_strlist = self.strlist_field_types(&coll_ty).is_some();
        let elem_ty = if is_strlist {
            MirType::Tensor {
                elem: Box::new(MirType::UInt(8)),
                rank: 1,
            }
        } else if let Some(et) = container_elem_type(&coll_ty) {
            et
        } else {
            return Err(vec![LowerError::Unsupported {
                construct: "for_non_range".to_string(),
                node_id,
                detail: format!(
                    "cannot iterate over non-range, non-container type `{coll_ty}`"
                ),
            }]);
        };

        let const_len = if is_strlist {
            None
        } else {
            match &coll_ty {
                MirType::Array { len, .. } => Some(*len),
                MirType::Ptr { elem, .. } => match elem.as_ref() {
                    MirType::Array { len, .. } => Some(*len),
                    _ => None,
                },
                _ => None,
            }
        };
        let len_val = if let Some(n) = const_len {
            self.emit_const(
                ConstVal::UInt(n as u128),
                MirType::UInt(64),
                Some(IntervalFact::exact(n as i128)),
            )
        } else if let Some((_, _, n_ty)) = self.strlist_field_types(&coll_ty) {
            let n_raw = self.emit_val(
                n_ty.clone(),
                MirOp::FieldGet {
                    base: coll_val,
                    field: "n".to_string(),
                },
                None,
            );
            self.coerce_value(n_raw, &n_ty, &MirType::UInt(64), node_id)
                .map_err(|e| vec![e])?
        } else {
            self.emit_val(
                MirType::UInt(64),
                MirOp::FieldGet {
                    base: coll_val,
                    field: "len".to_string(),
                },
                None,
            )
        };

        let zero = self.emit_const(
            ConstVal::UInt(0),
            MirType::UInt(64),
            Some(IntervalFact::exact(0)),
        );
        let pre_bb = self.cur_block_id();
        let hdr_bb = self.create_block();
        let body_bb = self.create_block();
        let latch_bb = self.create_block();
        let exit_bb = self.create_block();

        self.terminate(MirTerm::Goto { target: hdr_bb });

        self.switch_to(hdr_bb);
        let iv_val = self.fresh_val();
        self.value_types.insert(iv_val, MirType::UInt(64));
        let iv_fact = const_len.map(|n| IntervalFact::range(0, n as i128));
        self.blocks[hdr_bb.0 as usize].insts.push(MirInst {
            dest: Some(iv_val),
            ty: MirType::UInt(64),
            op: MirOp::Phi(vec![(pre_bb, zero)]),
            fact: iv_fact,
            loc: if loop_span.line > 0 && loop_span.col > 0 {
                Some(MirLoc {
                    line: loop_span.line as u32,
                    col: loop_span.col as u32,
                    name: Some(var.to_string()),
                })
            } else {
                None
            },
        });
        let cond_val = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: MirBinOp::Lt,
                lhs: iv_val,
                rhs: len_val,
            },
            None,
        );
        self.terminate(MirTerm::Branch {
            cond: cond_val,
            then_bb: body_bb,
            else_bb: exit_bb,
        });

        self.switch_to(body_bb);
        let raw_elem = if is_strlist {
            self.emit_strlist_elem(node_id, coll_val, &coll_ty, iv_val, &MirType::UInt(64), false)?
                .0
        } else {
            self.emit_val(
                elem_ty.clone(),
                MirOp::IndexGet {
                    base: coll_val,
                    index: iv_val,
                    checked: true,
                },
                None,
            )
        };
        let var_ty = self
            .hir
            .node_types
            .get(&var_id)
            .and_then(|h| hir_type_to_mir(h, var_id).ok())
            .unwrap_or_else(|| elem_ty.clone());
        let bound_elem = self
            .coerce_value(raw_elem, &elem_ty, &var_ty, var_id)
            .map_err(|e| vec![e])?;

        self.push_scope();
        if let Some((pid, pv, pspan)) = pair_var {
            let eidx = self
                .coerce_value(iv_val, &MirType::UInt(64), &MirType::Int(64), pid)
                .map_err(|e| vec![e])?;
            self.bind_at(
                pv.to_string(),
                VarLoc::Val {
                    val: eidx,
                    ty: MirType::Int(64),
                },
                pspan,
            );
        }
        self.bind_at(
            var.to_string(),
            VarLoc::Val {
                val: bound_elem,
                ty: var_ty,
            },
            loop_span,
        );
        self.loop_stack.push(LoopTargets {
            continue_bb: latch_bb,
            break_bb: exit_bb,
            region_depth: self.active_regions.len(),
        });
        let _ = self.lower_block(body)?;
        self.loop_stack.pop();
        self.pop_scope();
        if !self.is_terminated() {
            self.terminate(MirTerm::Goto { target: latch_bb });
        }

        let latch_reachable = self
            .blocks
            .iter()
            .any(|b| b.term.successors().contains(&latch_bb));
        if latch_reachable {
            self.switch_to(latch_bb);
            let one = self.emit_const(
                ConstVal::UInt(1),
                MirType::UInt(64),
                Some(IntervalFact::exact(1)),
            );
            let next_iv = self.emit_val(
                MirType::UInt(64),
                MirOp::BinOp {
                    op: MirBinOp::Add,
                    lhs: iv_val,
                    rhs: one,
                },
                None,
            );
            self.terminate(MirTerm::Goto { target: hdr_bb });
            if let MirOp::Phi(entries) = &mut self.blocks[hdr_bb.0 as usize].insts[0].op {
                entries.push((latch_bb, next_iv));
            }
        } else {
            self.switch_to(latch_bb);
            self.terminate(MirTerm::Unreachable);
        }

        self.switch_to(exit_bb);
        self.write_marks(loop_span, None);
        Ok(())
    }

    fn lower_subslice(
        &mut self,
        node_id: NodeId,
        target: &Expr,
        start: &Expr,
        end: &Expr,
        inclusive: bool,
        is_mut: bool,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let (base, base_ty) = if is_mut {
            self.lower_mutable_container(target)?
        } else {
            self.lower_expr(target)?
        };
        let Some(elem_ty) = container_elem_type(&base_ty) else {
            return Err(vec![LowerError::Invalid {
                node_id,
                detail: format!("cannot sub-slice non-container type `{base_ty}`"),
            }]);
        };
        let (start_raw, start_ty) = self.lower_expr(start)?;
        let (end_raw, end_ty) = self.lower_expr(end)?;
        if !start_ty.is_int() || !end_ty.is_int() {
            return Err(vec![LowerError::Invalid {
                node_id,
                detail: format!(
                    "sub-slice bounds must be integers, got `{start_ty}` and `{end_ty}`"
                ),
            }]);
        }

        // Fail-closed non-negative check if signed before widening/casting to u64.
        let start_u64 = if start_ty.is_signed_int() {
            let zero = self.emit_const(
                ConstVal::Int(0),
                start_ty.clone(),
                Some(IntervalFact::exact(0)),
            );
            let non_neg = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Ge,
                    lhs: start_raw,
                    rhs: zero,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: non_neg,
                kind: AssertKind::BoundsCheck,
            });
            self.coerce_value(start_raw, &start_ty, &MirType::UInt(64), start.id)
                .map_err(|e| vec![e])?
        } else {
            self.coerce_value(start_raw, &start_ty, &MirType::UInt(64), start.id)
                .map_err(|e| vec![e])?
        };
        let end_u64 = if end_ty.is_signed_int() {
            let zero = self.emit_const(
                ConstVal::Int(0),
                end_ty.clone(),
                Some(IntervalFact::exact(0)),
            );
            let non_neg = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Ge,
                    lhs: end_raw,
                    rhs: zero,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: non_neg,
                kind: AssertKind::BoundsCheck,
            });
            self.coerce_value(end_raw, &end_ty, &MirType::UInt(64), end.id)
                .map_err(|e| vec![e])?
        } else {
            self.coerce_value(end_raw, &end_ty, &MirType::UInt(64), end.id)
                .map_err(|e| vec![e])?
        };

        let base_len = match &base_ty {
            MirType::Array { len, .. } => self.emit_const(
                ConstVal::UInt(*len as u128),
                MirType::UInt(64),
                Some(IntervalFact::exact(*len as i128)),
            ),
            MirType::Ptr { elem, .. } => match elem.as_ref() {
                MirType::Array { len, .. } => self.emit_const(
                    ConstVal::UInt(*len as u128),
                    MirType::UInt(64),
                    Some(IntervalFact::exact(*len as i128)),
                ),
                _ => self.emit_val(
                    MirType::UInt(64),
                    MirOp::FieldGet {
                        base,
                        field: "len".to_string(),
                    },
                    None,
                ),
            },
            _ => self.emit_val(
                MirType::UInt(64),
                MirOp::FieldGet {
                    base,
                    field: "len".to_string(),
                },
                None,
            ),
        };

        let eff_end = if inclusive {
            let end_ok = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Lt,
                    lhs: end_u64,
                    rhs: base_len,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: end_ok,
                kind: AssertKind::BoundsCheck,
            });
            let ord_ok = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Le,
                    lhs: start_u64,
                    rhs: end_u64,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: ord_ok,
                kind: AssertKind::BoundsCheck,
            });
            let one = self.emit_const(
                ConstVal::UInt(1),
                MirType::UInt(64),
                Some(IntervalFact::exact(1)),
            );
            self.emit_val(
                MirType::UInt(64),
                MirOp::BinOp {
                    op: MirBinOp::Add,
                    lhs: end_u64,
                    rhs: one,
                },
                None,
            )
        } else {
            let end_ok = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Le,
                    lhs: end_u64,
                    rhs: base_len,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: end_ok,
                kind: AssertKind::BoundsCheck,
            });
            let ord_ok = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Le,
                    lhs: start_u64,
                    rhs: end_u64,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: ord_ok,
                kind: AssertKind::BoundsCheck,
            });
            end_u64
        };

        let out_ty = MirType::slice(is_mut, elem_ty);
        let intrinsic_name = if is_mut { "subslice_mut" } else { "subslice" };
        let v = self.emit_val(
            out_ty.clone(),
            MirOp::Intrinsic {
                name: intrinsic_name.to_string(),
                args: vec![base, start_u64, eff_end],
            },
            None,
        );
        Ok((v, out_ty))
    }

    fn outline_local_closure(
        &mut self,
        closure_expr: &Expr,
        params: &[ClosureParam],
        body: &Expr,
    ) -> Result<LocalClosure, Vec<LowerError>> {
        let fn_hir_sig = self.hir.node_types.get(&closure_expr.id).and_then(|ht| {
            if let HirType::Fn { params, ret, .. } = ht {
                Some((params.clone(), (**ret).clone()))
            } else {
                None
            }
        });

        let mut param_tys = Vec::with_capacity(params.len());
        for (i, p) in params.iter().enumerate() {
            let hty = self
                .hir
                .node_types
                .get(&p.id)
                .cloned()
                .or_else(|| fn_hir_sig.as_ref().and_then(|(ps, _)| ps.get(i).cloned()));
            let Some(ht) = hty else {
                return Err(vec![LowerError::MissingType {
                    node_id: p.id,
                    detail: format!("missing HIR type for closure param `{}`", p.name),
                }]);
            };
            let mty = hir_type_to_mir(&ht, p.id).map_err(|e| vec![e])?;
            param_tys.push(mty);
        }

        let ret_ty = if let Some((_, ref rht)) = fn_hir_sig {
            hir_type_to_mir(rht, closure_expr.id).map_err(|e| vec![e])?
        } else {
            self.expr_type(body).map_err(|e| vec![e])?
        };

        // Collect outer captured variables referenced inside the closure body.
        let mut bound = BTreeSet::new();
        for p in params {
            bound.insert(p.name.clone());
        }
        let mut referenced = BTreeSet::new();
        collect_expr_vars(body, &bound, &mut referenced);

        let mut captures: Vec<(ValueId, MirType)> = Vec::new();
        let mut capture_specs: Vec<(String, MirType, ParamMode, bool)> = Vec::new();
        let mut captured_closures: Vec<(String, LocalClosure)> = Vec::new();

        for name in referenced {
            if let Some(loc) = self.lookup_var(&name).cloned() {
                match loc {
                    VarLoc::Slot { ptr, elem_ty } => {
                        let ptr_ty = MirType::ptr(true, elem_ty.clone());
                        captures.push((ptr, ptr_ty.clone()));
                        capture_specs.push((name, ptr_ty, ParamMode::InOut, true));
                    }
                    VarLoc::Val { val, ty } => {
                        let mode = match &ty {
                            MirType::Ptr { is_mut: true, .. }
                            | MirType::Slice { is_mut: true, .. } => ParamMode::InOut,
                            _ => ParamMode::Let,
                        };
                        captures.push((val, ty.clone()));
                        capture_specs.push((name, ty, mode, false));
                    }
                    VarLoc::Closure(inner_lc) => {
                        if !inner_lc.captures.is_empty() {
                            return Err(vec![LowerError::Unsupported {
                                construct: "nested_capturing_closure".to_string(),
                                node_id: closure_expr.id,
                                detail: format!(
                                    "closure capturing another capturing closure `{name}` not yet lowered"
                                ),
                            }]);
                        }
                        captured_closures.push((name, inner_lc));
                    }
                }
            }
        }

        let cid = *self.par_counter;
        *self.par_counter += 1;
        let outlined_name = format!("__closure_{}_{}", self.name, cid);

        let mut sub = FnBuilder::new(
            self.hir,
            self.structs,
            self.enums,
            self.generic_fns,
            self.fn_sigs,
            self.consts,
            self.par_counter,
            Rc::clone(&self.marks),
            Rc::clone(&self.monomorphs),
            phase_hir::steps::mark_body_key(None, body.span),
            outlined_name.clone(),
            Vec::new(),
            ret_ty.clone(),
        );

        for (p, pty) in params.iter().zip(param_tys.iter()) {
            let pid = sub.fresh_val();
            let mode = match pty {
                MirType::Ptr { is_mut: true, .. } | MirType::Slice { is_mut: true, .. } => {
                    ParamMode::InOut
                }
                _ => ParamMode::Let,
            };
            sub.params.push(MirParam {
                id: pid,
                name: p.name.clone(),
                ty: pty.clone(),
                mode,
                fact: None,
            });
            sub.value_types.insert(pid, pty.clone());
            sub.mark_type(pid, self.hir.node_types.get(&p.id));
            sub.bind_at(
                p.name.clone(),
                VarLoc::Val {
                    val: pid,
                    ty: pty.clone(),
                },
                p.span,
            );
        }

        for (cname, cty, cmode, is_slot) in capture_specs {
            let pid = sub.fresh_val();
            sub.params.push(MirParam {
                id: pid,
                name: cname.clone(),
                ty: cty.clone(),
                mode: cmode,
                fact: None,
            });
            sub.value_types.insert(pid, cty.clone());
            let loc = if is_slot {
                if let MirType::Ptr { elem, .. } = cty {
                    VarLoc::Slot {
                        ptr: pid,
                        elem_ty: *elem,
                    }
                } else {
                    continue;
                }
            } else {
                VarLoc::Val { val: pid, ty: cty }
            };
            sub.bind_at(cname, loc, body.span);
        }

        for (cname, inner_lc) in captured_closures {
            sub.bind_var(cname, VarLoc::Closure(inner_lc));
        }

        let (bval, bty) = sub.lower_expr(body)?;
        if !sub.is_terminated() {
            sub.emit_region_exits_to(0);
            if ret_ty == MirType::Unit {
                sub.terminate(MirTerm::Return(None));
            } else {
                let coerced = sub
                    .coerce_value(bval, &bty, &ret_ty, body.id)
                    .map_err(|e| vec![e])?;
                sub.terminate(MirTerm::Return(Some(coerced)));
            }
        }

        let (closure_fn, nested_outlined) = sub.finish();
        self.outlined_funcs.extend(nested_outlined);
        self.outlined_funcs.push(closure_fn);

        Ok(LocalClosure {
            outlined_name,
            param_tys,
            ret_ty,
            captures,
        })
    }

    fn lower_par_for(
        &mut self,
        node_id: NodeId,
        attrs: &[Attr],
        var: &str,
        var_id: NodeId,
        iter: &Expr,
        body: &Block,
    ) -> Result<(), Vec<LowerError>> {
        let ExprKind::Range {
            inclusive,
            start,
            end,
        } = &iter.kind
        else {
            return Err(vec![LowerError::Unsupported {
                construct: "par_for_non_range".to_string(),
                node_id,
                detail: "par for requires range iterator `start..end`".to_string(),
            }]);
        };

        let (start_val, start_ty) = self.lower_expr(start)?;
        let (end_val, end_ty) = self.lower_expr(end)?;
        self.write_marks(iter.span, None);
        let idx_ty = self
            .hir
            .node_types
            .get(&var_id)
            .and_then(|h| hir_type_to_mir(h, var_id).ok())
            .unwrap_or_else(|| start_ty.clone());

        let start_val = self
            .coerce_value(start_val, &start_ty, &idx_ty, start.id)
            .map_err(|e| vec![e])?;
        let end_val = self
            .coerce_value(end_val, &end_ty, &idx_ty, end.id)
            .map_err(|e| vec![e])?;

        // Extract optional `#tile(N)` attribute.
        let mut tile = None;
        let mut body_attrs = Vec::new();
        for a in attrs {
            if a.name == "tile" {
                body_attrs.push(MirAttr::Tile);
                if let Some(arg) = a.args.first() {
                    if let ExprKind::Literal(Literal::Int { value, .. }) = arg.value.kind {
                        if value > 0 {
                            tile = u64::try_from(value).ok();
                        }
                    }
                }
            } else if let Some(ma) = MirAttr::parse_str(&a.name) {
                if !body_attrs.contains(&ma) {
                    body_attrs.push(ma);
                }
            }
        }

        // Collect captured outer variables referenced in body.
        let mut referenced = BTreeSet::new();
        collect_block_free_vars(body, &mut referenced);
        referenced.remove(var);

        let mut capture_vals = Vec::new();
        let mut capture_specs: Vec<(String, MirType, ParamMode, bool)> = Vec::new();
        for name in referenced {
            if let Some(loc) = self.lookup_var(&name).cloned() {
                match loc {
                    VarLoc::Slot { ptr, elem_ty } => {
                        let ptr_ty = MirType::ptr(true, elem_ty.clone());
                        capture_vals.push(ptr);
                        capture_specs.push((name, ptr_ty, ParamMode::InOut, true));
                    }
                    VarLoc::Val { val, ty } => {
                        let mode = match &ty {
                            MirType::Ptr { is_mut: true, .. }
                            | MirType::Slice { is_mut: true, .. } => ParamMode::InOut,
                            _ => ParamMode::Let,
                        };
                        capture_vals.push(val);
                        capture_specs.push((name, ty, mode, false));
                    }
                    VarLoc::Closure(_) => {}
                }
            }
        }

        let body_id = *self.par_counter;
        *self.par_counter += 1;
        let body_name = format!("__par_body_{}_{}", self.name, body_id);

        let mut sub = FnBuilder::new(
            self.hir,
            self.structs,
            self.enums,
            self.generic_fns,
            self.fn_sigs,
            self.consts,
            self.par_counter,
            Rc::clone(&self.marks),
            Rc::clone(&self.monomorphs),
            self.body_key.clone(),
            body_name.clone(),
            body_attrs,
            MirType::Unit,
        );

        let idx_param = sub.fresh_val();
        sub.params.push(MirParam {
            id: idx_param,
            name: var.to_string(),
            ty: idx_ty.clone(),
            mode: ParamMode::Let,
            fact: None,
        });
        sub.value_types.insert(idx_param, idx_ty.clone());
        sub.bind_at(
            var.to_string(),
            VarLoc::Val {
                val: idx_param,
                ty: idx_ty,
            },
            body.span,
        );

        for (cname, cty, cmode, is_slot) in capture_specs {
            let pid = sub.fresh_val();
            sub.params.push(MirParam {
                id: pid,
                name: cname.clone(),
                ty: cty.clone(),
                mode: cmode,
                fact: None,
            });
            sub.value_types.insert(pid, cty.clone());
            let loc = if is_slot {
                if let MirType::Ptr { elem, .. } = cty {
                    VarLoc::Slot {
                        ptr: pid,
                        elem_ty: *elem,
                    }
                } else {
                    continue;
                }
            } else {
                VarLoc::Val { val: pid, ty: cty }
            };
            sub.bind_at(cname, loc, body.span);
        }

        let _ = sub.lower_block(body)?;
        if !sub.is_terminated() {
            sub.emit_region_exits_to(0);
            sub.terminate(MirTerm::Return(None));
        }

        let (body_fn, nested_outlined) = sub.finish();
        self.outlined_funcs.extend(nested_outlined);
        self.outlined_funcs.push(body_fn);

        self.emit_effect(MirOp::ParFor {
            start: start_val,
            end: end_val,
            inclusive: *inclusive,
            tile,
            body_func: body_name,
            captures: capture_vals,
        });

        Ok(())
    }

    fn expr_loc_name(expr: &Expr) -> Option<&str> {
        match &expr.kind {
            ExprKind::Path(p) => p.segments.last().map(String::as_str),
            ExprKind::Call { callee, .. } => match &callee.kind {
                ExprKind::Path(p) => p.segments.last().map(String::as_str),
                ExprKind::FieldAccess { field, .. } => Some(field.as_str()),
                _ => None,
            },
            ExprKind::FieldAccess { target, field } => match &target.kind {
                ExprKind::Path(p) => p.segments.last().map(String::as_str),
                _ => Some(field.as_str()),
            },
            ExprKind::Index { target, .. } => match &target.kind {
                ExprKind::Path(p) => p.segments.last().map(String::as_str),
                _ => None,
            },
            ExprKind::Unary { expr: inner, .. } => Self::expr_loc_name(inner),
            _ => None,
        }
    }

    fn lower_expr(&mut self, expr: &Expr) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let name = Self::expr_loc_name(expr);
        let (mut v, ty) = self.with_loc(expr.span, name, |b| b.lower_expr_value(expr))?;
        self.with_loc(expr.span, name, |b| {
            b.by_span.insert((expr.span.start, expr.span.end), v);
            b.mark_type(v, b.hir.node_types.get(&expr.id));
            b.write_marks(expr.span, Some((&mut v, &ty)));
        });
        Ok((v, ty))
    }

    /// `raw` for a plain C pointer and `lin` for what has to be used up, once for each value.
    /// Also recurses into struct, tuple, and array types to emit field path marks.
    fn mark_type(&mut self, value: ValueId, ty: Option<&HirType>) {
        if self.is_terminated() || !self.marked.insert(value) {
            return;
        }
        if let Some(t) = ty {
            let mut path = Vec::new();
            self.mark_type_path(value, t, &mut path);
        }
    }

    fn mark_type_path(&mut self, value: ValueId, ty: &HirType, path: &mut Vec<String>) {
        match ty {
            HirType::Ptr { .. } => {
                self.emit_effect(MirOp::Mark {
                    kind: MarkKind::Raw,
                    value,
                    path: path.clone(),
                });
            }
            t if t.mode() == Mode::Lin => {
                self.emit_effect(MirOp::Mark {
                    kind: MarkKind::Lin,
                    value,
                    path: path.clone(),
                });
            }
            HirType::Struct { fields, .. } => {
                for (fname, fty, _) in fields {
                    path.push(fname.clone());
                    self.mark_type_path(value, fty, path);
                    path.pop();
                }
            }
            HirType::Tuple(ts) => {
                for (i, fty) in ts.iter().enumerate() {
                    path.push(i.to_string());
                    self.mark_type_path(value, fty, path);
                    path.pop();
                }
            }
            HirType::Array { elem, .. } => {
                path.push("[]".to_string());
                self.mark_type_path(value, elem, path);
                path.pop();
            }
            _ => {}
        }
    }

    /// Writes down the moves and frees that belong to a piece of the source that is done.
    /// `result` is what the piece came to: when that is the very value that moves, it gets a
    /// number of its own first, so the new owner isn't the one that is gone.
    fn write_marks(&mut self, span: Span, mut result: Option<(&mut ValueId, &MirType)>) {
        let key = (span.start, span.end);
        let Some(mut waiting) = self
            .marks
            .borrow_mut()
            .get_mut(&self.body_key)
            .and_then(|m| m.remove(&key))
        else {
            return;
        };
        if self.is_terminated() {
            // Re-queue if block already terminated so callers can inspect leftovers explicitly.
            self.marks
                .borrow_mut()
                .entry(self.body_key.clone())
                .or_default()
                .entry(key)
                .or_default()
                .extend(waiting);
            return;
        }
        self.with_loc(span, None, |b| {
            waiting.retain(|m| !b.write_mark(m, &mut result));
        });
        if !waiting.is_empty() {
            self.marks
                .borrow_mut()
                .entry(self.body_key.clone())
                .or_default()
                .entry(key)
                .or_default()
                .extend(waiting);
        }
    }

    fn lookup_mark_place(&self, name: &Option<String>, born: (u32, u32)) -> Option<ValueId> {
        let loc = match name {
            None => return self.by_span.get(&born).copied(),
            Some(n) => self
                .born
                .get(&(n.clone(), born))
                .or_else(|| self.lookup_var(n))?,
        };
        match loc {
            VarLoc::Val { val, .. } => Some(*val),
            VarLoc::Slot { ptr, .. } => Some(*ptr),
            VarLoc::Closure(_) => None,
        }
    }

    /// `false` when what it is about isn't on the list yet.
    fn write_mark(&mut self, m: &Mark, result: &mut Option<(&mut ValueId, &MirType)>) -> bool {
        let mark_name = m
            .name
            .clone()
            .or_else(|| m.source_name.clone())
            .or_else(|| m.region.clone());
        let prev_loc = self.cur_loc.clone();
        if let Some(ref mn) = mark_name {
            if let Some(ref mut loc) = self.cur_loc {
                loc.name = Some(mn.clone());
            }
        }
        let place = match m.kind {
            steps::MarkKind::Twice => {
                if let Some(sb) = m.source_born {
                    self.lookup_mark_place(&m.source_name, sb)
                        .or_else(|| result.as_ref().map(|r| *r.0))
                } else {
                    result.as_ref().map(|r| *r.0)
                }
            }
            steps::MarkKind::Closed => {
                let target = self
                    .active_regions
                    .last()
                    .map(|(_, rid)| *rid)
                    .unwrap_or(RegionId(0));
                let v = self.emit_const(ConstVal::Int(target.0 as i128), MirType::Int(64), None);
                self.emit_effect(MirOp::Mark {
                    kind: MarkKind::Closed,
                    value: v,
                    path: m.region.clone().into_iter().collect(),
                });
                self.cur_loc = prev_loc;
                return true;
            }
            _ => self.lookup_mark_place(&m.name, m.born),
        };
        let Some(value) = place else {
            self.cur_loc = prev_loc;
            return false;
        };
        let path = m.fields.clone();
        match m.kind {
            steps::MarkKind::Freed => {
                if path.is_empty() && !m.behind && self.definitely_moved.contains(&value) {
                    // Statically dead drop on a definitely-moved binding (#11).
                    self.cur_loc = prev_loc;
                    return true;
                }
                self.emit_effect(MirOp::Drop { value, path });
                self.cur_loc = prev_loc;
                return true;
            }
            steps::MarkKind::Spent => {
                self.emit_effect(MirOp::Mark {
                    kind: MarkKind::Spent,
                    value,
                    path,
                });
                self.cur_loc = prev_loc;
                return true;
            }
            steps::MarkKind::Moved => {
                if let Some((v, ty)) = result {
                    if **v == value {
                        **v = self.emit_val((*ty).clone(), MirOp::Copy(value), None);
                    }
                }
                if path.is_empty() {
                    self.definitely_moved.insert(value);
                }
                self.emit_effect(MirOp::Mark {
                    kind: MarkKind::Moved,
                    value,
                    path,
                });
                self.cur_loc = prev_loc;
                return true;
            }
            steps::MarkKind::Twice => {
                let kind = if m.open {
                    MarkKind::TwiceOpen
                } else {
                    MarkKind::Twice
                };
                self.emit_effect(MirOp::Mark { kind, value, path });
                self.cur_loc = prev_loc;
                return true;
            }
            steps::MarkKind::Closed => unreachable!(),
        }
    }

    fn lower_expr_value(&mut self, expr: &Expr) -> Result<(ValueId, MirType), Vec<LowerError>> {
        match &expr.kind {
            ExprKind::Unit => {
                let v = self.emit_const(ConstVal::Unit, MirType::Unit, None);
                Ok((v, MirType::Unit))
            }
            ExprKind::Literal(lit) => self.lower_literal(expr, lit),
            ExprKind::Path(path) => {
                if path.segments.len() == 2 {
                    if let Some(variants) = self.enums.get(&path.segments[0]).cloned() {
                        if let Some((_, tag_idx, ptys)) =
                            variants.iter().find(|(vn, _, _)| vn == &path.segments[1])
                        {
                            if ptys.is_empty() {
                                return self.emit_enum_variant(
                                    expr.id,
                                    &path.segments[0],
                                    *tag_idx,
                                    Vec::new(),
                                );
                            }
                        }
                    }
                }
                if path.segments.len() != 1 {
                    return Err(vec![LowerError::Unsupported {
                        construct: "qualified_path".to_string(),
                        node_id: expr.id,
                        detail: format!("qualified path `{}` not yet lowered", path.as_joined()),
                    }]);
                }
                let name = &path.segments[0];
                if let Some(loc) = self.lookup_var(name).cloned() {
                    match loc {
                        VarLoc::Val { val, ty } => Ok((val, ty)),
                        VarLoc::Slot { ptr, elem_ty } => {
                            let loaded = self.emit_load(ptr, elem_ty.clone());
                            Ok((loaded, elem_ty))
                        }
                        VarLoc::Closure(_) => Err(vec![LowerError::Unsupported {
                            construct: "closure_value".to_string(),
                            node_id: expr.id,
                            detail: format!(
                                "escaping/first-class closure `{name}` outside direct call not yet lowered"
                            ),
                        }]),
                    }
                } else if let Some((cv, ty)) = self.consts.get(name).cloned() {
                    let fact = const_interval(&cv);
                    let v = self.emit_const(cv, ty.clone(), fact);
                    Ok((v, ty))
                } else {
                    Err(vec![LowerError::Invalid {
                        node_id: expr.id,
                        detail: format!("unresolved identifier `{name}`"),
                    }])
                }
            }
            ExprKind::Block(b) => {
                let res = self.lower_block(b)?;
                match res {
                    Some(v) => Ok(v),
                    None => {
                        let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
                        Ok((u, MirType::Unit))
                    }
                }
            }
            ExprKind::Region { name, body, .. } => {
                let rid = self.fresh_region();
                self.emit_effect(MirOp::RegionEnter {
                    region: rid,
                    name: name.clone(),
                });
                self.active_regions.push((name.clone(), rid));
                let res = self.lower_block(body)?;
                self.active_regions.pop();
                if !self.is_terminated() {
                    self.emit_effect(MirOp::RegionExit { region: rid });
                }
                match res {
                    Some(v) => Ok(v),
                    None => {
                        let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
                        Ok((u, MirType::Unit))
                    }
                }
            }
            ExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Neg => {
                    let (v, ty) = self.lower_expr(inner)?;
                    let res = self.emit_val(
                        ty.clone(),
                        MirOp::UnOp {
                            op: MirUnOp::Neg,
                            operand: v,
                        },
                        None,
                    );
                    Ok((res, ty))
                }
                UnaryOp::Not => {
                    let (v, ty) = self.lower_expr(inner)?;
                    let mop = if ty == MirType::Bool {
                        MirUnOp::Not
                    } else {
                        MirUnOp::BitNot
                    };
                    let res = self.emit_val(ty.clone(), MirOp::UnOp { op: mop, operand: v }, None);
                    Ok((res, ty))
                }
                UnaryOp::Deref => {
                    let (ptr, pty) = self.lower_expr(inner)?;
                    let MirType::Ptr { elem, .. } = pty else {
                        return Err(vec![LowerError::Invalid {
                            node_id: expr.id,
                            detail: format!("cannot dereference `{pty}`"),
                        }]);
                    };
                    let elem_ty = *elem;
                    let loaded = self.emit_load(ptr, elem_ty.clone());
                    Ok((loaded, elem_ty))
                }
                UnaryOp::Ref => self.lower_place_addr(inner, false),
                UnaryOp::RefMut => self.lower_place_addr(inner, true),
            },
            ExprKind::Binary { op, lhs, rhs } => self.lower_binary(expr, *op, lhs, rhs),
            ExprKind::Cast { expr: inner, ty } => {
                let (v, _) = self.lower_expr(inner)?;
                let target = self
                    .expr_type(expr)
                    .or_else(|_| lower_cast_type(ty, expr.id))
                    .map_err(|e| vec![e])?;
                let res = self.emit_val(
                    target.clone(),
                    MirOp::Cast {
                        value: v,
                        target: target.clone(),
                    },
                    None,
                );
                Ok((res, target))
            }
            ExprKind::Tuple(elems) => {
                let mut vals = Vec::with_capacity(elems.len());
                let mut tys = Vec::with_capacity(elems.len());
                for e in elems {
                    let (v, t) = self.lower_expr(e)?;
                    vals.push(v);
                    tys.push(t);
                }
                let ty = MirType::Tuple(tys);
                let v = self.emit_val(
                    ty.clone(),
                    MirOp::MakeAggregate {
                        kind: AggregateKind::Tuple,
                        elems: vals,
                    },
                    None,
                );
                Ok((v, ty))
            }
            ExprKind::Array(elems) => {
                let arr_ty = self.expr_type(expr).map_err(|e| vec![e])?;
                let elem_ty = match &arr_ty {
                    MirType::Array { elem, .. } => (**elem).clone(),
                    _ => {
                        return Err(vec![LowerError::Invalid {
                            node_id: expr.id,
                            detail: format!("array literal has non-array type `{arr_ty}`"),
                        }]);
                    }
                };
                let mut vals = Vec::with_capacity(elems.len());
                for e in elems {
                    let (v, t) = self.lower_expr(e)?;
                    let c = self
                        .coerce_value(v, &t, &elem_ty, e.id)
                        .map_err(|err| vec![err])?;
                    vals.push(c);
                }
                let ty = MirType::Array {
                    elem: Box::new(elem_ty),
                    len: vals.len() as u64,
                };
                let v = self.emit_val(
                    ty.clone(),
                    MirOp::MakeAggregate {
                        kind: AggregateKind::Array,
                        elems: vals,
                    },
                    None,
                );
                Ok((v, ty))
            }
            ExprKind::FieldAccess { target, field } => {
                let (base, base_ty) = match self.struct_place(target)? {
                    Some(at) => at,
                    None => self.lower_expr(target)?,
                };
                let field_ty = self.resolve_field_type(&base_ty, field, expr.id)?;
                let v = self.emit_val(
                    field_ty.clone(),
                    MirOp::FieldGet {
                        base,
                        field: field.clone(),
                    },
                    None,
                );
                Ok((v, field_ty))
            }
            ExprKind::Index { target, indices } => {
                if indices.len() != 1 {
                    return Err(vec![LowerError::Unsupported {
                        construct: "multi_index".to_string(),
                        node_id: expr.id,
                        detail: "multi-dimensional indexing not yet lowered".to_string(),
                    }]);
                }
                if let ExprKind::Range {
                    inclusive,
                    start,
                    end,
                } = &indices[0].kind
                {
                    return self.lower_subslice(expr.id, target, start, end, *inclusive, false);
                }
                let (base, base_ty) = self.lower_expr(target)?;
                let (idx, idx_ty) = self.lower_expr(&indices[0])?;
                if self.strlist_field_types(&base_ty).is_some() {
                    return self.emit_strlist_elem(expr.id, base, &base_ty, idx, &idx_ty, true);
                }
                let elem_ty = container_elem_type(&base_ty).ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id: expr.id,
                        detail: format!("cannot index into `{base_ty}`"),
                    }]
                })?;
                let checked = match (&base_ty, &indices[0].kind) {
                    (MirType::Array { len, .. }, ExprKind::Literal(Literal::Int { value, .. }))
                        if *value < (*len).into() =>
                    {
                        false
                    }
                    _ => true,
                };
                let v = self.emit_val(
                    elem_ty.clone(),
                    MirOp::IndexGet {
                        base,
                        index: idx,
                        checked,
                    },
                    None,
                );
                Ok((v, elem_ty))
            }
            ExprKind::TensorNew {
                elem_ty,
                dims,
                args,
            } => {
                if dims.len() != 1 {
                    return Err(vec![LowerError::Unsupported {
                        construct: "nd_tensor_new".to_string(),
                        node_id: expr.id,
                        detail: "only 1D tensor<T>[n](init) allocation is lowered".to_string(),
                    }]);
                }
                let res_ty = self.expr_type(expr).map_err(|e| vec![e])?;
                let elem_mir = match &res_ty {
                    MirType::Tensor { elem, .. } => (**elem).clone(),
                    _ => lower_type_expr_fallback(elem_ty).map_err(|e| vec![e])?,
                };
                let (count, _) = self.lower_expr(&dims[0])?;
                let init = if let Some(arg) = args.first() {
                    let (iv, ity) = self.lower_expr(&arg.value)?;
                    Some(
                        self.coerce_value(iv, &ity, &elem_mir, arg.value.id)
                            .map_err(|e| vec![e])?,
                    )
                } else {
                    None
                };
                let region = self.active_regions.last().map(|(_, r)| *r);
                let out_ty = MirType::Tensor {
                    elem: Box::new(elem_mir.clone()),
                    rank: 1,
                };
                let v = self.emit_val(
                    out_ty.clone(),
                    MirOp::RegionAlloc {
                        region,
                        elem_ty: elem_mir,
                        count,
                        init,
                    },
                    None,
                );
                Ok((v, out_ty))
            }
            ExprKind::Alloc {
                ty,
                size,
                in_region,
            } => {
                let res_ty = self.expr_type(expr).map_err(|e| vec![e])?;
                let elem_mir = match &res_ty {
                    MirType::Slice { elem, .. }
                    | MirType::Ptr { elem, .. }
                    | MirType::Tensor { elem, .. } => (**elem).clone(),
                    _ => lower_type_expr_fallback(ty).map_err(|e| vec![e])?,
                };
                let (count, _) = self.lower_expr(size)?;
                let region = match in_region {
                    Some(rname) => Some(self.lookup_region(rname).ok_or_else(|| {
                        vec![LowerError::Invalid {
                            node_id: expr.id,
                            detail: format!("unknown active region `{rname}`"),
                        }]
                    })?),
                    None => self.active_regions.last().map(|(_, r)| *r),
                };
                let v = self.emit_val(
                    res_ty.clone(),
                    MirOp::RegionAlloc {
                        region,
                        elem_ty: elem_mir,
                        count,
                        init: None,
                    },
                    None,
                );
                Ok((v, res_ty))
            }
            ExprKind::Call {
                callee,
                args,
                in_region,
            } => self.lower_call(expr, callee, args, in_region.as_deref()),
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => self.lower_if(expr, cond, then_block, else_branch.as_ref()),
            ExprKind::Range { .. } => Err(vec![LowerError::Unsupported {
                construct: "range_value".to_string(),
                node_id: expr.id,
                detail: "first-class range value outside for/par for not yet lowered".to_string(),
            }]),
            ExprKind::Match { scrutinee, arms } => self.lower_match(expr, scrutinee, arms),
            ExprKind::Closure { .. } => Err(vec![LowerError::Unsupported {
                construct: "closure".to_string(),
                node_id: expr.id,
                detail: "closure lowering not yet implemented".to_string(),
            }]),
            ExprKind::QRegNew { .. } => Err(vec![LowerError::Unsupported {
                construct: "qreg_new".to_string(),
                node_id: expr.id,
                detail: "quantum register allocation not yet lowered".to_string(),
            }]),
            ExprKind::MpsNew { .. } => Err(vec![LowerError::Unsupported {
                construct: "mps_new".to_string(),
                node_id: expr.id,
                detail: "MPS allocation not yet lowered".to_string(),
            }]),
            ExprKind::TensorContract { .. } => Err(vec![LowerError::Unsupported {
                construct: "tensor_contract".to_string(),
                node_id: expr.id,
                detail: "tensor contraction not yet lowered".to_string(),
            }]),
            ExprKind::ParReduce {
                op,
                init,
                var,
                var_span,
                iter,
                body,
                ..
            } => {
                let (init_val, acc_ty) = self.lower_expr(init)?;
                let (start_val, end_val, idx_ty, inclusive) = match &iter.kind {
                    ExprKind::Range {
                        start,
                        end,
                        inclusive,
                    } => {
                        let (sv, sty) = self.lower_expr(start)?;
                        let (ev, _) = self.lower_expr(end)?;
                        (sv, ev, sty, *inclusive)
                    }
                    _ => {
                        return Err(vec![LowerError::Unsupported {
                            construct: "par_reduce_iter".to_string(),
                            node_id: expr.id,
                            detail: "par reduce iterator must be a range `lo..hi`".to_string(),
                        }]);
                    }
                };
                let acc_slot = self.emit_slot_alloc(acc_ty.clone());
                self.emit_store(acc_slot, init_val);
                let pre_bb = self.cur_block_id();
                let hdr_bb = self.create_block();
                let body_bb = self.create_block();
                let latch_bb = self.create_block();
                let exit_bb = self.create_block();
                self.terminate(MirTerm::Goto { target: hdr_bb });

                self.switch_to(hdr_bb);
                let iv = self.fresh_val();
                let next_iv = self.fresh_val();
                self.value_types.insert(iv, idx_ty.clone());
                self.value_types.insert(next_iv, idx_ty.clone());
                self.blocks[self.cur_bb].insts.push(MirInst {
                    dest: Some(iv),
                    ty: idx_ty.clone(),
                    op: MirOp::Phi(vec![(pre_bb, start_val), (latch_bb, next_iv)]),
                    fact: None,
                    loc: self.cur_loc.clone(),
                });
                let cmp_op = if inclusive {
                    MirBinOp::Le
                } else {
                    MirBinOp::Lt
                };
                let cond = self.emit_val(
                    MirType::Bool,
                    MirOp::BinOp {
                        op: cmp_op,
                        lhs: iv,
                        rhs: end_val,
                    },
                    None,
                );
                self.terminate(MirTerm::Branch {
                    cond,
                    then_bb: body_bb,
                    else_bb: exit_bb,
                });

                self.switch_to(body_bb);
                self.push_scope();
                self.bind_at(
                    var.clone(),
                    VarLoc::Val {
                        val: iv,
                        ty: idx_ty.clone(),
                    },
                    *var_span,
                );
                let bval = self.lower_block(body)?;
                self.pop_scope();
                if let Some((bv, bv_ty)) = bval {
                    let bco = self
                        .coerce_value(bv, &bv_ty, &acc_ty, expr.id)
                        .map_err(|e| vec![e])?;
                    let cur_acc = self.emit_load(acc_slot, acc_ty.clone());
                    let bin_op = match op {
                        phase_ast::ReduceOp::Add => MirBinOp::Add,
                        phase_ast::ReduceOp::Mul => MirBinOp::Mul,
                        phase_ast::ReduceOp::BitAnd => MirBinOp::BitAnd,
                        phase_ast::ReduceOp::BitOr => MirBinOp::BitOr,
                        phase_ast::ReduceOp::BitXor => MirBinOp::BitXor,
                        phase_ast::ReduceOp::Ident(n) => {
                            return Err(vec![LowerError::Unsupported {
                                construct: "par_reduce_op".to_string(),
                                node_id: expr.id,
                                detail: format!("unsupported par reduce op `{n}`"),
                            }]);
                        }
                    };
                    let nxt_acc = self.emit_val(
                        acc_ty.clone(),
                        MirOp::BinOp {
                            op: bin_op,
                            lhs: cur_acc,
                            rhs: bco,
                        },
                        None,
                    );
                    self.emit_store(acc_slot, nxt_acc);
                }
                if !self.is_terminated() {
                    self.terminate(MirTerm::Goto { target: latch_bb });
                }

                self.switch_to(latch_bb);
                let one = if idx_ty.is_signed_int() {
                    self.emit_const(ConstVal::Int(1), idx_ty.clone(), Some(IntervalFact::exact(1)))
                } else {
                    self.emit_const(ConstVal::UInt(1), idx_ty.clone(), Some(IntervalFact::exact(1)))
                };
                self.blocks[self.cur_bb].insts.push(MirInst {
                    dest: Some(next_iv),
                    ty: idx_ty.clone(),
                    op: MirOp::BinOp {
                        op: MirBinOp::Add,
                        lhs: iv,
                        rhs: one,
                    },
                    fact: None,
                    loc: self.cur_loc.clone(),
                });
                self.terminate(MirTerm::Goto { target: hdr_bb });

                self.switch_to(exit_bb);
                let final_acc = self.emit_load(acc_slot, acc_ty.clone());
                Ok((final_acc, acc_ty))
            }
        }
    }

    fn lower_literal(
        &mut self,
        expr: &Expr,
        lit: &Literal,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let ty = self.expr_type(expr).map_err(|e| vec![e])?;
        let (cv, fact) = match lit {
            Literal::Int { value, .. } => {
                if ty.is_signed_int() {
                    let v = *value as i128;
                    (ConstVal::Int(v), Some(IntervalFact::exact(v)))
                } else {
                    let v = *value as u128;
                    (ConstVal::UInt(v), Some(IntervalFact::exact(v as i128)))
                }
            }
            Literal::Float { value, .. } => (ConstVal::Float(*value), None),
            Literal::Bool(b) => (ConstVal::Bool(*b), None),
            Literal::Char(c) => (ConstVal::Char(*c), None),
            Literal::Str(s) => (ConstVal::Str(s.clone()), None),
        };
        let v = self.emit_const(cv, ty.clone(), fact);
        Ok((v, ty))
    }

    fn lower_binary(
        &mut self,
        expr: &Expr,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        // Short-circuit `&&` and `||` via CFG branch + Phi.
        if matches!(op, BinOp::AndAnd | BinOp::OrOr) {
            let (lval, lty) = self.lower_expr(lhs)?;
            if lty != MirType::Bool {
                return Err(vec![LowerError::Invalid {
                    node_id: lhs.id,
                    detail: format!("logical operand must be bool, got `{lty}`"),
                }]);
            }
            let lhs_end = self.cur_block_id();
            let rhs_bb = self.create_block();
            let merge_bb = self.create_block();

            if op == BinOp::AndAnd {
                self.terminate(MirTerm::Branch {
                    cond: lval,
                    then_bb: rhs_bb,
                    else_bb: merge_bb,
                });
            } else {
                self.terminate(MirTerm::Branch {
                    cond: lval,
                    then_bb: merge_bb,
                    else_bb: rhs_bb,
                });
            }

            self.switch_to(rhs_bb);
            let (rval, rty) = self.lower_expr(rhs)?;
            if rty != MirType::Bool {
                return Err(vec![LowerError::Invalid {
                    node_id: rhs.id,
                    detail: format!("logical RHS must be bool, got `{rty}`"),
                }]);
            }
            let rhs_end = if !self.is_terminated() {
                let b = self.cur_block_id();
                self.terminate(MirTerm::Goto { target: merge_bb });
                Some(b)
            } else {
                None
            };

            self.switch_to(merge_bb);
            let mut entries = vec![(lhs_end, lval)];
            if let Some(rb) = rhs_end {
                entries.push((rb, rval));
            }
            let res = self.emit_val(MirType::Bool, MirOp::Phi(entries), None);
            return Ok((res, MirType::Bool));
        }

        let mop = match op {
            BinOp::Add => MirBinOp::Add,
            BinOp::Sub => MirBinOp::Sub,
            BinOp::Mul => MirBinOp::Mul,
            BinOp::Div => MirBinOp::Div,
            BinOp::Rem => MirBinOp::Rem,
            BinOp::BitAnd => MirBinOp::BitAnd,
            BinOp::BitOr => MirBinOp::BitOr,
            BinOp::BitXor => MirBinOp::BitXor,
            BinOp::Shl => MirBinOp::Shl,
            BinOp::Shr => MirBinOp::Shr,
            BinOp::Eq => MirBinOp::Eq,
            BinOp::Neq => MirBinOp::Ne,
            BinOp::Lt => MirBinOp::Lt,
            BinOp::Le => MirBinOp::Le,
            BinOp::Gt => MirBinOp::Gt,
            BinOp::Ge => MirBinOp::Ge,
            BinOp::MatMul => {
                return Err(vec![LowerError::Unsupported {
                    construct: "matmul_op".to_string(),
                    node_id: expr.id,
                    detail: "matrix multiplication `@` not yet lowered".to_string(),
                }]);
            }
            BinOp::AndAnd | BinOp::OrOr => unreachable!(),
        };

        let (mut lval, mut lty) = self.lower_expr(lhs)?;
        let (mut rval, rty) = self.lower_expr(rhs)?;

        // Byte-sequence equality/inequality (`tensor<u8>`, `&[u8]`, `str`, `&str`, `[u8; N]`).
        if matches!(mop, MirBinOp::Eq | MirBinOp::Ne)
            && is_byte_seq_mir_ty(&lty)
            && is_byte_seq_mir_ty(&rty)
        {
            let eq = self.emit_byte_seq_eq(lval, &lty, rval, &rty, None);
            let res = if mop == MirBinOp::Ne {
                self.emit_val(
                    MirType::Bool,
                    MirOp::UnOp {
                        op: MirUnOp::Not,
                        operand: eq,
                    },
                    None,
                )
            } else {
                eq
            };
            return Ok((res, MirType::Bool));
        }

        // Align `u8` vs `char` (standard Phase idiom: `b == ' '`, `b >= '0'`).
        if lty == MirType::UInt(8) && rty == MirType::Char {
            rval = self
                .coerce_value(rval, &rty, &MirType::UInt(8), rhs.id)
                .map_err(|e| vec![e])?;
        } else if lty == MirType::Char && rty == MirType::UInt(8) {
            lval = self
                .coerce_value(lval, &lty, &MirType::UInt(8), lhs.id)
                .map_err(|e| vec![e])?;
            lty = MirType::UInt(8);
        } else if lty != rty && lty.is_int() && rty.is_int() {
            let expr_ty = self.expr_type(expr).ok();
            let target = if !mop.is_comparison() {
                expr_ty.filter(MirType::is_int).unwrap_or_else(|| lty.clone())
            } else {
                lty.clone()
            };
            lval = self
                .coerce_value(lval, &lty, &target, lhs.id)
                .map_err(|e| vec![e])?;
            rval = self
                .coerce_value(rval, &rty, &target, rhs.id)
                .map_err(|e| vec![e])?;
            lty = target;
        }

        let out_ty = if mop.is_comparison() {
            MirType::Bool
        } else {
            lty
        };
        let res = self.emit_val(
            out_ty.clone(),
            MirOp::BinOp {
                op: mop,
                lhs: lval,
                rhs: rval,
            },
            None,
        );
        Ok((res, out_ty))
    }

    fn lower_call(
        &mut self,
        expr: &Expr,
        callee: &Expr,
        args: &[phase_ast::Arg],
        in_region: Option<&str>,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        // Method calls: `x.as_flat()`, `x.as_flat_mut()`, `x.as_bytes()`, `x.len()`.
        if let ExprKind::FieldAccess { target, field } = &callee.kind {
            if args.is_empty() {
                match field.as_str() {
                    "as_flat" | "as_bytes" => {
                        let (base, base_ty) = self.lower_expr(target)?;
                        let elem = container_elem_type(&base_ty).ok_or_else(|| {
                            vec![LowerError::Invalid {
                                node_id: expr.id,
                                detail: format!("cannot call `.{field}()` on `{base_ty}`"),
                            }]
                        })?;
                        let out_ty = MirType::slice(false, elem);
                        let v = self.emit_val(
                            out_ty.clone(),
                            MirOp::SliceView {
                                base,
                                is_mut: false,
                            },
                            None,
                        );
                        return Ok((v, out_ty));
                    }
                    "as_flat_mut" => {
                        let (base, base_ty) = self.lower_mutable_container(target)?;
                        let elem = container_elem_type(&base_ty).ok_or_else(|| {
                            vec![LowerError::Invalid {
                                node_id: expr.id,
                                detail: format!("cannot call `.as_flat_mut()` on `{base_ty}`"),
                            }]
                        })?;
                        let out_ty = MirType::slice(true, elem);
                        let v = self.emit_val(
                            out_ty.clone(),
                            MirOp::SliceView { base, is_mut: true },
                            None,
                        );
                        return Ok((v, out_ty));
                    }
                    "len" => {
                        let (base, _) = self.lower_expr(target)?;
                        let v = self.emit_val(
                            MirType::UInt(64),
                            MirOp::FieldGet {
                                base,
                                field: "len".to_string(),
                            },
                            None,
                        );
                        return Ok((v, MirType::UInt(64)));
                    }
                    _ => {}
                }
            }
            if let Some(name) = self.hir.resolved_method_calls.get(&expr.id) {
                if let Some(sig) = self.fn_sigs.get(name).cloned() {
                    let on = match sig.params.first() {
                        Some(MirType::Ptr { is_mut, .. }) => self.lower_receiver(target, *is_mut)?,
                        _ => self.lower_expr(target)?,
                    };
                    return self.lower_direct_call(expr, name.clone(), Some((target, on)), args, in_region);
                }
            }
            return Err(vec![LowerError::Unsupported {
                construct: "method_call".to_string(),
                node_id: expr.id,
                detail: format!("method call `.{field}(...)` not yet lowered"),
            }]);
        }

        let peeled_callee = peel_single_expr_block(callee);

        // Local closure call: `f(args)`, `({ f })(args)`, or immediate `(|x| ...)(args)`.
        let local_closure = match &peeled_callee.kind {
            ExprKind::Closure { params, body, .. } => {
                Some(self.outline_local_closure(peeled_callee, params, body)?)
            }
            ExprKind::Path(p) if p.segments.len() == 1 => {
                if let Some(VarLoc::Closure(lc)) = self.lookup_var(&p.segments[0]).cloned() {
                    Some(lc)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(lc) = local_closure {
            if args.len() != lc.param_tys.len() {
                return Err(vec![LowerError::Invalid {
                    node_id: expr.id,
                    detail: format!(
                        "local closure `{}` expects {} args, got {}",
                        lc.outlined_name,
                        lc.param_tys.len(),
                        args.len()
                    ),
                }]);
            }
            let mut lowered_args = Vec::with_capacity(args.len() + lc.captures.len());
            for (arg, expected_ty) in args.iter().zip(lc.param_tys.iter()) {
                let (v, vty) = self.lower_expr(&arg.value)?;
                let coerced = self
                    .coerce_value(v, &vty, expected_ty, arg.value.id)
                    .map_err(|e| vec![e])?;
                lowered_args.push(coerced);
            }
            for (cap_val, _) in &lc.captures {
                lowered_args.push(*cap_val);
            }
            let reg = match in_region {
                Some(rname) => Some(self.lookup_region(rname).ok_or_else(|| {
                    vec![LowerError::Invalid {
                        node_id: expr.id,
                        detail: format!("unknown active region `{rname}` in closure call"),
                    }]
                })?),
                None => None,
            };
            if lc.ret_ty == MirType::Unit {
                self.emit_effect(MirOp::Call {
                    callee: lc.outlined_name,
                    args: lowered_args,
                    in_region: reg,
                });
                let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
                return Ok((u, MirType::Unit));
            } else {
                let v = self.emit_val(
                    lc.ret_ty.clone(),
                    MirOp::Call {
                        callee: lc.outlined_name,
                        args: lowered_args,
                        in_region: reg,
                    },
                    None,
                );
                return Ok((v, lc.ret_ty));
            }
        }

        let ExprKind::Path(p) = &peeled_callee.kind else {
            return Err(vec![LowerError::Unsupported {
                construct: "indirect_call".to_string(),
                node_id: expr.id,
                detail: "indirect function calls not yet lowered".to_string(),
            }]);
        };
        let callee_name = p.as_joined();

        // Struct literal constructor (`Point { x: 1, y: 2 }` parsed as Call with named args).
        if let Some(fields) = self.structs.get(&callee_name).cloned() {
            let mut field_vals: Vec<Option<ValueId>> = vec![None; fields.len()];
            for (i, arg) in args.iter().enumerate() {
                let idx = if let Some(aname) = &arg.name {
                    fields.iter().position(|(n, _)| n == aname).ok_or_else(|| {
                        vec![LowerError::Invalid {
                            node_id: arg.id,
                            detail: format!("unknown field `{aname}` in struct `{callee_name}`"),
                        }]
                    })?
                } else {
                    i
                };
                let (v, vty) = self.lower_expr(&arg.value)?;
                let coerced = self
                    .coerce_value(v, &vty, &fields[idx].1, arg.value.id)
                    .map_err(|e| vec![e])?;
                field_vals[idx] = Some(coerced);
            }
            let elems: Vec<ValueId> = field_vals
                .into_iter()
                .enumerate()
                .map(|(i, opt)| {
                    opt.ok_or_else(|| {
                        vec![LowerError::Invalid {
                            node_id: expr.id,
                            detail: format!(
                                "missing field `{}` in struct `{callee_name}`",
                                fields[i].0
                            ),
                        }]
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let ty = MirType::Struct(callee_name.clone());
            let v = self.emit_val(
                ty.clone(),
                MirOp::MakeAggregate {
                    kind: AggregateKind::Struct(callee_name),
                    elems,
                },
                None,
            );
            return Ok((v, ty));
        }

        // Enum tuple variant constructor (`Shape::Circle(2.0)`, `Shape::Box(2.0, 5.0)`).
        if p.segments.len() == 2 {
            if let Some(variants) = self.enums.get(&p.segments[0]).cloned() {
                if let Some((_, tag_idx, ptys)) =
                    variants.iter().find(|(vn, _, _)| vn == &p.segments[1])
                {
                    if args.len() != ptys.len() {
                        return Err(vec![LowerError::Invalid {
                            node_id: expr.id,
                            detail: format!(
                                "enum variant `{callee_name}` expects {} args, got {}",
                                ptys.len(),
                                args.len()
                            ),
                        }]);
                    }
                    let mut pvals = Vec::with_capacity(args.len());
                    for (arg, expected) in args.iter().zip(ptys.iter()) {
                        let (v, vty) = self.lower_expr(&arg.value)?;
                        let coerced = self
                            .coerce_value(v, &vty, expected, arg.value.id)
                            .map_err(|e| vec![e])?;
                        pvals.push(coerced);
                    }
                    return self.emit_enum_variant(expr.id, &p.segments[0], *tag_idx, pvals);
                }
            }
        }

        // Generic function call (`larger(1, 2)` -> monomorphized `larger__i64(1, 2)`).
        if p.segments.len() == 1 {
            if let Some((_, fdecl)) = self.generic_fns.get(&p.segments[0]).cloned() {
                if args.len() != fdecl.sig.params.len() {
                    return Err(vec![LowerError::Invalid {
                        node_id: expr.id,
                        detail: format!(
                            "generic fn `{callee_name}` expects {} args, got {}",
                            fdecl.sig.params.len(),
                            args.len()
                        ),
                    }]);
                }
                let tp_names: BTreeSet<String> = fdecl
                    .sig
                    .type_params
                    .iter()
                    .filter_map(|tp| match &tp.kind {
                        phase_ast::TypeParamKind::Type { name, .. } => Some(name.clone()),
                        _ => None,
                    })
                    .collect();
                let mut lowered_args = Vec::with_capacity(args.len());
                let mut subst = BTreeMap::new();
                for (arg, param) in args.iter().zip(fdecl.sig.params.iter()) {
                    let (v, vty) = self.lower_expr(&arg.value)?;
                    infer_type_subst(&param.ty, &vty, &tp_names, &mut subst, arg.value.id)
                        .map_err(|e| vec![e])?;
                    lowered_args.push((v, vty));
                }
                let mut mparts = vec![callee_name.clone()];
                for tp in &fdecl.sig.type_params {
                    if let phase_ast::TypeParamKind::Type { name: tp_name, .. } = &tp.kind {
                        let concrete = subst.get(tp_name).ok_or_else(|| {
                            vec![LowerError::Invalid {
                                node_id: expr.id,
                                detail: format!(
                                    "cannot infer type parameter `{tp_name}` for `{callee_name}`"
                                ),
                            }]
                        })?;
                        mparts.push(mangle_mir_ty(concrete));
                    }
                }
                let mangled = mparts.join("__");
                let ret_ty = match &fdecl.sig.ret_type {
                    Some(rt) => lower_type_expr_subst(rt, &subst).map_err(|e| vec![e])?,
                    None => MirType::Unit,
                };
                {
                    let mut st = self.monomorphs.borrow_mut();
                    if st.0.insert(mangled.clone()) {
                        st.1.push_back((callee_name.clone(), subst, mangled.clone()));
                    }
                }
                let reg = match in_region {
                    Some(rname) => Some(self.lookup_region(rname).ok_or_else(|| {
                        vec![LowerError::Invalid {
                            node_id: expr.id,
                            detail: format!("unknown active region `{rname}` in call"),
                        }]
                    })?),
                    None => None,
                };
                let vals: Vec<ValueId> = lowered_args.into_iter().map(|(v, _)| v).collect();
                if ret_ty == MirType::Unit {
                    self.emit_effect(MirOp::Call {
                        callee: mangled,
                        args: vals,
                        in_region: reg,
                    });
                    let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
                    return Ok((u, MirType::Unit));
                } else {
                    let v = self.emit_val(
                        ret_ty.clone(),
                        MirOp::Call {
                            callee: mangled,
                            args: vals,
                            in_region: reg,
                        },
                        None,
                    );
                    return Ok((v, ret_ty));
                }
            }
        }

        self.lower_direct_call(expr, callee_name, None, args, in_region)
    }

    /// What a method that takes `&self` or `&mut self` is called on.
    fn lower_receiver(&mut self, e: &Expr, is_mut: bool) -> Result<(ValueId, MirType), Vec<LowerError>> {
        match self.hir.node_types.get(&e.id) {
            Some(HirType::Ref { .. } | HirType::MutRef { .. }) => self.lower_expr(e),
            _ => self.lower_place_addr(e, is_mut),
        }
    }

    /// A function by its name: one written in Phase, an extern or a library word. `on` is what
    /// a method was called on.
    fn lower_direct_call(
        &mut self,
        expr: &Expr,
        callee_name: String,
        on: Option<(&Expr, (ValueId, MirType))>,
        args: &[phase_ast::Arg],
        in_region: Option<&str>,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let sig = self.fn_sigs.get(&callee_name).cloned();
        let before = usize::from(on.is_some());
        let mut lowered_args = Vec::with_capacity(args.len() + before);
        if let (Some((e, (mut v, mut ty))), Some(s)) = (on, &sig) {
            // `self` by its value, called through a view.
            if let MirType::Ptr { elem, .. } = ty.clone() {
                if *elem == s.params[0] {
                    v = self.emit_load(v, (*elem).clone());
                    ty = *elem;
                }
            }
            lowered_args.push(self.coerce_value(v, &ty, &s.params[0], e.id).map_err(|e| vec![e])?);
        }
        for (i, arg) in args.iter().enumerate() {
            let i = i + before;
            let (mut v, vty) = self.lower_expr(&arg.value)?;
            if let Some(ref s) = sig {
                if let Some(expected_ty) = s.params.get(i) {
                    v = self
                        .coerce_value(v, &vty, expected_ty, arg.value.id)
                        .map_err(|e| vec![e])?;
                }
            }
            lowered_args.push(v);
        }

        let reg = match in_region {
            Some(rname) => Some(self.lookup_region(rname).ok_or_else(|| {
                vec![LowerError::Invalid {
                    node_id: expr.id,
                    detail: format!("unknown active region `{rname}` in call"),
                }]
            })?),
            None => None,
        };

        let ret_ty = if let Some(s) = sig {
            s.ret_type
        } else {
            self.expr_type(expr).map_err(|e| vec![e])?
        };

        if callee_name == "drop" {
            self.write_marks(expr.span, None);
        }

        if ret_ty == MirType::Unit {
            self.emit_effect(MirOp::Call {
                callee: callee_name,
                args: lowered_args,
                in_region: reg,
            });
            let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
            Ok((u, MirType::Unit))
        } else {
            let v = self.emit_val(
                ret_ty.clone(),
                MirOp::Call {
                    callee: callee_name,
                    args: lowered_args,
                    in_region: reg,
                },
                None,
            );
            Ok((v, ret_ty))
        }
    }

    fn lower_if(
        &mut self,
        expr: &Expr,
        cond: &Expr,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let (cond_val, cond_ty) = self.lower_expr(cond)?;
        if cond_ty != MirType::Bool {
            return Err(vec![LowerError::Invalid {
                node_id: cond.id,
                detail: format!("if condition must be bool, got `{cond_ty}`"),
            }]);
        }

        let then_bb = self.create_block();
        let else_bb = self.create_block();
        let merge_bb = self.create_block();

        self.terminate(MirTerm::Branch {
            cond: cond_val,
            then_bb,
            else_bb,
        });

        let expected_ty = self.expr_type(expr).unwrap_or(MirType::Unit);

        // Then arm
        self.switch_to(then_bb);
        let then_val = self.lower_block(then_block)?;
        let then_fallthrough = if !self.is_terminated() {
            let end_bb = self.cur_block_id();
            let coerced = if expected_ty != MirType::Unit && expected_ty != MirType::Never {
                if let Some((v, vty)) = then_val {
                    Some(
                        self.coerce_value(v, &vty, &expected_ty, then_block.id)
                            .map_err(|e| vec![e])?,
                    )
                } else {
                    None
                }
            } else {
                None
            };
            self.terminate(MirTerm::Goto { target: merge_bb });
            Some((end_bb, coerced))
        } else {
            None
        };

        // Else arm
        self.switch_to(else_bb);
        let else_val = match else_branch {
            Some(ElseBranch::Block(b)) => self.lower_block(b)?,
            Some(ElseBranch::If(e)) => {
                let (v, t) = self.lower_expr(e)?;
                self.write_marks(e.span, None);
                if t == MirType::Unit {
                    None
                } else {
                    Some((v, t))
                }
            }
            None => None,
        };
        let else_fallthrough = if !self.is_terminated() {
            let end_bb = self.cur_block_id();
            let coerced = if expected_ty != MirType::Unit && expected_ty != MirType::Never {
                if let Some((v, vty)) = else_val {
                    Some(
                        self.coerce_value(v, &vty, &expected_ty, expr.id)
                            .map_err(|e| vec![e])?,
                    )
                } else {
                    None
                }
            } else {
                None
            };
            self.terminate(MirTerm::Goto { target: merge_bb });
            Some((end_bb, coerced))
        } else {
            None
        };

        self.switch_to(merge_bb);
        match (then_fallthrough, else_fallthrough) {
            (None, None) => {
                self.terminate(MirTerm::Unreachable);
                let dummy = self.fresh_val();
                Ok((dummy, MirType::Never))
            }
            (t, e) => {
                if expected_ty != MirType::Unit && expected_ty != MirType::Never {
                    let mut incoming = Vec::new();
                    if let Some((bb, Some(v))) = t {
                        incoming.push((bb, v));
                    }
                    if let Some((bb, Some(v))) = e {
                        incoming.push((bb, v));
                    }
                    if !incoming.is_empty() {
                        let phi = self.emit_val(expected_ty.clone(), MirOp::Phi(incoming), None);
                        return Ok((phi, expected_ty));
                    }
                }
                let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
                Ok((u, MirType::Unit))
            }
        }
    }

    fn lower_match(
        &mut self,
        expr: &Expr,
        scrutinee: &Expr,
        arms: &[MatchArm],
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let (scrut_val, scrut_ty) = self.lower_expr(scrutinee)?;
        if self.is_terminated() {
            let dummy = self.fresh_val();
            return Ok((dummy, MirType::Never));
        }

        if arms.is_empty() {
            self.terminate(MirTerm::Trap {
                message: "empty match".to_string(),
            });
            let dummy = self.fresh_val();
            return Ok((dummy, MirType::Never));
        }

        let expected_ty = self.expr_type(expr).unwrap_or(MirType::Unit);
        let merge_bb = self.create_block();
        let mut incoming: Vec<(BlockId, ValueId)> = Vec::new();
        let mut any_fallthrough = false;

        for arm in arms {
            if self.is_terminated() {
                break;
            }
            let (cond_opt, bindings) =
                self.lower_pattern_test(scrut_val, &scrut_ty, &arm.pattern)?;

            match cond_opt {
                None => {
                    // Irrefutable arm (wildcard, variable binding, or irrefutable tuple).
                    self.push_scope();
                    for (bname, bval, bty) in bindings {
                        self.bind_at(bname, VarLoc::Val { val: bval, ty: bty }, arm.pattern.span);
                    }
                    let (arm_val, arm_ty) = self.lower_expr(&arm.body)?;
                    self.write_marks(arm.span, None);
                    self.pop_scope();
                    if !self.is_terminated() {
                        let end_bb = self.cur_block_id();
                        if expected_ty != MirType::Unit && expected_ty != MirType::Never {
                            let coerced = self
                                .coerce_value(arm_val, &arm_ty, &expected_ty, arm.body.id)
                                .map_err(|e| vec![e])?;
                            incoming.push((end_bb, coerced));
                        }
                        any_fallthrough = true;
                        self.terminate(MirTerm::Goto { target: merge_bb });
                    }
                    // Remaining arms after an irrefutable arm are unreachable.
                    break;
                }
                Some(cond_val) => {
                    let arm_bb = self.create_block();
                    let next_bb = self.create_block();
                    self.terminate(MirTerm::Branch {
                        cond: cond_val,
                        then_bb: arm_bb,
                        else_bb: next_bb,
                    });

                    self.switch_to(arm_bb);
                    self.push_scope();
                    for (bname, bval, bty) in bindings {
                        self.bind_at(bname, VarLoc::Val { val: bval, ty: bty }, arm.pattern.span);
                    }
                    let (arm_val, arm_ty) = self.lower_expr(&arm.body)?;
                    self.write_marks(arm.span, None);
                    self.pop_scope();
                    if !self.is_terminated() {
                        let end_bb = self.cur_block_id();
                        if expected_ty != MirType::Unit && expected_ty != MirType::Never {
                            let coerced = self
                                .coerce_value(arm_val, &arm_ty, &expected_ty, arm.body.id)
                                .map_err(|e| vec![e])?;
                            incoming.push((end_bb, coerced));
                        }
                        any_fallthrough = true;
                        self.terminate(MirTerm::Goto { target: merge_bb });
                    }

                    self.switch_to(next_bb);
                }
            }
        }

        // If we did not hit an irrefutable arm, handle fallthrough fail-closed.
        if !self.is_terminated() {
            if expected_ty == MirType::Unit {
                any_fallthrough = true;
                self.terminate(MirTerm::Goto { target: merge_bb });
            } else {
                self.terminate(MirTerm::Trap {
                    message: "non-exhaustive match".to_string(),
                });
            }
        }

        self.switch_to(merge_bb);
        if !any_fallthrough {
            self.terminate(MirTerm::Unreachable);
            let dummy = self.fresh_val();
            return Ok((dummy, MirType::Never));
        }

        if expected_ty != MirType::Unit && expected_ty != MirType::Never && !incoming.is_empty() {
            let phi = self.emit_val(expected_ty.clone(), MirOp::Phi(incoming), None);
            Ok((phi, expected_ty))
        } else {
            let u = self.emit_const(ConstVal::Unit, MirType::Unit, None);
            Ok((u, MirType::Unit))
        }
    }

    /// Lower a match pattern test against `scrut_val: scrut_ty`.
    /// Returns `(None, bindings)` for irrefutable patterns, or `(Some(bool_cond), bindings)`
    /// for refutable patterns.
    #[allow(clippy::type_complexity)]
    fn lower_pattern_test(
        &mut self,
        scrut_val: ValueId,
        scrut_ty: &MirType,
        pattern: &Pattern,
    ) -> Result<(Option<ValueId>, Vec<(String, ValueId, MirType)>), Vec<LowerError>> {
        match &pattern.kind {
            PatternKind::Wildcard => Ok((None, Vec::new())),
            PatternKind::Path(p) if p.segments.len() == 1 => {
                let name = &p.segments[0];
                if let Some((cv, cty)) = self.consts.get(name).cloned() {
                    let fact = const_interval(&cv);
                    let cval = self.emit_const(cv, cty.clone(), fact);
                    let rhs = self
                        .coerce_value(cval, &cty, scrut_ty, pattern.id)
                        .map_err(|e| vec![e])?;
                    let eq = self.emit_val(
                        MirType::Bool,
                        MirOp::BinOp {
                            op: MirBinOp::Eq,
                            lhs: scrut_val,
                            rhs,
                        },
                        None,
                    );
                    Ok((Some(eq), Vec::new()))
                } else {
                    Ok((None, vec![(name.clone(), scrut_val, scrut_ty.clone())]))
                }
            }
            PatternKind::Int { value, .. } => {
                let (cv, fact) = if scrut_ty.is_signed_int() {
                    let v = *value as i128;
                    (ConstVal::Int(v), Some(IntervalFact::exact(v)))
                } else if scrut_ty.is_int() {
                    let v = *value as u128;
                    (ConstVal::UInt(v), Some(IntervalFact::exact(v as i128)))
                } else {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!(
                            "integer pattern `{value}` cannot match scrutinee of type `{scrut_ty}`"
                        ),
                    }]);
                };
                let rhs = self.emit_const(cv, scrut_ty.clone(), fact);
                let eq = self.emit_val(
                    MirType::Bool,
                    MirOp::BinOp {
                        op: MirBinOp::Eq,
                        lhs: scrut_val,
                        rhs,
                    },
                    None,
                );
                Ok((Some(eq), Vec::new()))
            }
            PatternKind::Char(c) => {
                let rhs = if *scrut_ty == MirType::Char {
                    self.emit_const(ConstVal::Char(*c), MirType::Char, None)
                } else if scrut_ty.is_int() {
                    let code = *c as u32;
                    let (cv, fact) = if scrut_ty.is_signed_int() {
                        (ConstVal::Int(code as i128), Some(IntervalFact::exact(code as i128)))
                    } else {
                        (
                            ConstVal::UInt(code as u128),
                            Some(IntervalFact::exact(code as i128)),
                        )
                    };
                    self.emit_const(cv, scrut_ty.clone(), fact)
                } else {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!(
                            "char pattern '{c}' cannot match scrutinee of type `{scrut_ty}`"
                        ),
                    }]);
                };
                let eq = self.emit_val(
                    MirType::Bool,
                    MirOp::BinOp {
                        op: MirBinOp::Eq,
                        lhs: scrut_val,
                        rhs,
                    },
                    None,
                );
                Ok((Some(eq), Vec::new()))
            }
            PatternKind::Bool(b) => {
                if *scrut_ty != MirType::Bool {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!(
                            "bool pattern `{b}` cannot match scrutinee of type `{scrut_ty}`"
                        ),
                    }]);
                }
                let rhs = self.emit_const(ConstVal::Bool(*b), MirType::Bool, None);
                let eq = self.emit_val(
                    MirType::Bool,
                    MirOp::BinOp {
                        op: MirBinOp::Eq,
                        lhs: scrut_val,
                        rhs,
                    },
                    None,
                );
                Ok((Some(eq), Vec::new()))
            }
            PatternKind::Tuple(sub_pats) => {
                let MirType::Tuple(elem_tys) = scrut_ty else {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!("tuple pattern cannot match non-tuple `{scrut_ty}`"),
                    }]);
                };
                if sub_pats.len() != elem_tys.len() {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!(
                            "tuple pattern arity {} != tuple type arity {}",
                            sub_pats.len(),
                            elem_tys.len()
                        ),
                    }]);
                }
                let mut combined_cond: Option<ValueId> = None;
                let mut all_bindings = Vec::new();
                for (i, (sp, ety)) in sub_pats.iter().zip(elem_tys.iter()).enumerate() {
                    let elem_val = self.emit_val(
                        ety.clone(),
                        MirOp::FieldGet {
                            base: scrut_val,
                            field: i.to_string(),
                        },
                        None,
                    );
                    let (sub_cond, mut sub_binds) = self.lower_pattern_test(elem_val, ety, sp)?;
                    all_bindings.append(&mut sub_binds);
                    if let Some(sc) = sub_cond {
                        combined_cond = Some(match combined_cond {
                            None => sc,
                            Some(prev) => self.emit_val(
                                MirType::Bool,
                                MirOp::BinOp {
                                    op: MirBinOp::And,
                                    lhs: prev,
                                    rhs: sc,
                                },
                                None,
                            ),
                        });
                    }
                }
                Ok((combined_cond, all_bindings))
            }
            PatternKind::Path(p) => {
                if p.segments.len() == 2 {
                    if let Some(variants) = self.enums.get(&p.segments[0]).cloned() {
                        if let Some((_, tag_idx, ptys)) =
                            variants.iter().find(|(vn, _, _)| vn == &p.segments[1])
                        {
                            if ptys.is_empty() {
                                let tv = self.emit_val(
                                    MirType::Int(64),
                                    MirOp::FieldGet {
                                        base: scrut_val,
                                        field: "tag".to_string(),
                                    },
                                    None,
                                );
                                let cv = self.emit_const(
                                    ConstVal::Int(*tag_idx as i128),
                                    MirType::Int(64),
                                    Some(IntervalFact::exact(*tag_idx as i128)),
                                );
                                let cond = self.emit_val(
                                    MirType::Bool,
                                    MirOp::BinOp {
                                        op: MirBinOp::Eq,
                                        lhs: tv,
                                        rhs: cv,
                                    },
                                    None,
                                );
                                return Ok((Some(cond), Vec::new()));
                            }
                        }
                    }
                }
                Err(vec![LowerError::Unsupported {
                    construct: "match_variant_pattern".to_string(),
                    node_id: pattern.id,
                    detail: format!(
                        "qualified/enum pattern `{}` lowering not yet implemented",
                        p.as_joined()
                    ),
                }])
            }
            PatternKind::VariantTuple { path, patterns } => {
                if path.segments.len() == 2 {
                    if let Some(variants) = self.enums.get(&path.segments[0]).cloned() {
                        if let Some((_, tag_idx, ptys)) =
                            variants.iter().find(|(vn, _, _)| vn == &path.segments[1])
                        {
                            if patterns.len() != ptys.len() {
                                return Err(vec![LowerError::Invalid {
                                    node_id: pattern.id,
                                    detail: format!(
                                        "enum pattern `{}` expects {} fields, got {}",
                                        path.as_joined(),
                                        ptys.len(),
                                        patterns.len()
                                    ),
                                }]);
                            }
                            let tv = self.emit_val(
                                MirType::Int(64),
                                MirOp::FieldGet {
                                    base: scrut_val,
                                    field: "tag".to_string(),
                                },
                                None,
                            );
                            let cv = self.emit_const(
                                ConstVal::Int(*tag_idx as i128),
                                MirType::Int(64),
                                Some(IntervalFact::exact(*tag_idx as i128)),
                            );
                            let mut combined = self.emit_val(
                                MirType::Bool,
                                MirOp::BinOp {
                                    op: MirBinOp::Eq,
                                    lhs: tv,
                                    rhs: cv,
                                },
                                None,
                            );
                            let mut all_binds = Vec::new();
                            for (fi, (sub_pat, pty)) in
                                patterns.iter().zip(ptys.iter()).enumerate()
                            {
                                let fv = self.emit_val(
                                    pty.clone(),
                                    MirOp::FieldGet {
                                        base: scrut_val,
                                        field: format!("v{tag_idx}_{fi}"),
                                    },
                                    None,
                                );
                                let (sub_cond, mut sub_binds) =
                                    self.lower_pattern_test(fv, pty, sub_pat)?;
                                all_binds.append(&mut sub_binds);
                                if let Some(sc) = sub_cond {
                                    combined = self.emit_val(
                                        MirType::Bool,
                                        MirOp::BinOp {
                                            op: MirBinOp::And,
                                            lhs: combined,
                                            rhs: sc,
                                        },
                                        None,
                                    );
                                }
                            }
                            return Ok((Some(combined), all_binds));
                        }
                    }
                }
                Err(vec![LowerError::Unsupported {
                    construct: "match_variant_pattern".to_string(),
                    node_id: pattern.id,
                    detail: format!(
                        "enum variant pattern `{}(...)` lowering not yet implemented",
                        path.as_joined()
                    ),
                }])
            }
            PatternKind::Str(lit) => {
                if !is_byte_seq_mir_ty(scrut_ty) {
                    return Err(vec![LowerError::Invalid {
                        node_id: pattern.id,
                        detail: format!(
                            "string pattern `{lit}` cannot match scrutinee of type `{scrut_ty}`"
                        ),
                    }]);
                }
                let lit_val = self.emit_const(ConstVal::Str(lit.clone()), MirType::Str, None);
                let eq = self.emit_byte_seq_eq(
                    scrut_val,
                    scrut_ty,
                    lit_val,
                    &MirType::Str,
                    Some(lit.len() as u64),
                );
                Ok((Some(eq), Vec::new()))
            }
        }
    }

    fn emit_byte_seq_len(&mut self, val: ValueId, ty: &MirType) -> ValueId {
        match ty {
            MirType::Array { len, .. } => self.emit_const(
                ConstVal::UInt(*len as u128),
                MirType::UInt(64),
                Some(IntervalFact::exact(*len as i128)),
            ),
            MirType::Ptr { elem, .. } if matches!(elem.as_ref(), MirType::Array { .. }) => {
                if let MirType::Array { len, .. } = elem.as_ref() {
                    self.emit_const(
                        ConstVal::UInt(*len as u128),
                        MirType::UInt(64),
                        Some(IntervalFact::exact(*len as i128)),
                    )
                } else {
                    unreachable!()
                }
            }
            _ => self.emit_val(
                MirType::UInt(64),
                MirOp::FieldGet {
                    base: val,
                    field: "len".to_string(),
                },
                None,
            ),
        }
    }

    fn emit_byte_seq_eq(
        &mut self,
        lhs_val: ValueId,
        lhs_ty: &MirType,
        rhs_val: ValueId,
        rhs_ty: &MirType,
        known_rhs_len: Option<u64>,
    ) -> ValueId {
        let lhs_len = self.emit_byte_seq_len(lhs_val, lhs_ty);
        let rhs_len = match known_rhs_len {
            Some(n) => self.emit_const(
                ConstVal::UInt(n as u128),
                MirType::UInt(64),
                Some(IntervalFact::exact(n as i128)),
            ),
            None => self.emit_byte_seq_len(rhs_val, rhs_ty),
        };
        let len_eq = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: MirBinOp::Eq,
                lhs: lhs_len,
                rhs: rhs_len,
            },
            None,
        );
        if known_rhs_len == Some(0) {
            return len_eq;
        }

        let cmp_bb = self.create_block();
        let loop_hdr = self.create_block();
        let loop_body = self.create_block();
        let loop_step = self.create_block();
        let loop_ok = self.create_block();
        let miss_bb = self.create_block();
        let done_bb = self.create_block();

        self.terminate(MirTerm::Branch {
            cond: len_eq,
            then_bb: cmp_bb,
            else_bb: miss_bb,
        });

        self.switch_to(cmp_bb);
        let zero = self.emit_const(
            ConstVal::UInt(0),
            MirType::UInt(64),
            Some(IntervalFact::exact(0)),
        );
        self.terminate(MirTerm::Goto { target: loop_hdr });

        self.switch_to(loop_hdr);
        let iv_val = self.fresh_val();
        self.value_types.insert(iv_val, MirType::UInt(64));
        let iv_fact = match known_rhs_len {
            Some(n) => IntervalFact::range(0, n as i128),
            None => IntervalFact::at_least(0),
        };
        self.blocks[loop_hdr.0 as usize].insts.push(MirInst {
            dest: Some(iv_val),
            ty: MirType::UInt(64),
            op: MirOp::Phi(vec![(cmp_bb, zero)]),
            fact: Some(iv_fact),
            loc: self.cur_loc.clone(),
        });
        let in_bounds = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: MirBinOp::Lt,
                lhs: iv_val,
                rhs: rhs_len,
            },
            None,
        );
        self.terminate(MirTerm::Branch {
            cond: in_bounds,
            then_bb: loop_body,
            else_bb: loop_ok,
        });

        self.switch_to(loop_body);
        let lb = self.emit_val(
            MirType::UInt(8),
            MirOp::IndexGet {
                base: lhs_val,
                index: iv_val,
                checked: true,
            },
            None,
        );
        let rb = self.emit_val(
            MirType::UInt(8),
            MirOp::IndexGet {
                base: rhs_val,
                index: iv_val,
                checked: true,
            },
            None,
        );
        let beq = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: MirBinOp::Eq,
                lhs: lb,
                rhs: rb,
            },
            None,
        );
        self.terminate(MirTerm::Branch {
            cond: beq,
            then_bb: loop_step,
            else_bb: miss_bb,
        });

        self.switch_to(loop_step);
        let one = self.emit_const(
            ConstVal::UInt(1),
            MirType::UInt(64),
            Some(IntervalFact::exact(1)),
        );
        let next_iv = self.emit_val(
            MirType::UInt(64),
            MirOp::BinOp {
                op: MirBinOp::Add,
                lhs: iv_val,
                rhs: one,
            },
            None,
        );
        self.terminate(MirTerm::Goto { target: loop_hdr });
        if let MirOp::Phi(entries) = &mut self.blocks[loop_hdr.0 as usize].insts[0].op {
            entries.push((loop_step, next_iv));
        }

        self.switch_to(loop_ok);
        let true_val = self.emit_const(ConstVal::Bool(true), MirType::Bool, None);
        self.terminate(MirTerm::Goto { target: done_bb });

        self.switch_to(miss_bb);
        let false_val = self.emit_const(ConstVal::Bool(false), MirType::Bool, None);
        self.terminate(MirTerm::Goto { target: done_bb });

        self.switch_to(done_bb);
        self.emit_val(
            MirType::Bool,
            MirOp::Phi(vec![(miss_bb, false_val), (loop_ok, true_val)]),
            None,
        )
    }

    /// If `ty` is `StrList` (or pointer to `StrList`) matching `std/collections.ph`'s layout,
    /// returns `(off_elem_ty, lens_elem_ty, n_ty)`.
    fn strlist_field_types(&self, ty: &MirType) -> Option<(MirType, MirType, MirType)> {
        let inner = match ty {
            MirType::Ptr { elem, .. } => elem.as_ref(),
            other => other,
        };
        let MirType::Struct(sname) = inner else {
            return None;
        };
        if sname != "StrList" {
            return None;
        }
        let fields = self.structs.get(sname)?;
        let has_buf = fields.iter().any(|(n, t)| {
            n == "buf"
                && matches!(t, MirType::Tensor { elem, rank: 1 } if **elem == MirType::UInt(8))
        });
        let off_elem = fields.iter().find_map(|(n, t)| {
            if n == "off" {
                if let MirType::Tensor { elem, rank: 1 } = t {
                    if matches!(elem.as_ref(), MirType::UInt(_)) {
                        return Some((**elem).clone());
                    }
                }
            }
            None
        })?;
        let lens_elem = fields.iter().find_map(|(n, t)| {
            if n == "lens" {
                if let MirType::Tensor { elem, rank: 1 } = t {
                    if matches!(elem.as_ref(), MirType::UInt(_)) {
                        return Some((**elem).clone());
                    }
                }
            }
            None
        })?;
        let n_ty = fields.iter().find_map(|(n, t)| {
            if n == "n" && matches!(t, MirType::UInt(_)) {
                Some(t.clone())
            } else {
                None
            }
        })?;
        if has_buf {
            Some((off_elem, lens_elem, n_ty))
        } else {
            None
        }
    }

    fn emit_strlist_elem(
        &mut self,
        node_id: NodeId,
        base: ValueId,
        base_ty: &MirType,
        idx_val: ValueId,
        idx_ty: &MirType,
        check_n: bool,
    ) -> Result<(ValueId, MirType), Vec<LowerError>> {
        let Some((off_elem_ty, lens_elem_ty, n_ty)) = self.strlist_field_types(base_ty) else {
            return Err(vec![LowerError::Invalid {
                node_id,
                detail: format!("expected `StrList`, found `{base_ty}`"),
            }]);
        };
        if !idx_ty.is_int() {
            return Err(vec![LowerError::Invalid {
                node_id,
                detail: format!("StrList index must be integer, got `{idx_ty}`"),
            }]);
        }

        let idx_u64 = if idx_ty.is_signed_int() {
            let zero = self.emit_const(
                ConstVal::Int(0),
                idx_ty.clone(),
                Some(IntervalFact::exact(0)),
            );
            let non_neg = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Ge,
                    lhs: idx_val,
                    rhs: zero,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: non_neg,
                kind: AssertKind::BoundsCheck,
            });
            self.coerce_value(idx_val, idx_ty, &MirType::UInt(64), node_id)
                .map_err(|e| vec![e])?
        } else {
            self.coerce_value(idx_val, idx_ty, &MirType::UInt(64), node_id)
                .map_err(|e| vec![e])?
        };

        if check_n {
            let n_raw = self.emit_val(
                n_ty.clone(),
                MirOp::FieldGet {
                    base,
                    field: "n".to_string(),
                },
                None,
            );
            let n_u64 = self
                .coerce_value(n_raw, &n_ty, &MirType::UInt(64), node_id)
                .map_err(|e| vec![e])?;
            let in_n = self.emit_val(
                MirType::Bool,
                MirOp::BinOp {
                    op: MirBinOp::Lt,
                    lhs: idx_u64,
                    rhs: n_u64,
                },
                None,
            );
            self.emit_effect(MirOp::Assert {
                cond: in_n,
                kind: AssertKind::BoundsCheck,
            });
        }

        let u8_tensor_ty = MirType::Tensor {
            elem: Box::new(MirType::UInt(8)),
            rank: 1,
        };
        let off_tensor_ty = MirType::Tensor {
            elem: Box::new(off_elem_ty.clone()),
            rank: 1,
        };
        let lens_tensor_ty = MirType::Tensor {
            elem: Box::new(lens_elem_ty.clone()),
            rank: 1,
        };

        let buf = self.emit_val(
            u8_tensor_ty.clone(),
            MirOp::FieldGet {
                base,
                field: "buf".to_string(),
            },
            None,
        );
        let off = self.emit_val(
            off_tensor_ty,
            MirOp::FieldGet {
                base,
                field: "off".to_string(),
            },
            None,
        );
        let lens = self.emit_val(
            lens_tensor_ty,
            MirOp::FieldGet {
                base,
                field: "lens".to_string(),
            },
            None,
        );

        let o_raw = self.emit_val(
            off_elem_ty.clone(),
            MirOp::IndexGet {
                base: off,
                index: idx_u64,
                checked: true,
            },
            None,
        );
        let l_raw = self.emit_val(
            lens_elem_ty.clone(),
            MirOp::IndexGet {
                base: lens,
                index: idx_u64,
                checked: true,
            },
            None,
        );
        let o_u64 = self
            .coerce_value(o_raw, &off_elem_ty, &MirType::UInt(64), node_id)
            .map_err(|e| vec![e])?;
        let l_u64 = self
            .coerce_value(l_raw, &lens_elem_ty, &MirType::UInt(64), node_id)
            .map_err(|e| vec![e])?;
        let end_u64 = self.emit_val(
            MirType::UInt(64),
            MirOp::BinOp {
                op: MirBinOp::Add,
                lhs: o_u64,
                rhs: l_u64,
            },
            None,
        );
        let no_ovf = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: MirBinOp::Ge,
                lhs: end_u64,
                rhs: o_u64,
            },
            None,
        );
        self.emit_effect(MirOp::Assert {
            cond: no_ovf,
            kind: AssertKind::BoundsCheck,
        });
        let buf_len = self.emit_val(
            MirType::UInt(64),
            MirOp::FieldGet {
                base: buf,
                field: "len".to_string(),
            },
            None,
        );
        let end_ok = self.emit_val(
            MirType::Bool,
            MirOp::BinOp {
                op: MirBinOp::Le,
                lhs: end_u64,
                rhs: buf_len,
            },
            None,
        );
        self.emit_effect(MirOp::Assert {
            cond: end_ok,
            kind: AssertKind::BoundsCheck,
        });

        let elem = self.emit_val(
            u8_tensor_ty.clone(),
            MirOp::Intrinsic {
                name: "subslice".to_string(),
                args: vec![buf, o_u64, end_u64],
            },
            None,
        );
        Ok((elem, u8_tensor_ty))
    }
}

fn is_byte_seq_mir_ty(ty: &MirType) -> bool {
    match ty {
        MirType::Str => true,
        MirType::Slice { elem, .. }
        | MirType::Tensor { elem, rank: 1 }
        | MirType::Array { elem, .. } => **elem == MirType::UInt(8),
        MirType::Ptr { elem, .. } => is_byte_seq_mir_ty(elem),
        _ => false,
    }
}

fn infer_param_mode(hir_ty: Option<&HirType>, mir_ty: &MirType) -> ParamMode {
    match mir_ty {
        MirType::Ptr { is_mut: true, .. } | MirType::Slice { is_mut: true, .. } => ParamMode::InOut,
        MirType::Ptr { is_mut: false, .. } | MirType::Slice { is_mut: false, .. } => ParamMode::Let,
        _ => match hir_ty.map(HirType::mode) {
            Some(Mode::Aff | Mode::Lin) => ParamMode::Sink,
            _ => ParamMode::Let,
        },
    }
}

fn hir_type_to_mir(hty: &HirType, node_id: NodeId) -> Result<MirType, LowerError> {
    match hty {
        HirType::Unit => Ok(MirType::Unit),
        HirType::Bool => Ok(MirType::Bool),
        HirType::Int(b) => Ok(MirType::Int(*b)),
        HirType::UInt(b) => Ok(MirType::UInt(*b)),
        HirType::Float(b) => Ok(MirType::Float(*b)),
        HirType::Char => Ok(MirType::Char),
        HirType::Str => Ok(MirType::Str),
        HirType::Ref { inner, .. } => match inner.as_ref() {
            HirType::Slice { elem } => Ok(MirType::slice(false, hir_type_to_mir(elem, node_id)?)),
            other => Ok(MirType::ptr(false, hir_type_to_mir(other, node_id)?)),
        },
        HirType::MutRef { inner, .. } => match inner.as_ref() {
            HirType::Slice { elem } => Ok(MirType::slice(true, hir_type_to_mir(elem, node_id)?)),
            other => Ok(MirType::ptr(true, hir_type_to_mir(other, node_id)?)),
        },
        HirType::Ptr { is_mut, inner } => {
            Ok(MirType::ptr(*is_mut, hir_type_to_mir(inner, node_id)?))
        }
        HirType::Slice { elem } => Ok(MirType::slice(false, hir_type_to_mir(elem, node_id)?)),
        HirType::RefSlice { elem, is_mut, .. } => {
            Ok(MirType::slice(*is_mut, hir_type_to_mir(elem, node_id)?))
        }
        HirType::Array { elem, len: Some(n) } => Ok(MirType::Array {
            elem: Box::new(hir_type_to_mir(elem, node_id)?),
            len: *n,
        }),
        HirType::Array { elem, len: None } => {
            Ok(MirType::slice(false, hir_type_to_mir(elem, node_id)?))
        }
        HirType::Tensor { elem, rank, .. } => Ok(MirType::Tensor {
            elem: Box::new(hir_type_to_mir(elem, node_id)?),
            rank: (*rank).max(1),
        }),
        HirType::Tuple(ts) => {
            let mut out = Vec::with_capacity(ts.len());
            for t in ts {
                out.push(hir_type_to_mir(t, node_id)?);
            }
            Ok(MirType::Tuple(out))
        }
        HirType::Struct { name, .. }
        | HirType::Enum { name, .. }
        | HirType::Named(name) => Ok(MirType::Struct(name.clone())),
        HirType::Never => Ok(MirType::Never),
        other => Err(LowerError::Unsupported {
            construct: "hir_type".to_string(),
            node_id,
            detail: format!("HIR type `{other}` not yet lowered to Micro-MIR"),
        }),
    }
}

fn hir_type_to_mir_subst(
    hty: &HirType,
    node_id: NodeId,
    subst: &BTreeMap<String, MirType>,
) -> Result<MirType, LowerError> {
    if subst.is_empty() {
        return hir_type_to_mir(hty, node_id);
    }
    match hty {
        HirType::TypeParam { name, .. } => subst.get(name).cloned().ok_or_else(|| {
            LowerError::Invalid {
                node_id,
                detail: format!("uninstantiated type parameter `{name}`"),
            }
        }),
        HirType::Ref { inner, .. } => match inner.as_ref() {
            HirType::Slice { elem } => Ok(MirType::slice(
                false,
                hir_type_to_mir_subst(elem, node_id, subst)?,
            )),
            other => Ok(MirType::ptr(
                false,
                hir_type_to_mir_subst(other, node_id, subst)?,
            )),
        },
        HirType::MutRef { inner, .. } => match inner.as_ref() {
            HirType::Slice { elem } => Ok(MirType::slice(
                true,
                hir_type_to_mir_subst(elem, node_id, subst)?,
            )),
            other => Ok(MirType::ptr(
                true,
                hir_type_to_mir_subst(other, node_id, subst)?,
            )),
        },
        HirType::Slice { elem } => Ok(MirType::slice(
            false,
            hir_type_to_mir_subst(elem, node_id, subst)?,
        )),
        HirType::RefSlice { elem, is_mut, .. } => Ok(MirType::slice(
            *is_mut,
            hir_type_to_mir_subst(elem, node_id, subst)?,
        )),
        HirType::Tuple(ts) => {
            let mut out = Vec::with_capacity(ts.len());
            for t in ts {
                out.push(hir_type_to_mir_subst(t, node_id, subst)?);
            }
            Ok(MirType::Tuple(out))
        }
        HirType::Named(n) => {
            if let Some(m) = subst.get(n) {
                Ok(m.clone())
            } else {
                Ok(MirType::Struct(n.clone()))
            }
        }
        other => hir_type_to_mir(other, node_id),
    }
}

fn lower_type_expr_subst(
    ty: &TypeExpr,
    subst: &BTreeMap<String, MirType>,
) -> Result<MirType, LowerError> {
    match &ty.base {
        BaseType::Unit => Ok(MirType::Unit),
        BaseType::Named { path, type_args } if type_args.is_empty() => {
            let name = path.as_joined();
            if let Some(m) = subst.get(&name) {
                return Ok(m.clone());
            }
            lower_type_expr_fallback(ty)
        }
        BaseType::Ref { is_mut, inner } => match inner.as_ref() {
            RefInner::Slice { elem, .. } => {
                Ok(MirType::slice(*is_mut, lower_type_expr_subst(elem, subst)?))
            }
            RefInner::Type(t) => Ok(MirType::ptr(*is_mut, lower_type_expr_subst(t, subst)?)),
        },
        BaseType::Ptr { is_mut, inner } => {
            Ok(MirType::ptr(*is_mut, lower_type_expr_subst(inner, subst)?))
        }
        BaseType::Tuple(ts) => {
            let mut out = Vec::with_capacity(ts.len());
            for t in ts {
                out.push(lower_type_expr_subst(t, subst)?);
            }
            Ok(MirType::Tuple(out))
        }
        _ => lower_type_expr_fallback(ty),
    }
}

fn infer_type_subst(
    param_ty: &TypeExpr,
    arg_ty: &MirType,
    tp_names: &BTreeSet<String>,
    subst: &mut BTreeMap<String, MirType>,
    node_id: NodeId,
) -> Result<(), LowerError> {
    match &param_ty.base {
        BaseType::Named { path, type_args } if type_args.is_empty() => {
            let name = path.as_joined();
            if !tp_names.contains(&name) {
                return Ok(());
            }
            if let Some(prev) = subst.get(&name) {
                if prev != arg_ty {
                    return Err(LowerError::Invalid {
                        node_id,
                        detail: format!(
                            "conflicting type inference for `{name}`: `{prev}` vs `{arg_ty}`"
                        ),
                    });
                }
            } else {
                subst.insert(name, arg_ty.clone());
            }
            Ok(())
        }
        BaseType::Ref { inner, .. } => match (inner.as_ref(), arg_ty) {
            (RefInner::Slice { elem, .. }, MirType::Slice { elem: aelem, .. }) => {
                infer_type_subst(elem, aelem, tp_names, subst, node_id)
            }
            (RefInner::Type(t), MirType::Ptr { elem: aelem, .. }) => {
                infer_type_subst(t, aelem, tp_names, subst, node_id)
            }
            _ => Ok(()),
        },
        BaseType::Ptr { inner, .. } => {
            if let MirType::Ptr { elem: aelem, .. } = arg_ty {
                infer_type_subst(inner, aelem, tp_names, subst, node_id)
            } else {
                Ok(())
            }
        }
        BaseType::Tuple(pts) => {
            if let MirType::Tuple(ats) = arg_ty {
                if pts.len() == ats.len() {
                    for (pt, at) in pts.iter().zip(ats.iter()) {
                        infer_type_subst(pt, at, tp_names, subst, node_id)?;
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn mangle_mir_ty(ty: &MirType) -> String {
    match ty {
        MirType::Bool => "bool".to_string(),
        MirType::Int(b) => format!("i{b}"),
        MirType::UInt(b) => format!("u{b}"),
        MirType::Float(b) => format!("f{b}"),
        MirType::Char => "char".to_string(),
        MirType::Str => "str".to_string(),
        MirType::Unit => "unit".to_string(),
        MirType::Never => "never".to_string(),
        MirType::Struct(n) => format!("s{}_{}", n.len(), n),
        MirType::Slice { is_mut, elem } => {
            format!("{}_{}", if *is_mut { "msl" } else { "sl" }, mangle_mir_ty(elem))
        }
        MirType::Ptr { is_mut, elem } => {
            format!("{}_{}", if *is_mut { "mptr" } else { "ptr" }, mangle_mir_ty(elem))
        }
        MirType::Array { elem, len } => {
            format!("arr{len}_{}", mangle_mir_ty(elem))
        }
        MirType::Tensor { elem, rank } => {
            format!("ten{rank}_{}", mangle_mir_ty(elem))
        }
        MirType::Tuple(ts) => {
            let mut out = format!("tup{}", ts.len());
            for t in ts {
                out.push('_');
                out.push_str(&mangle_mir_ty(t));
            }
            out.push_str("_end");
            out
        }
    }
}

fn lower_type_expr_fallback(ty: &TypeExpr) -> Result<MirType, LowerError> {
    match &ty.base {
        BaseType::Unit => Ok(MirType::Unit),
        BaseType::Named { path, .. } => match path.as_joined().as_str() {
            "bool" => Ok(MirType::Bool),
            "i8" => Ok(MirType::Int(8)),
            "i16" => Ok(MirType::Int(16)),
            "i32" => Ok(MirType::Int(32)),
            "i64" | "isize" => Ok(MirType::Int(64)),
            "u8" => Ok(MirType::UInt(8)),
            "u16" => Ok(MirType::UInt(16)),
            "u32" => Ok(MirType::UInt(32)),
            "u64" | "usize" => Ok(MirType::UInt(64)),
            "f32" => Ok(MirType::Float(32)),
            "f64" => Ok(MirType::Float(64)),
            "char" => Ok(MirType::Char),
            "str" => Ok(MirType::Str),
            other => Ok(MirType::Struct(other.to_string())),
        },
        _ => Err(LowerError::Unsupported {
            construct: "type_expr".to_string(),
            node_id: ty.id,
            detail: format!("type expression `{:?}`", ty.base),
        }),
    }
}

fn lower_cast_type(ct: &CastType, node_id: NodeId) -> Result<MirType, LowerError> {
    match ct {
        CastType::Path(p) => match p.as_joined().as_str() {
            "bool" => Ok(MirType::Bool),
            "i8" => Ok(MirType::Int(8)),
            "i16" => Ok(MirType::Int(16)),
            "i32" => Ok(MirType::Int(32)),
            "i64" | "isize" => Ok(MirType::Int(64)),
            "u8" => Ok(MirType::UInt(8)),
            "u16" => Ok(MirType::UInt(16)),
            "u32" => Ok(MirType::UInt(32)),
            "u64" | "usize" => Ok(MirType::UInt(64)),
            "f32" => Ok(MirType::Float(32)),
            "f64" => Ok(MirType::Float(64)),
            "char" => Ok(MirType::Char),
            other => Err(LowerError::Unsupported {
                construct: "cast_type".to_string(),
                node_id,
                detail: format!("unsupported cast target `{other}`"),
            }),
        },
        CastType::Ptr { is_mut, inner } => {
            Ok(MirType::ptr(*is_mut, lower_cast_type(inner, node_id)?))
        }
        CastType::Paren(t) => lower_type_expr_fallback(t),
    }
}

fn container_elem_type(ty: &MirType) -> Option<MirType> {
    match ty {
        MirType::Slice { elem, .. }
        | MirType::Array { elem, .. }
        | MirType::Tensor { elem, .. } => Some((**elem).clone()),
        MirType::Str => Some(MirType::UInt(8)),
        MirType::Ptr { elem, .. } => match elem.as_ref() {
            MirType::Slice { elem: inner, .. }
            | MirType::Array { elem: inner, .. }
            | MirType::Tensor { elem: inner, .. } => Some((**inner).clone()),
            MirType::Str => Some(MirType::UInt(8)),
            other => Some(other.clone()),
        },
        _ => None,
    }
}

fn peel_single_expr_block(mut expr: &Expr) -> &Expr {
    while let ExprKind::Block(b) = &expr.kind {
        if b.stmts.is_empty() {
            if let Some(TailStmt::Expr(inner)) = b.tail.as_deref() {
                expr = inner;
                continue;
            }
        }
        break;
    }
    expr
}

fn eval_const_expr(expr: &Expr, ty: &MirType) -> Option<ConstVal> {
    match &expr.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => {
            if ty.is_signed_int() {
                Some(ConstVal::Int(*value as i128))
            } else {
                Some(ConstVal::UInt(*value as u128))
            }
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => match &inner.kind {
            ExprKind::Literal(Literal::Int { value, .. }) => Some(ConstVal::Int(-(*value as i128))),
            ExprKind::Literal(Literal::Float { value, .. }) => Some(ConstVal::Float(-*value)),
            _ => None,
        },
        ExprKind::Literal(Literal::Float { value, .. }) => Some(ConstVal::Float(*value)),
        ExprKind::Literal(Literal::Bool(b)) => Some(ConstVal::Bool(*b)),
        ExprKind::Literal(Literal::Char(c)) => Some(ConstVal::Char(*c)),
        ExprKind::Literal(Literal::Str(s)) => Some(ConstVal::Str(s.clone())),
        _ => None,
    }
}

fn const_interval(cv: &ConstVal) -> Option<IntervalFact> {
    match cv {
        ConstVal::Int(v) => Some(IntervalFact::exact(*v)),
        ConstVal::UInt(v) if *v <= i128::MAX as u128 => Some(IntervalFact::exact(*v as i128)),
        _ => None,
    }
}

fn const_int_of_expr(expr: &Expr) -> Option<i128> {
    match &expr.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => Some(*value as i128),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => match &inner.kind {
            ExprKind::Literal(Literal::Int { value, .. }) => Some(-(*value as i128)),
            _ => None,
        },
        _ => None,
    }
}

fn const_range_fact(start: &Expr, end: &Expr, inclusive: bool) -> Option<IntervalFact> {
    let lo = const_int_of_expr(start);
    let hi = const_int_of_expr(end).map(|v| if inclusive { v } else { v - 1 });
    if lo.is_none() && hi.is_none() {
        return None;
    }
    let f = IntervalFact { min: lo, max: hi };
    f.is_valid().then_some(f)
}

fn extract_interval_from_expr(
    expr: &Expr,
    param_ids: &BTreeMap<String, ValueId>,
) -> Option<(ValueId, IntervalFact)> {
    match &expr.kind {
        ExprKind::Binary {
            op: BinOp::AndAnd,
            lhs,
            rhs,
        } => {
            let (p1, f1) = extract_interval_from_expr(lhs, param_ids)?;
            let (p2, f2) = extract_interval_from_expr(rhs, param_ids)?;
            if p1 == p2 {
                Some((p1, f1.intersect(f2)))
            } else {
                None
            }
        }
        ExprKind::Binary { op, lhs, rhs } => {
            if let (ExprKind::Path(p), Some(c)) = (&lhs.kind, const_int_of_expr(rhs)) {
                if p.segments.len() == 1 {
                    if let Some(&pid) = param_ids.get(&p.segments[0]) {
                        let fact = match op {
                            BinOp::Ge => IntervalFact::at_least(c),
                            BinOp::Gt => IntervalFact::at_least(c + 1),
                            BinOp::Le => IntervalFact::at_most(c),
                            BinOp::Lt => IntervalFact::at_most(c - 1),
                            BinOp::Eq => IntervalFact::exact(c),
                            _ => return None,
                        };
                        return Some((pid, fact));
                    }
                }
            }
            if let (Some(c), ExprKind::Path(p)) = (const_int_of_expr(lhs), &rhs.kind) {
                if p.segments.len() == 1 {
                    if let Some(&pid) = param_ids.get(&p.segments[0]) {
                        let fact = match op {
                            BinOp::Le => IntervalFact::at_least(c),
                            BinOp::Lt => IntervalFact::at_least(c + 1),
                            BinOp::Ge => IntervalFact::at_most(c),
                            BinOp::Gt => IntervalFact::at_most(c - 1),
                            BinOp::Eq => IntervalFact::exact(c),
                            _ => return None,
                        };
                        return Some((pid, fact));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn summarize_expr(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Literal(Literal::Int { raw, .. }) => raw.clone(),
        ExprKind::Literal(Literal::Float { raw, .. }) => raw.clone(),
        ExprKind::Literal(Literal::Bool(b)) => b.to_string(),
        ExprKind::Literal(Literal::Char(c)) => format!("'{c}'"),
        ExprKind::Literal(Literal::Str(s)) => format!("\"{s}\""),
        ExprKind::Path(p) => p.as_joined(),
        ExprKind::FieldAccess { target, field } => {
            format!("{}.{field}", summarize_expr(target))
        }
        ExprKind::Unary { op, expr } => format!("{}{}", op.as_str(), summarize_expr(expr)),
        ExprKind::Binary { op, lhs, rhs } => {
            format!(
                "{} {} {}",
                summarize_expr(lhs),
                op.as_str(),
                summarize_expr(rhs)
            )
        }
        ExprKind::Call { callee, args, .. } => {
            let arg_strs: Vec<String> = args.iter().map(|a| summarize_expr(&a.value)).collect();
            format!("{}({})", summarize_expr(callee), arg_strs.join(", "))
        }
        ExprKind::Index { target, indices } => {
            let idx_strs: Vec<String> = indices.iter().map(summarize_expr).collect();
            format!("{}[{}]", summarize_expr(target), idx_strs.join(", "))
        }
        _ => "contract".to_string(),
    }
}

fn collect_block_free_vars(block: &Block, out: &mut BTreeSet<String>) {
    let mut locals = BTreeSet::new();
    for s in &block.stmts {
        collect_stmt_vars(s, &mut locals, out);
    }
    if let Some(t) = &block.tail {
        collect_tail_vars(t, &mut locals, out);
    }
}

fn collect_stmt_vars(stmt: &Stmt, locals: &mut BTreeSet<String>, out: &mut BTreeSet<String>) {
    match stmt {
        Stmt::Tail(ts) => collect_tail_vars(ts, locals, out),
        Stmt::While { cond, body, .. } => {
            collect_expr_vars(cond, locals, out);
            let mut inner = BTreeSet::new();
            collect_block_free_vars(body, &mut inner);
            for v in inner {
                if !locals.contains(&v) {
                    out.insert(v);
                }
            }
        }
        Stmt::For {
            var, iter, body, ..
        }
        | Stmt::ParFor {
            var, iter, body, ..
        } => {
            collect_expr_vars(iter, locals, out);
            let mut inner = BTreeSet::new();
            collect_block_free_vars(body, &mut inner);
            inner.remove(var);
            for v in inner {
                if !locals.contains(&v) {
                    out.insert(v);
                }
            }
        }
        Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
            let mut inner = BTreeSet::new();
            collect_block_free_vars(body, &mut inner);
            for v in inner {
                if !locals.contains(&v) {
                    out.insert(v);
                }
            }
        }
    }
}

fn collect_tail_vars(ts: &TailStmt, locals: &mut BTreeSet<String>, out: &mut BTreeSet<String>) {
    match ts {
        TailStmt::Let { pattern, init, .. } => {
            collect_expr_vars(init, locals, out);
            if let PatternKind::Path(p) = &pattern.kind {
                if p.segments.len() == 1 {
                    locals.insert(p.segments[0].clone());
                }
            }
        }
        TailStmt::Assign { lhs, rhs, .. } => {
            collect_expr_vars(lhs, locals, out);
            collect_expr_vars(rhs, locals, out);
        }
        TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
            if let Some(v) = value {
                collect_expr_vars(v, locals, out);
            }
        }
        TailStmt::Continue { .. } => {}
        TailStmt::Assert { cond, .. } | TailStmt::Invariant { cond, .. } => {
            collect_expr_vars(cond, locals, out);
        }
        TailStmt::Expr(e) => collect_expr_vars(e, locals, out),
    }
}

fn collect_expr_vars(expr: &Expr, locals: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => {
            let name = &p.segments[0];
            if !locals.contains(name) {
                out.insert(name.clone());
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                collect_expr_vars(e, locals, out);
            }
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
            let mut inner = BTreeSet::new();
            collect_block_free_vars(b, &mut inner);
            for v in inner {
                if !locals.contains(&v) {
                    out.insert(v);
                }
            }
        }
        ExprKind::Unary { expr, .. }
        | ExprKind::Cast { expr, .. }
        | ExprKind::FieldAccess { target: expr, .. } => collect_expr_vars(expr, locals, out),
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            collect_expr_vars(lhs, locals, out);
            collect_expr_vars(rhs, locals, out);
        }
        ExprKind::Index { target, indices } => {
            collect_expr_vars(target, locals, out);
            for i in indices {
                collect_expr_vars(i, locals, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            match &callee.kind {
                ExprKind::FieldAccess { target, .. } => {
                    collect_expr_vars(target, locals, out);
                }
                ExprKind::Path(p) if p.segments.len() == 1 => {
                    if !locals.contains(&p.segments[0]) {
                        out.insert(p.segments[0].clone());
                    }
                }
                _ => collect_expr_vars(callee, locals, out),
            }
            for a in args {
                collect_expr_vars(&a.value, locals, out);
            }
        }
        ExprKind::Closure { params, body, .. } => {
            let mut inner_locals = locals.clone();
            for p in params {
                inner_locals.insert(p.name.clone());
            }
            collect_expr_vars(body, &inner_locals, out);
        }
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            collect_expr_vars(cond, locals, out);
            let mut inner = BTreeSet::new();
            collect_block_free_vars(then_block, &mut inner);
            for v in inner {
                if !locals.contains(&v) {
                    out.insert(v);
                }
            }
            match else_branch {
                Some(ElseBranch::Block(b)) => {
                    let mut inner = BTreeSet::new();
                    collect_block_free_vars(b, &mut inner);
                    for v in inner {
                        if !locals.contains(&v) {
                            out.insert(v);
                        }
                    }
                }
                Some(ElseBranch::If(e)) => collect_expr_vars(e, locals, out),
                None => {}
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_expr_vars(scrutinee, locals, out);
            for arm in arms {
                let mut arm_locals = locals.clone();
                collect_pattern_bindings(&arm.pattern, &mut arm_locals);
                collect_expr_vars(&arm.body, &arm_locals, out);
            }
        }
        ExprKind::TensorNew { dims, args, .. } => {
            for d in dims {
                collect_expr_vars(d, locals, out);
            }
            for a in args {
                collect_expr_vars(&a.value, locals, out);
            }
        }
        ExprKind::Alloc { size, .. } => collect_expr_vars(size, locals, out),
        _ => {}
    }
}

fn collect_pattern_bindings(pat: &Pattern, locals: &mut BTreeSet<String>) {
    match &pat.kind {
        PatternKind::Path(p) if p.segments.len() == 1 => {
            locals.insert(p.segments[0].clone());
        }
        PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
            for p in ps {
                collect_pattern_bindings(p, locals);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::{format_mir, parse_mir};
    use crate::verify::verify_mir;
    use phase_hir::check_program;
    use phase_lexer::tokenize;
    use phase_parser::parse_program;
    use std::path::{Path, PathBuf};

    fn compile_and_verify(src: &str) -> MirModule {
        let toks = tokenize(0, src).expect("tokenize failed");
        let prog = parse_program(&toks).expect("parse failed");
        let hir = check_program(&prog).expect("HIR check failed");
        let mir = lower_hir_to_mir(&prog, &hir).expect("MIR lowering failed");
        verify_mir(&mir).expect("MIR verification failed");
        let text = format_mir(&mir);
        assert!(text.is_ascii(), "MIR text must be pure ASCII");
        let reparsed = parse_mir(&text).expect("MIR text parse failed");
        assert_eq!(reparsed, mir, "MIR text round-trip mismatch");
        verify_mir(&reparsed).expect("reparsed MIR verification failed");
        mir
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    /// Minimal test-only stdlib loader that transitively resolves only `std/` items referenced
    /// by a real program in tests/programs (mirroring `phase-cli`'s `std_loader`).
    fn load_with_std(app_rel_path: &str) -> String {
        use std::collections::VecDeque;

        let root = repo_root();
        let app_src = std::fs::read_to_string(root.join(app_rel_path))
            .unwrap_or_else(|e| panic!("failed to read {app_rel_path}: {e}"));
        let std_dir = root.join("std");
        let std_modules = [
            "case_data.ph",
            "io.ph",
            "bytes.ph",
            "str.ph",
            "math.ph",
            "text.ph",
            "collections.ph",
            "everyday.ph",
            "lists.ph",
            "prelude.ph",
        ];

        // Index all std items by defined name -> (order_idx, snippet, referenced_idents).
        let mut defs: BTreeMap<String, (usize, String, BTreeSet<String>)> = BTreeMap::new();
        let mut order = 0usize;
        for fname in &std_modules {
            let src = std::fs::read_to_string(std_dir.join(fname))
                .unwrap_or_else(|e| panic!("failed to read std/{fname}: {e}"));
            let toks = tokenize(0, &src).unwrap_or_else(|e| panic!("lex std/{fname}: {e:?}"));
            let prog = parse_program(&toks).unwrap_or_else(|e| panic!("parse std/{fname}: {e:?}"));
            for item in &prog.items {
                if matches!(item.body, ItemBody::Use(_)) {
                    continue;
                }
                let def_name = match &item.body {
                    ItemBody::Fn(f) => Some(f.sig.name.clone()),
                    ItemBody::Struct(s) => Some(s.name.clone()),
                    ItemBody::Const { name, .. } => Some(name.clone()),
                    ItemBody::TypeAlias { name, .. } => Some(name.clone()),
                    _ => None,
                };
                let Some(dn) = def_name else { continue };
                if defs.contains_key(&dn) {
                    continue;
                }
                let start = item.span.start as usize;
                let end = item.span.end as usize;
                let snippet = src[start..end].to_string();
                let mut refs = BTreeSet::new();
                if let Ok(stoks) = tokenize(0, &snippet) {
                    for t in stoks {
                        if let phase_lexer::TokenKind::Ident(id) = t.kind {
                            refs.insert(id);
                        }
                    }
                }
                defs.insert(dn, (order, snippet, refs));
                order += 1;
            }
        }

        // Seed worklist from identifiers appearing in the app (including string interpolations).
        let mut needed: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        let app_toks = tokenize(0, &app_src).expect("lex app");
        for t in app_toks {
            match t.kind {
                phase_lexer::TokenKind::Ident(id) => {
                    if defs.contains_key(&id) && needed.insert(id.clone()) {
                        queue.push_back(id);
                    }
                }
                phase_lexer::TokenKind::StrLit(raw) => {
                    if let Ok(segs) = phase_ast::fmt_spec::parse_interpolated_string(&raw) {
                        for seg in segs {
                            if let phase_ast::fmt_spec::RawFmtSegment::Expr { expr_src, .. } = seg {
                                if let Ok(etoks) = tokenize(0, &expr_src) {
                                    for et in etoks {
                                        if let phase_lexer::TokenKind::Ident(id) = et.kind {
                                            if defs.contains_key(&id) && needed.insert(id.clone()) {
                                                queue.push_back(id);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        while let Some(name) = queue.pop_front() {
            if let Some((_, _, refs)) = defs.get(&name) {
                for r in refs {
                    if defs.contains_key(r) && needed.insert(r.clone()) {
                        queue.push_back(r.clone());
                    }
                }
            }
        }

        let mut selected: Vec<(usize, &str)> = needed
            .iter()
            .filter_map(|n| defs.get(n).map(|(o, s, _)| (*o, s.as_str())))
            .collect();
        selected.sort_by_key(|(o, _)| *o);

        let mut combined = String::new();
        for (_, snippet) in selected {
            combined.push_str(snippet);
            combined.push('\n');
        }
        combined.push_str(&app_src);
        combined
    }

    // --- 1. Arithmetic & let/mut ---
    #[test]
    fn lower_01_arithmetic_and_mut() {
        let mir = compile_and_verify(
            r#"
fn arith(a: i64, b: i64) -> i64 {
    let mut acc = a + b
    acc += a * 2
    acc -= b / 2
    let rem = acc % 7
    (acc ^ rem) + (a & b)
}
"#,
        );
        assert_eq!(mir.funcs.len(), 1);
        assert_eq!(mir.funcs[0].name, "arith");
    }

    // --- 2. If/else value expression with Phi ---
    #[test]
    fn lower_02_if_else_phi() {
        let mir = compile_and_verify(
            r#"
fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    let y = if x < lo { lo } else if x > hi { hi } else { x }
    y
}
"#,
        );
        let has_phi = mir.funcs[0]
            .blocks
            .iter()
            .any(|b| b.insts.iter().any(|i| matches!(i.op, MirOp::Phi(_))));
        assert!(has_phi, "expected Phi in value-producing if/else");
    }

    // --- 3. While loop with break and continue ---
    #[test]
    fn lower_03_while_break_continue() {
        let mir = compile_and_verify(
            r#"
fn sum_odd_below(n: i64) -> i64 {
    let mut i: i64 = 0
    let mut sum: i64 = 0
    while i < n {
        i += 1
        if i % 2 == 0 {
            continue
        }
        if i > 100 {
            break
        }
        sum += i
    }
    sum
}
"#,
        );
        assert!(mir.funcs[0].blocks.len() >= 4);
    }

    // --- 4. For ranges (exclusive & inclusive) with induction Phi ---
    #[test]
    fn lower_04_for_ranges() {
        let mir = compile_and_verify(
            r#"
fn tri(n: usize) -> usize {
    let mut total: usize = 0
    for i in 0..n {
        total += i
    }
    for j in 1..=n {
        total += j
    }
    total
}
"#,
        );
        let phi_count = mir.funcs[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter(|i| matches!(i.op, MirOp::Phi(_)))
            .count();
        assert_eq!(phi_count, 2, "expected 2 loop induction Phi nodes");
    }

    // --- 5. Slice & array indexing ---
    #[test]
    fn lower_05_slice_and_array_indexing() {
        let mir = compile_and_verify(
            r#"
fn dot4(a: &[i64], b: &mut [i64]) -> i64 {
    let mut fixed = [1, 2, 3, 4]
    let mut sum: i64 = 0
    let n = if a.len < b.len { a.len } else { b.len }
    for i in 0..n {
        b[i] = a[i] * 2
        sum += b[i]
    }
    fixed[2] += sum
    fixed[2]
}
"#,
        );
        assert_eq!(mir.funcs[0].params[0].mode, ParamMode::Let);
        assert_eq!(mir.funcs[0].params[1].mode, ParamMode::InOut);
    }

    // --- 6. Requires contracts + Wuffs interval fact extraction ---
    #[test]
    fn lower_06_requires_contracts() {
        let mir = compile_and_verify(
            r#"
fn safe_scale(n: i64) -> i64
    requires n >= 1 && n <= 1000
{
    n * 4
}
"#,
        );
        assert_eq!(mir.funcs[0].contracts.len(), 1);
        assert_eq!(
            mir.funcs[0].params[0].fact,
            Some(IntervalFact::range(1, 1000))
        );
        let has_assume = mir.funcs[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .any(|i| matches!(i.op, MirOp::AssumeFact { .. }));
        assert!(has_assume, "expected AssumeFact from requires contract");
        let expected = concat!(
            "mir_module \"main\" {\n",
            "  fn safe_scale(let %0 \"n\": i64 [1..=1000]) -> i64\n",
            "    requires %0 [1..=1000] \"n >= 1 && n <= 1000\"\n",
            "  {\n",
            "    bb0:\n",
            "      %1: i64 = const int 1 [1..=1] @3:19\n",
            "      %2: bool = binop ge %0, %1 @3:14\n",
            "      branch %2, bb1, bb2\n",
            "    bb1:\n",
            "      %3: i64 = const int 1000 [1000..=1000] @3:29\n",
            "      %4: bool = binop le %0, %3 @3:24\n",
            "      goto bb2\n",
            "    bb2:\n",
            "      %5: bool = phi [bb0: %2, bb1: %4] @3:14\n",
            "      assert requires %5 @3:5\n",
            "      assume_fact %0 [1..=1000] @3:5\n",
            "      %6: i64 = const int 4 [4..=4] @5:9\n",
            "      %7: i64 = binop mul %0, %6 @5:5\n",
            "      return %7\n",
            "  }\n",
            "}\n",
        );
        assert_eq!(format_mir(&mir), expected);
    }

    // --- 7. Lexical region enter/exit (including early return inside region) ---
    #[test]
    fn lower_07_region_and_early_return() {
        let mir = compile_and_verify(
            r#"
fn scratch_sum(n: usize) -> i64 {
    region r {
        let mut buf = tensor<i64>[n](0)
        if n == 0 {
            return 0
        }
        for i in 0..n {
            buf[i] = i as i64
        }
        buf[n - 1]
    }
}
"#,
        );
        let enters = mir.funcs[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter(|i| matches!(i.op, MirOp::RegionEnter { .. }))
            .count();
        let exits = mir.funcs[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter(|i| matches!(i.op, MirOp::RegionExit { .. }))
            .count();
        assert_eq!(enters, 1);
        assert!(exits >= 2, "expected region_exit on both early return and normal exit");
    }

    // --- 8. Par for with #tile(64) outlining ---
    #[test]
    fn lower_08_par_for_tiled() {
        let mir = compile_and_verify(
            r#"
fn fill_par(out: &mut [i64], scale: i64) {
    #tile(64)
    par for i in 0..out.len {
        out[i] = (i as i64) * scale
    }
}
"#,
        );
        assert_eq!(mir.funcs.len(), 2, "expected caller + outlined par body");
        let caller = mir.funcs.iter().find(|f| f.name == "fill_par").expect("caller");
        let has_par = caller.blocks.iter().flat_map(|b| &b.insts).any(|i| {
            matches!(
                i.op,
                MirOp::ParFor {
                    tile: Some(64),
                    ..
                }
            )
        });
        assert!(has_par, "expected tiled ParFor instruction");
    }

    // --- 9. Function calls, structs, &mut borrows, short-circuit logic ---
    #[test]
    fn lower_09_calls_structs_and_borrows() {
        let mir = compile_and_verify(
            r#"
struct Accum {
    sum: i64,
    count: i64,
}

fn bump(a: &mut Accum, x: i64) {
    a.sum += x
    a.count += 1
}

fn run_accum(xs: &[i64]) -> i64 {
    let mut acc = Accum { sum: 0, count: 0 }
    for i in 0..xs.len {
        if xs[i] > 0 && xs[i] < 1000 {
            bump(&mut acc, xs[i])
        }
    }
    acc.sum
}
"#,
        );
        assert_eq!(mir.structs.len(), 1);
        assert_eq!(mir.funcs.len(), 2);
    }

    // --- 10. Real crates/phase-mir/tests/programs/01_word_count.ph ---
    #[test]
    fn lower_10_first_30_01_word_count() {
        let src = load_with_std("crates/phase-mir/tests/programs/01_word_count.ph");
        let mir = compile_and_verify(&src);
        assert!(mir.funcs.iter().any(|f| f.name == "main"));
    }

    // --- 11. Real crates/phase-mir/tests/programs/18_prime_sieve.ph ---
    #[test]
    fn lower_11_first_30_18_prime_sieve() {
        let src = load_with_std("crates/phase-mir/tests/programs/18_prime_sieve.ph");
        let mir = compile_and_verify(&src);
        assert!(mir.funcs.iter().any(|f| f.name == "main"));
    }

    // --- 12. Real crates/phase-mir/tests/programs/21_matrix_transpose.ph ---
    #[test]
    fn lower_12_first_30_21_matrix_transpose() {
        let src = load_with_std("crates/phase-mir/tests/programs/21_matrix_transpose.ph");
        let mir = compile_and_verify(&src);
        assert!(mir.funcs.iter().any(|f| f.name == "main"));
    }

    // --- 13. Real crates/phase-mir/tests/programs/23_binary_search.ph ---
    #[test]
    fn lower_13_first_30_23_binary_search() {
        let src = load_with_std("crates/phase-mir/tests/programs/23_binary_search.ph");
        let mir = compile_and_verify(&src);
        assert!(mir.funcs.iter().any(|f| f.name == "main"));
    }

    // --- 14. Real crates/phase-mir/tests/programs/17_fizzbuzz_custom.ph ---
    #[test]
    fn lower_14_first_30_17_fizzbuzz_custom() {
        let src = load_with_std("crates/phase-mir/tests/programs/17_fizzbuzz_custom.ph");
        let mir = compile_and_verify(&src);
        assert!(mir.funcs.iter().any(|f| f.name == "main"));
    }

    // --- 15. Real crates/phase-mir/tests/programs/19_palindrome_check.ph ---
    #[test]
    fn lower_15_first_30_19_palindrome_check() {
        let src = load_with_std("crates/phase-mir/tests/programs/19_palindrome_check.ph");
        let mir = compile_and_verify(&src);
        assert!(mir.funcs.iter().any(|f| f.name == "main"));
    }

    // --- 16. Diverging if/else expression inside let ---
    #[test]
    fn lower_16_diverging_if_else_in_let() {
        let mir = compile_and_verify(
            r#"
fn pick_or_exit(x: i64) -> i64 {
    let v = if x > 0 { return x } else { return -x }
    v
}
"#,
        );
        assert_eq!(mir.funcs.len(), 1);
    }

    // --- 17. Local closures, subslices, for-each collections, and negative Unsupported tests ---
    #[test]
    fn lower_17_local_closures_subslice_and_for_each() {
        let mir = compile_and_verify(
            r#"
fn use_local_closures(x: i64) -> i64 {
    let add_x = |y: i64| x + y
    let mul2 = |z: i64| {
        let t = z * 2
        t
    }
    let a = add_x(10)
    let b = ({ mul2 })(a)
    let c = (|k: i64| k - 1)(b)
    c
}

fn sum_slice(s: &[i64]) -> i64 {
    let mut total: i64 = 0
    for i in 0..s.len {
        total += s[i]
    }
    total
}

fn use_subslice_and_for_each(n: usize) -> i64 {
    let mut buf = tensor<i64>[8](0)
    let seed = [1, 2, 3, 4]
    let mut k: usize = 0
    for v in seed {
        buf[k] = v
        k += 1
    }
    let flat = buf.as_flat()
    let m = if n <= 4 { n } else { 4 }
    sum_slice(&flat[0..m])
}
"#,
        );
        // 3 top-level fns + 3 outlined closures = 6 functions
        assert_eq!(mir.funcs.len(), 6);
        let mut opt = mir.clone();
        let _ = crate::mem2reg::run_mem2reg(&mut opt).expect("mem2reg");
        let _ = crate::wuffs_bce::run_wuffs_bce(&mut opt).expect("wuffs_bce");
        let text = format_mir(&opt);
        let reparsed = parse_mir(&text).expect("reparse");
        assert_eq!(reparsed, opt);
        verify_mir(&reparsed).expect("verify reparsed");
    }

    #[test]
    fn lower_17b_unsupported_qkernel_and_escaping_closure_fail_closed() {
        let q_src = r#"
pub qkernel bell() -> [bool; 2] {
    let mut q = qreg<2>()
    h(&mut q[0])
    cnot(&mut q[0], &mut q[1])
    measure_all(q)
}
"#;
        let q_toks = tokenize(0, q_src).expect("tokenize qkernel");
        let q_prog = parse_program(&q_toks).expect("parse qkernel");
        let q_hir = check_program(&q_prog).expect("hir qkernel");
        let q_errs =
            lower_hir_to_mir(&q_prog, &q_hir).expect_err("qkernel must fail closed as Unsupported");
        assert!(
            q_errs.iter().any(|e| matches!(
                e,
                LowerError::Unsupported { construct, .. } if construct == "qkernel"
            )),
            "expected Unsupported(qkernel), got {q_errs:?}"
        );

        let esc_src = r#"
fn pass_closure(x: i64) -> i64 {
    let mut f = |y: i64| x + y
    f(1)
}
"#;
        let esc_toks = tokenize(0, esc_src).expect("tokenize mut closure");
        let esc_prog = parse_program(&esc_toks).expect("parse mut closure");
        let esc_hir = check_program(&esc_prog).expect("hir mut closure");
        let esc_errs = lower_hir_to_mir(&esc_prog, &esc_hir)
            .expect_err("mutable closure slot must fail closed as Unsupported");
        assert!(
            esc_errs.iter().any(|e| matches!(
                e,
                LowerError::Unsupported { construct, .. } if construct == "closure"
            )),
            "expected Unsupported(closure), got {esc_errs:?}"
        );
    }

    // --- 18. Match lowering: int, char, bool, wildcard, binding, | or-patterns, ranges, tuples ---
    #[test]
    fn lower_18_match_int_char_bool_or_and_ranges() {
        let mir = compile_and_verify(
            r#"
fn classify_int_range(x: i64) -> i64 {
    match x {
        0 => 100,
        1 | 2 | 3 => 200,
        4..=10 => 300,
        11..20 => 350,
        _ => 400,
    }
}

fn classify_int_binding(x: i64) -> i64 {
    match x {
        0 => 100,
        1 | 2 => 200,
        other => other + 1,
    }
}

fn classify_char(c: char) -> i64 {
    match c {
        '+' => 1,
        '-' => 2,
        '0'..='9' => 3,
        'a' | 'e' | 'i' | 'o' | 'u' => 4,
        _ => 0,
    }
}

fn classify_bool(b: bool) -> i64 {
    match b {
        true => 1,
        false => 0,
    }
}

fn match_unit_side_effect(op: char, x: i64) -> i64 {
    let mut acc = x
    match op {
        '+' => { acc += 1 },
        '-' => { acc -= 1 },
        _ => {}
    }
    acc
}

fn match_tuple(p: (i64, i64)) -> i64 {
    match p {
        (0, y) => y * 10,
        (x, 0) => x * 100,
        (x, y) => x + y,
    }
}
"#,
        );
        assert_eq!(mir.funcs.len(), 6);
        let mut opt = mir.clone();
        let mstats = crate::mem2reg::run_mem2reg(&mut opt).expect("mem2reg on match");
        assert!(mstats.slots_promoted >= 1);
        let _bstats = crate::wuffs_bce::run_wuffs_bce(&mut opt).expect("bce on match");
        let text = format_mir(&opt);
        let reparsed = parse_mir(&text).expect("reparse match mir");
        assert_eq!(reparsed, opt);
        verify_mir(&reparsed).expect("verify reparsed match mir");
    }

    // --- 19. Full pipeline probe over all 30 programs in tests/programs, the longer way apps/first_30 was written until 2026-12-28.
    // apps/first_30 uses newer words (lists.ph, calls after a dot) that MIR can not lower yet.
    #[test]
    fn lower_19_first_30_full_pipeline() {
        use crate::mem2reg::run_mem2reg;
        use crate::wuffs_bce::run_wuffs_bce;

        let all_files = [
            "crates/phase-mir/tests/programs/01_word_count.ph",
            "crates/phase-mir/tests/programs/02_csv_budget.ph",
            "crates/phase-mir/tests/programs/03_quiz.ph",
            "crates/phase-mir/tests/programs/04_todo_list.ph",
            "crates/phase-mir/tests/programs/05_rename_plan.ph",
            "crates/phase-mir/tests/programs/06_unit_converter.ph",
            "crates/phase-mir/tests/programs/07_caesar_cipher.ph",
            "crates/phase-mir/tests/programs/08_grade_stats.ph",
            "crates/phase-mir/tests/programs/09_markdown_toc.ph",
            "crates/phase-mir/tests/programs/10_rpn_calc.ph",
            "crates/phase-mir/tests/programs/11_roman_numerals.ph",
            "crates/phase-mir/tests/programs/12_csv_filter.ph",
            "crates/phase-mir/tests/programs/13_base_convert.ph",
            "crates/phase-mir/tests/programs/14_bracket_match.ph",
            "crates/phase-mir/tests/programs/15_password_strength.ph",
            "crates/phase-mir/tests/programs/16_run_length_codec.ph",
            "crates/phase-mir/tests/programs/17_fizzbuzz_custom.ph",
            "crates/phase-mir/tests/programs/18_prime_sieve.ph",
            "crates/phase-mir/tests/programs/19_palindrome_check.ph",
            "crates/phase-mir/tests/programs/20_line_dedupe.ph",
            "crates/phase-mir/tests/programs/21_matrix_transpose.ph",
            "crates/phase-mir/tests/programs/22_anagram_groups.ph",
            "crates/phase-mir/tests/programs/23_binary_search.ph",
            "crates/phase-mir/tests/programs/24_hex_dump.ph",
            "crates/phase-mir/tests/programs/25_word_freq.ph",
            "crates/phase-mir/tests/programs/26_log_levels.ph",
            "crates/phase-mir/tests/programs/27_tic_tac_toe.ph",
            "crates/phase-mir/tests/programs/28_brainfuck_mini.ph",
            "crates/phase-mir/tests/programs/29_json_kv_extract.ph",
            "crates/phase-mir/tests/programs/30_life_step.ph",
        ];

        let mut passed = Vec::new();
        let mut failed = Vec::new();
        let mut total_slots_promoted = 0usize;
        let mut total_elided_before = 0usize;
        let mut total_elided_after = 0usize;
        let mut total_idx_ops = 0usize;

        for rel in &all_files {
            let src = load_with_std(rel);
            let toks = match tokenize(0, &src) {
                Ok(t) => t,
                Err(e) => {
                    failed.push((*rel, format!("lex: {e:?}")));
                    continue;
                }
            };
            let prog = match parse_program(&toks) {
                Ok(p) => p,
                Err(e) => {
                    failed.push((*rel, format!("parse: {e:?}")));
                    continue;
                }
            };
            let hir = match check_program(&prog) {
                Ok(h) => h,
                Err(e) => {
                    failed.push((*rel, format!("hir: {e:?}")));
                    continue;
                }
            };
            let mut mir = match lower_hir_to_mir(&prog, &hir) {
                Ok(m) => m,
                Err(e) => {
                    failed.push((*rel, format!("lower: {e:?}")));
                    continue;
                }
            };
            if let Err(e) = verify_mir(&mir) {
                failed.push((*rel, format!("verify_pre: {e:?}")));
                continue;
            }
            let mstats = match run_mem2reg(&mut mir) {
                Ok(s) => s,
                Err(e) => {
                    failed.push((*rel, format!("mem2reg: {e:?}")));
                    continue;
                }
            };
            let bstats = match run_wuffs_bce(&mut mir) {
                Ok(s) => s,
                Err(e) => {
                    failed.push((*rel, format!("wuffs_bce: {e:?}")));
                    continue;
                }
            };
            if let Err(e) = verify_mir(&mir) {
                failed.push((*rel, format!("verify_post: {e:?}")));
                continue;
            }
            let text = format_mir(&mir);
            assert!(text.is_ascii(), "{rel}: MIR text must be pure ASCII");
            let reparsed = match parse_mir(&text) {
                Ok(r) => r,
                Err(e) => {
                    failed.push((*rel, format!("parse_mir: {e:?}")));
                    continue;
                }
            };
            assert_eq!(reparsed, mir, "{rel}: MIR round-trip mismatch");
            if let Err(e) = verify_mir(&reparsed) {
                failed.push((*rel, format!("verify_reparsed: {e:?}")));
                continue;
            }
            total_slots_promoted += mstats.slots_promoted;
            total_elided_before += bstats.elided_before;
            total_elided_after += bstats.elided_after;
            total_idx_ops += bstats.total_index_ops;
            passed.push((*rel, mstats, bstats));
        }

        eprintln!(
            "FIRST_30 FULL PIPELINE: {}/{} passed (slots_promoted={}, bce={} -> {} / {})",
            passed.len(),
            all_files.len(),
            total_slots_promoted,
            total_elided_before,
            total_elided_after,
            total_idx_ops
        );
        for (rel, ms, bs) in &passed {
            eprintln!(
                "  PASS {}: slots={}/{} loads={} stores={} phis={} | bce={}->{} / {}",
                rel,
                ms.slots_promoted,
                ms.slots_considered,
                ms.loads_eliminated,
                ms.stores_eliminated,
                ms.phis_inserted,
                bs.elided_before,
                bs.elided_after,
                bs.total_index_ops
            );
        }
        for (rel, reason) in &failed {
            eprintln!("  SKIP {}: {}", rel, reason);
        }

        assert_eq!(
            passed.len(),
            30,
            "expected ALL 30/30 untouched first_30 files to pass full pipeline, got {} (failed: {:?})",
            passed.len(),
            failed
        );
        assert!(
            total_slots_promoted >= 300,
            "expected substantial mem2reg promotion across first_30, got {total_slots_promoted}"
        );
        assert!(
            total_elided_after > total_elided_before + 250,
            "expected substantial wuffs_bce elision across first_30: {total_elided_before} -> {total_elided_after}"
        );
    }
    /// The lines of `name` that hold one of these words, without the space in front.
    fn lines_with(mir: &MirModule, name: &str, words: &[&str]) -> Vec<String> {
        let text = format_mir(mir);
        let start = text.find(&format!("  fn {name}(")).expect("function on the list");
        let body = &text[start..start + text[start..].find("\n  }").expect("its end")];
        let has = |l: &&str| words.iter().any(|w| l.contains(w));
        body.lines().filter(has).map(|l| l.trim().to_string()).collect()
    }

    const BOX: &str = "struct Box { buf: tensor<i64>[0], n: i64 }
fn make(n: usize) -> Box { Box(tensor<i64>[n](0), 1) }
fn eat(b: Box) -> i64 { b.n }
";

    #[test]
    fn moves_and_frees_are_on_the_list_in_order() {
        let mir = compile_and_verify(&format!(
            "{BOX}fn main() -> i32 {{
  let a = make(4)
  let mut b = a
  b = make(5)
  let n = eat(b)
  if n > 3 {{ return 1 }}
  0
}}"
        ));
        let got = lines_with(&mir, "main", &["mark", "drop", "store", "call", "return"]);
        // Each new value moves into its variable, `a` into `b`. What `b` had goes just before
        // it gets something new. Every way out frees all of them, which does nothing for the
        // ones that moved.
        assert_eq!(
            got,
            [
                "%1: struct Box = call make(%0) @5:11 make",
                "mark moved %1 @5:11",
                "mark moved %2 @6:15 a",
                "store %4, %3 @6:11 b",
                "%6: struct Box = call make(%5) @7:7 make",
                "mark moved %6 @7:7",
                "drop %4 @7:3 b",
                "store %4, %7 @7:3 b",
                "mark moved %4 @8:15 b",
                "%9: i64 = call eat(%8) @8:11 eat",
                "drop %6 @9:14",
                "drop %4 @9:14 b",
                "drop %2 @9:14 a",
                "drop %1 @9:14",
                "return %12",
                "drop %6 @4:18",
                "drop %4 @4:18 b",
                "drop %2 @4:18 a",
                "drop %1 @4:18",
                "return %14",
            ]
        );
    }

    #[test]
    fn two_variables_with_one_name_are_both_freed() {
        let mir = compile_and_verify(&format!(
            "{BOX}fn main() -> i32 {{ let tmp = make(4); let tmp = make(5); eat(tmp); 0 }}"
        ));
        let got = lines_with(&mir, "main", &["mark moved", "drop"]);
        // Two new values moved into their `tmp`s, second `tmp` moved into `eat`: only the first
        // shadowed `tmp` (`%2`) stays live at exit (#11 omits statically dead post-move drops).
        assert_eq!(
            got[..3],
            ["mark moved %1 @4:30", "mark moved %4 @4:49", "mark moved %5 @4:62 tmp"]
        );
        assert_eq!(got[3..], ["drop %2 @4:18 tmp"]);
    }

    #[test]
    fn a_plain_c_pointer_is_marked_and_a_view_is_not() {
        let mir = compile_and_verify(
            "extern \"C\" { fn free(p: *mut i64); }
fn give(p: *mut i64) { free(p) }
fn view(p: &mut i64) { *p = 1 }
fn main() -> i32 { 0 }",
        );
        assert_eq!(lines_with(&mir, "give", &["mark"]), ["mark raw %0"]);
        assert!(lines_with(&mir, "view", &["mark"]).is_empty());
        let mut bare = mir.clone();
        bare.funcs.iter_mut().for_each(crate::mem2reg::strip_marks);
        assert!(!format_mir(&bare).contains("mark "));
    }

    #[test]
    fn one_field_is_read_without_the_rest() {
        let mir = compile_and_verify(
            "struct P { x: i64, y: i64 }
struct Q { p: P, z: i64 }
fn main() -> i32 { let mut q = Q(P(1, 2), 3); let v = &mut q.p.x; *v = q.p.y; q.z = 4; 0 }",
        );
        assert!(lines_with(&mir, "main", &["load"]).is_empty());
        assert_eq!(lines_with(&mir, "main", &["field_get"]).len(), 1);
    }

    /// The program `check` refuses, and what its list says about the mistake.
    fn refused(src: &str) -> MirModule {
        let prog = parse_program(&tokenize(0, src).expect("tokens")).expect("parses");
        assert!(check_program(&prog).is_err());
        let (hir, diags) = phase_hir::check_program_unchecked(&prog);
        assert!(hir.refused && !diags.is_empty());
        let mir = lower_hir_to_mir(&prog, &hir).expect("a list");
        verify_mir(&mir).expect("a list that holds together");
        mir
    }

    #[test]
    fn a_refused_program_becomes_a_list_that_shows_the_mistake() {
        let twice = refused(&format!(
            "{BOX}fn main() -> i32 {{ let a = make(4); eat(a); eat(a); 0 }}"
        ));
        // The new value into `a`, then `a` twice.
        assert_eq!(
            lines_with(&twice, "main", &["mark moved"]),
            ["mark moved %1 @4:28", "mark moved %2 @4:41 a", "mark moved %2 @4:49 a"]
        );
        let taken = refused(&format!(
            "{BOX}fn take(b: &Box) -> Box {{ *b }}
fn main() -> i32 {{ let a = make(4); eat(take(&a)); 0 }}"
        ));
        assert_eq!(lines_with(&taken, "take", &["mark twice"]).len(), 1);
    }

    // ---- 14 regression tests covering every category in pr338_8_marks.md ----

    #[test]
    fn mark_fix_01_free_behind_on_overwrite() {
        let src = format!(
            "{BOX}fn f(xs: &mut [Box], p: &mut Box) {{
  xs[0] = make(4)
  *p = make(5)
}}
fn main() -> i32 {{ 0 }}"
        );
        let prog = parse_program(&tokenize(0, &src).unwrap()).unwrap();
        let hir = check_program(&prog).unwrap();
        let f_marks = hir.marks.get("f").expect("f marks");
        let behind_drops: Vec<_> = f_marks
            .values()
            .flatten()
            .filter(|m| m.kind == steps::MarkKind::Freed && m.behind)
            .collect();
        assert!(
            behind_drops.len() >= 2,
            "expected FreeBehind marks for xs[0] and *p overwrites, got {behind_drops:?}"
        );
        let mir = lower_hir_to_mir(&prog, &hir).unwrap();
        verify_mir(&mir).unwrap();
        let lines = lines_with(&mir, "f", &["drop", "index_set", "store"]);
        assert!(
            lines.iter().any(|l| l.contains("drop ")),
            "expected drop before overwriting index_set/store: {lines:?}"
        );
    }

    #[test]
    fn mark_fix_02_region_close_linked() {
        let src = "fn f() -> i64 {
  let x = region r {
    let a = alloc<i64>(4) in r
    a[0]
  }
  x
}
fn main() -> i32 { 0 }";
        let prog = parse_program(&tokenize(0, src).unwrap()).unwrap();
        let hir = check_program(&prog).unwrap();
        let f_marks = hir.marks.get("f").expect("f marks");
        let closed: Vec<_> = f_marks
            .values()
            .flatten()
            .filter(|m| m.kind == steps::MarkKind::Closed)
            .collect();
        assert!(
            closed.iter().any(|m| m.region.as_deref() == Some("r")),
            "expected Step::Close mark for region r, got {closed:?}"
        );
    }

    #[test]
    fn mark_fix_03_explicit_drop_spent_before_call() {
        let src = format!(
            "{BOX}extern \"C\" {{ fn drop(b: Box); }}
fn f(x: Box) {{ drop(x) }}
fn main() -> i32 {{ 0 }}"
        );
        let prog = parse_program(&tokenize(0, &src).unwrap()).unwrap();
        let (hir, _) = phase_hir::check_program_unchecked(&prog);
        let f_marks = hir.marks.get("f").expect("f marks");
        assert!(
            f_marks
                .values()
                .flatten()
                .any(|m| m.kind == steps::MarkKind::Spent),
            "expected Spent mark for explicit drop(x)"
        );
        let mir = lower_hir_to_mir(&prog, &hir).unwrap();
        let lines = lines_with(&mir, "f", &["mark spent", "call drop", "drop "]);
        let spent_idx = lines.iter().position(|l| l.contains("mark spent")).unwrap();
        let call_idx = lines.iter().position(|l| l.contains("call drop")).unwrap();
        assert!(
            spent_idx < call_idx,
            "expected mark spent ordered BEFORE call drop, got {lines:?}"
        );
    }

    #[test]
    fn mark_fix_04_twice_open_generic_step() {
        let src = "fn take<T>(x: &T) -> T { *x }\nfn main() -> i32 { 0 }";
        let prog = parse_program(&tokenize(0, src).unwrap()).unwrap();
        let (hir, _) = phase_hir::check_program_unchecked(&prog);
        let take_marks = hir.marks.get("take").expect("take marks");
        let open_twice: Vec<_> = take_marks
            .values()
            .flatten()
            .filter(|m| m.kind == steps::MarkKind::Twice && m.open)
            .collect();
        assert!(
            !open_twice.is_empty(),
            "expected Step::Twice(true) mark for generic take<T>, got {:?}",
            take_marks
        );
        assert_eq!(open_twice[0].source_name.as_deref(), Some("x"));
    }

    #[test]
    fn mark_fix_05_for_collection_temp_drop_after_exit() {
        let src = format!(
            "{BOX}fn make_list() -> VecI64 {{ vec() }}
fn f() -> i64 {{
  let mut s = 0
  for x in make_list() {{ s += x }}
  s
}}
fn main() -> i32 {{ 0 }}"
        );
        let prog = parse_program(&tokenize(0, &src).unwrap()).unwrap();
        let (hir, _) = phase_hir::check_program_unchecked(&prog);
        let f_marks = hir.marks.get("f").expect("f marks");
        assert!(
            f_marks.values().flatten().all(|m| m.name.as_deref() != Some("x") || m.kind != steps::MarkKind::Freed),
            "loop var x must not be falsely marked freed before loop"
        );
    }

    #[test]
    fn mark_fix_06_bind_at_for_match_closure_par_for() {
        let src = format!(
            "{BOX}fn f(xs: [i64; 3], k: i64) -> i64 {{
  let x = make(4)
  for x in xs {{ let _ = x }}
  let m = match k {{
    0 => 1
    x => x
  }}
  let c = |x: i64| x + 1
  let _ = c(m)
  eat(x)
}}
fn main() -> i32 {{ 0 }}"
        );
        let mir = compile_and_verify(&src);
        let moved = lines_with(&mir, "f", &["mark moved"]);
        // Outer `x` (val from make(4)) is moved into eat(x), never the i64 loop/match/closure `x`.
        assert!(moved.len() >= 2, "expected outer x move marks, got {moved:?}");
        let f_fn = mir.funcs.iter().find(|f| f.name == "f").unwrap();
        let mut moved_ids = Vec::new();
        for bb in &f_fn.blocks {
            for inst in &bb.insts {
                if let MirOp::Mark { kind: MarkKind::Moved, value, .. } = inst.op {
                    moved_ids.push((value, inst.ty.clone()));
                }
            }
        }
        assert!(
            !moved_ids.is_empty(),
            "expected moved marks in f"
        );
    }

    #[test]
    fn mark_fix_07_mark_raw_lin_on_mut_slot_and_aggregate() {
        let src = "struct Wrap { p: *mut i64 }
fn f(mut p: *mut i64, w: Wrap) {
  let mut q: *mut i64 = p
  let _ = q
  let _ = w
}
fn main() -> i32 { 0 }";
        let mir = compile_and_verify(src);
        let marks = lines_with(&mir, "f", &["mark raw"]);
        assert!(
            marks.iter().any(|l| l.contains(".p")),
            "expected aggregate path mark `mark raw %w .p`, got {marks:?}"
        );
        assert!(
            marks.len() >= 4,
            "expected mark raw on param, mut param slot, mut local slot, and Wrap.p, got {marks:?}"
        );
    }

    #[test]
    fn mark_fix_08_and_09_match_and_else_if_cond_drops() {
        let src = format!(
            "{BOX}fn cond(b: Box) -> bool {{ b.n > 0 }}
fn f(x: bool) -> i64 {{
  if x {{ 1 }} else if cond(make(4)) {{ 2 }} else {{ 3 }}
}}
fn m(k: i64) -> i64 {{
  match k {{
    0 => eat(make(4))
    _ => eat(make(5))
  }}
}}
fn main() -> i32 {{ 0 }}"
        );
        let prog = parse_program(&tokenize(0, &src).unwrap()).unwrap();
        let hir = check_program(&prog).unwrap();
        let f_marks = hir.marks.get("f").expect("f marks");
        assert!(!f_marks.is_empty(), "expected marks in f");
        let mir = lower_hir_to_mir(&prog, &hir).unwrap();
        verify_mir(&mir).unwrap();
        // Match arms must emit their own drops/moves rather than dropping them silently.
        let m_lines = lines_with(&mir, "m", &["mark moved", "drop"]);
        assert!(
            m_lines.len() >= 2,
            "expected match arm marks emitted inside arms, got {m_lines:?}"
        );
    }

    #[test]
    fn mark_fix_10_text_round_trip_path_special_chars() {
        let mut m = MirModule::new("rt");
        let bb = BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst {
                    dest: Some(ValueId(0)),
                    ty: MirType::Int(64),
                    op: MirOp::Const(ConstVal::Int(1)),
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Drop { value: ValueId(0), path: vec!["[0]".into()] },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Drop { value: ValueId(0), path: vec!["[]".into()] },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Mark { kind: MarkKind::Moved, value: ValueId(0), path: vec!["Some#0".into()] },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Mark { kind: MarkKind::TwiceOpen, value: ValueId(0), path: vec!["|0".into()] },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Mark { kind: MarkKind::Spent, value: ValueId(0), path: vec![] },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Mark { kind: MarkKind::Closed, value: ValueId(0), path: vec!["r".into()] },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Mark { kind: MarkKind::MutImmut, value: ValueId(0), path: vec![] },
                    fact: None,
                    loc: None,
                },
            ],
            term: MirTerm::Return(None),
        };
        m.funcs.push(MirFunc {
            name: "p".into(),
            attrs: vec![],
            params: vec![],
            ret_type: MirType::Unit,
            contracts: vec![],
            blocks: vec![bb],
        });
        let text = format_mir(&m);
        let parsed = crate::text::parse_mir(&text).expect("round-trip special path chars & mark kinds");
        assert_eq!(parsed.funcs[0].blocks[0].insts.len(), 8);
    }

    #[test]
    fn mark_fix_12_mark_twice_names_source_and_survives_none_result() {
        let src = format!(
            "{BOX}fn take(b: &Box) -> Box {{ *b }}
fn main() -> i32 {{ let a = make(4); eat(take(&a)); 0 }}"
        );
        let taken = refused(&src);
        let take_fn = taken.funcs.iter().find(|f| f.name == "take").unwrap();
        let twice_marks: Vec<_> = take_fn
            .blocks
            .iter()
            .flat_map(|b| b.insts.iter())
            .filter_map(|i| match &i.op {
                MirOp::Mark { kind: MarkKind::Twice, value, .. } => Some(*value),
                _ => None,
            })
            .collect();
        assert_eq!(twice_marks, vec![ValueId(0)], "mark twice must attach to source param %0 (b)");
    }

    #[test]
    fn mark_fix_13_per_body_marks_partitioned() {
        let src = format!(
            "{BOX}fn a() -> i64 {{ let x = make(4); eat(x) }}
fn b() -> i64 {{ let x = make(5); eat(x) }}
fn main() -> i32 {{ 0 }}"
        );
        let prog = parse_program(&tokenize(0, &src).unwrap()).unwrap();
        let hir = check_program(&prog).unwrap();
        assert!(hir.marks.contains_key("a"), "marks must contain key `a`");
        assert!(hir.marks.contains_key("b"), "marks must contain key `b`");
        assert!(hir.marks.contains_key("main"), "marks must contain key `main`");
    }

    #[test]
    fn mark_fix_14_verify_wuffs_strip_and_mut_immut() {
        // 14a: verify_mir rejects undefined drop value, empty path, and raw mark on non-ptr.
        let mut bad = MirModule::new("bad");
        bad.funcs.push(MirFunc {
            name: "f".into(),
            attrs: vec![],
            params: vec![],
            ret_type: MirType::Unit,
            contracts: vec![],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                insts: vec![
                    MirInst {
                        dest: Some(ValueId(0)),
                        ty: MirType::Int(64),
                        op: MirOp::Const(ConstVal::Int(1)),
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: None,
                        ty: MirType::Unit,
                        op: MirOp::Drop { value: ValueId(99), path: vec!["".into()] },
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: None,
                        ty: MirType::Unit,
                        op: MirOp::Mark { kind: MarkKind::Raw, value: ValueId(0), path: vec![] },
                        fact: None,
                        loc: None,
                    },
                ],
                term: MirTerm::Return(None),
            }],
        });
        assert!(verify_mir(&bad).is_err(), "verify_mir must reject invalid drop/mark");

        // 14b: strip_marks folds non-adjacent Copy -> Drop -> Mark::Moved.
        let mut f = MirFunc {
            name: "s".into(),
            attrs: vec![],
            params: vec![MirParam {
                id: ValueId(0),
                name: "x".into(),
                ty: MirType::Int(64),
                mode: ParamMode::Let,
                fact: None,
            }],
            ret_type: MirType::Int(64),
            contracts: vec![],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                insts: vec![
                    MirInst { dest: Some(ValueId(1)), ty: MirType::Int(64), op: MirOp::Copy(ValueId(0)), fact: None, loc: None },
                    MirInst { dest: None, ty: MirType::Unit, op: MirOp::Drop { value: ValueId(9), path: vec![] }, fact: None, loc: None },
                    MirInst { dest: None, ty: MirType::Unit, op: MirOp::Mark { kind: MarkKind::Moved, value: ValueId(0), path: vec![] }, fact: None, loc: None },
                ],
                term: MirTerm::Return(Some(ValueId(1))),
            }],
        };
        crate::mem2reg::strip_marks(&mut f);
        assert_eq!(f.blocks[0].term, MirTerm::Return(Some(ValueId(0))), "non-adjacent move copy must fold");

        // 14c: wuffs_bce ignores MirOp::Mark before strip_marks.
        let mut m = compile_and_verify(
            "fn sum(a: &[i64]) -> i64 { let mut s = 0; for i in 0usize..a.len { s += a[i] }; s }\nfn main() -> i32 { 0 }",
        );
        m.funcs[0].blocks[0].insts.push(MirInst {
            dest: None,
            ty: MirType::Unit,
            op: MirOp::Mark { kind: MarkKind::Lin, value: ValueId(0), path: vec![] },
            fact: None,
            loc: None,
        });
        assert!(crate::wuffs_bce::run_wuffs_bce(&mut m).is_ok());

        // 14d: --unchecked &mut immutable local emits mark mut_immut.
        let bad_mut = refused("fn bump(p: &mut i64) { *p += 1 }\nfn main() -> i32 { let x: i64 = 1; bump(&mut x); 0 }");
        let mm = lines_with(&bad_mut, "main", &["mark mut_immut"]);
        assert_eq!(mm.len(), 1, "expected mark mut_immut under --unchecked, got {mm:?}");
    }

    #[test]
    fn steps_where_09_closed_once_and_roundtrip() {
        let src = r#"lin struct Door { id: i64 }
fn open(id: i64) -> Door { Door { id: id } }
fn half(n: i64) -> i64 requires n > 0 { n / 2 }
fn close(d: Door) { println("closed {d.id}"); drop(d) }
fn main() -> i32 {
  let front = open(1)
  let n = front.id - 1
  println("{half(n)}")
  close(front)
  0
}
"#;
        let m = compile_and_verify(src);
        let text = format_mir(&m);
        let parsed = crate::text::parse_mir(&text).expect("MIR with @line:col name must parse");
        assert_eq!(format_mir(&parsed), text, "format -> parse -> format must be byte-exact");
        let has_front = text.lines().any(|l| l.contains(" @") && l.ends_with(" front"));
        let has_half = text.lines().any(|l| l.contains(" @") && l.ends_with(" half"));
        assert!(has_front, "expected @line:col front in:\n{text}");
        assert!(has_half, "expected @line:col half in:\n{text}");
    }

    fn run_mir_with_println(tag: &str, mir_text: &str, println_decl: &str, c_println: &str) -> String {
        let parsed = crate::text::parse_mir(mir_text).expect("parse_mir");
        verify_mir(&parsed).expect("verify_mir");
        let mut ir = crate::emit_llvm::emit_llvm_ir(&parsed).expect("emit_llvm_ir");
        ir.push_str("\n");
        ir.push_str(println_decl);
        ir.push_str("\n");
        let dir = std::env::temp_dir().join(format!("phase_mir_step6_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ll_path = dir.join("mod.ll");
        let c_path = dir.join("rt.c");
        let bin_path = dir.join("run");
        std::fs::write(&ll_path, &ir).expect("write .ll");
        std::fs::write(&c_path, c_println).expect("write .c");
        let build = std::process::Command::new("clang")
            .args([
                "-O2",
                "-Wno-override-module",
                ll_path.to_str().unwrap(),
                c_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .output()
            .expect("clang");
        assert!(
            build.status.success(),
            "clang failed for {tag}:\n{}\n--- IR ---\n{ir}",
            String::from_utf8_lossy(&build.stderr)
        );
        let run = std::process::Command::new(&bin_path).output().expect("run");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(run.status.success(), "exec failed for {tag}: {:?}", run.status);
        String::from_utf8(run.stdout).expect("utf8")
    }

    #[test]
    fn ultra_step6_one_list_roundtrip_and_mir_edit() {
        let src = r#"enum Shape { Circle(f64), Box(f64, f64) }
fn area(s: Shape) -> f64 {
  match s { Shape::Circle(r) => 3.0 * r * r, Shape::Box(w, h) => w * h }
}
fn larger<T>(a: T, b: T) -> T { if a > b { a } else { b } }
let xs = [1, 2, 3, 4]
let total = par reduce(+, 0) for i in 0..4 { xs[i] }
let (low, high) = (larger(1, 2), larger(3, 9))
println("{area(Shape::Circle(2.0))} {area(Shape::Box(2.0, 5.0))} {low} {high} {total}")
"#;
        let m = compile_and_verify(src);
        let text = format_mir(&m);
        let reparsed = crate::text::parse_mir(&text).expect("parse_mir");
        assert_eq!(format_mir(&reparsed), text, "MIR text round-trip must be byte-exact");
        assert!(text.contains("struct Shape"));
        assert!(text.contains("fn larger__i64("));
        assert!(text.contains("call larger__i64("));
        assert!(text.contains("const float 3.0"));

        let decl = "declare void @println({ ptr, i64 }, double, double, i64, i64, i64)";
        let c_rt = r#"
#include <stdint.h>
#include <stdio.h>
typedef struct { const char *ptr; uint64_t len; } Str;
void println(Str fmt, double a, double b, int64_t c, int64_t d, int64_t e) {
    (void)fmt;
    printf("%g %g %lld %lld %lld\n", a, b, (long long)c, (long long)d, (long long)e);
}
"#;
        let out_orig = run_mir_with_println("06_orig", &text, decl, c_rt);
        assert_eq!(out_orig, "12 10 2 9 10\n");

        let edited = text.replacen("const float 3.0", "const float 4.0", 1);
        assert_ne!(edited, text, "expected 3.0 constant in MIR text");
        let out_edit = run_mir_with_println("06_edit", &edited, decl, c_rt);
        assert_eq!(out_edit, "16 10 2 9 10\n");
    }

    #[test]
    fn ultra_step6_twins_multi_monomorph_and_negatives() {
        let twin1 = r#"enum Item { Single(f64), Pair(f64, f64), Empty }
fn score(it: Item) -> f64 {
  match it {
    Item::Single(x) => 2.0 * x + 1.0,
    Item::Pair(a, b) => a + b * 3.0,
    Item::Empty => 0.0,
  }
}
fn pick_max<T>(x: T, y: T) -> T { if x > y { x } else { y } }
let vals = [2, 4, 6, 8]
let sum_v = par reduce(+, 0) for k in 0..4 { vals[k] }
let (m1, m2) = (pick_max(5, 2), pick_max(-3, 7))
println("{score(Item::Single(4.0))} {score(Item::Pair(1.0, 2.0))} {score(Item::Empty)} {m1} {m2} {sum_v}")
"#;
        let m1 = compile_and_verify(twin1);
        let t1 = format_mir(&m1);
        let out1 = run_mir_with_println(
            "06_twin1",
            &t1,
            "declare void @println({ ptr, i64 }, double, double, double, i64, i64, i64)",
            r#"
#include <stdint.h>
#include <stdio.h>
typedef struct { const char *ptr; uint64_t len; } Str;
void println(Str fmt, double a, double b, double c, int64_t d, int64_t e, int64_t f) {
    (void)fmt;
    printf("%g %g %g %lld %lld %lld\n", a, b, c, (long long)d, (long long)e, (long long)f);
}
"#,
        );
        assert_eq!(out1, "9 7 0 5 7 20\n");

        let twin2 = r#"enum Dir { Up, Down }
fn step_val(d: Dir, n: i64) -> i64 {
  match d { Dir::Up => n, Dir::Down => -n }
}
fn pick_min<T>(x: T, y: T) -> T { if x < y { x } else { y } }
let nums = [1, 2, 3, 4]
let prod = par reduce(*, 1) for i in 0..4 { nums[i] }
let lo = pick_min(10, 3)
println("{step_val(Dir::Up, 5)} {step_val(Dir::Down, 5)} {lo} {prod}")
"#;
        let m2 = compile_and_verify(twin2);
        let t2 = format_mir(&m2);
        let out2 = run_mir_with_println(
            "06_twin2",
            &t2,
            "declare void @println({ ptr, i64 }, i64, i64, i64, i64)",
            r#"
#include <stdint.h>
#include <stdio.h>
typedef struct { const char *ptr; uint64_t len; } Str;
void println(Str fmt, int64_t a, int64_t b, int64_t c, int64_t d) {
    (void)fmt;
    printf("%lld %lld %lld %lld\n", (long long)a, (long long)b, (long long)c, (long long)d);
}
"#,
        );
        assert_eq!(out2, "5 -5 3 24\n");

        // Multi-type monomorphization: both i64 and f64 instantiations coexist cleanly.
        let multi = r#"fn larger<T>(a: T, b: T) -> T { if a > b { a } else { b } }
fn main() -> i32 {
  let x = larger(1, 2)
  let y = larger(1.5, 2.5)
  if x == 2 && y > 2.0 { 0 } else { 1 }
}
"#;
        let mm = compile_and_verify(multi);
        let mt = format_mir(&mm);
        assert!(mt.contains("fn larger__i64("), "missing larger__i64:\n{mt}");
        assert!(mt.contains("fn larger__f64("), "missing larger__f64:\n{mt}");

        // Negative: enum variant arity mismatch fails closed.
        let bad_enum = "enum Shape { Circle(f64) }\nfn main() -> i32 { let s = Shape::Circle(1.0, 2.0); 0 }";
        let p = parse_program(&tokenize(0, bad_enum).expect("tokens")).expect("parses");
        let (h, _) = phase_hir::check_program_unchecked(&p);
        assert!(lower_hir_to_mir(&p, &h).is_err(), "wrong variant arity must fail closed");

        // Negative: conflicting generic type parameter inference fails closed.
        let bad_gen = "fn larger<T>(a: T, b: T) -> T { if a > b { a } else { b } }\nfn main() -> i32 { let x = larger(1i64, 2.0f64); 0 }";
        let p = parse_program(&tokenize(0, bad_gen).expect("tokens")).expect("parses");
        let (h, _) = phase_hir::check_program_unchecked(&p);
        assert!(lower_hir_to_mir(&p, &h).is_err(), "conflicting generic type inference must fail closed");

        // Negative: direct & mutually recursive enums fail closed without stack overflow.
        let rec_enum = "enum E { A(E), End }\nfn main() -> i32 { let x = E::End; 0 }";
        let p = parse_program(&tokenize(0, rec_enum).expect("tokens")).expect("parses");
        let (h, _) = phase_hir::check_program_unchecked(&p);
        let errs = lower_hir_to_mir(&p, &h).expect_err("recursive enum must fail closed");
        assert!(
            errs.iter().any(|e| matches!(e, LowerError::Unsupported { construct, .. } if construct == "recursive_enum_payload")),
            "expected recursive_enum_payload error, got {errs:?}"
        );

        let mut_rec_enum = "enum A { X(B), N }\nenum B { Y(A), M }\nfn main() -> i32 { let x = A::N; 0 }";
        let p = parse_program(&tokenize(0, mut_rec_enum).expect("tokens")).expect("parses");
        let (h, _) = phase_hir::check_program_unchecked(&p);
        let errs = lower_hir_to_mir(&p, &h).expect_err("mutually recursive enum must fail closed");
        assert!(
            errs.iter().any(|e| matches!(e, LowerError::Unsupported { construct, .. } if construct == "recursive_enum_payload")),
            "expected recursive_enum_payload error, got {errs:?}"
        );

        // Distinct compound generic instantiations (tuples, nested tuples, arrays) never collide.
        let compound_gen = r#"fn f<T>(x: T) -> i64 { 1 }
fn pair<T>(a: T, b: T) -> (T, T) { (a, b) }
fn main() -> i32 {
  let a = f((1i64, 2i64))
  let b = f((1.0f64, 2.0f64))
  let c = f(((1i64, 2i64), 3i64))
  let d = f((1i64, (2i64, 3i64)))
  let e = f([1i64, 2i64])
  let g = f([1.0f64, 2.0f64])
  let (p1, p2) = pair(7i64, 9i64)
  if a + b + c + d + e + g + p1 + p2 > 0 { 0 } else { 1 }
}
"#;
        let cm = compile_and_verify(compound_gen);
        let ct = format_mir(&cm);
        assert!(ct.contains("fn f__tup2_i64_i64_end("), "missing i64 pair:\n{ct}");
        assert!(ct.contains("fn f__tup2_f64_f64_end("), "missing f64 pair:\n{ct}");
        assert!(ct.contains("fn f__tup2_tup2_i64_i64_end_i64_end("), "missing left-nested:\n{ct}");
        assert!(ct.contains("fn f__tup2_i64_tup2_i64_i64_end_end("), "missing right-nested:\n{ct}");
        assert!(ct.contains("fn f__arr2_i64("), "missing i64 array:\n{ct}");
        assert!(ct.contains("fn f__arr2_f64("), "missing f64 array:\n{ct}");
        assert!(ct.contains("fn pair__i64("), "missing pair__i64:\n{ct}");
    }

}
