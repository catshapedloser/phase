use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ir::{MarkKind, BasicBlock, BlockId, MirFunc, MirInst, MirModule, MirOp, MirTerm, ValueId};
use crate::verify::{verify_mir, MirError};

/// Summary statistics produced by [`run_mem2reg`] / [`run_mem2reg_func`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mem2RegStats {
    pub slots_considered: usize,
    pub slots_promoted: usize,
    pub slots_kept: usize,
    pub loads_eliminated: usize,
    pub stores_eliminated: usize,
    pub phis_inserted: usize,
    pub trivial_phis_eliminated: usize,
}

impl Mem2RegStats {
    fn add_assign(&mut self, other: Mem2RegStats) {
        self.slots_considered += other.slots_considered;
        self.slots_promoted += other.slots_promoted;
        self.slots_kept += other.slots_kept;
        self.loads_eliminated += other.loads_eliminated;
        self.stores_eliminated += other.stores_eliminated;
        self.phis_inserted += other.phis_inserted;
        self.trivial_phis_eliminated += other.trivial_phis_eliminated;
    }
}

/// Run dominator-frontier `mem2reg` over every function in `module`, then
/// fail-closed verify the resulting module with [`verify_mir`].
pub fn run_mem2reg(module: &mut MirModule) -> Result<Mem2RegStats, Vec<MirError>> {
    let mut total = Mem2RegStats::default();
    for func in &mut module.funcs {
        let stats = run_mem2reg_func(func);
        total.add_assign(stats);
    }
    verify_mir(module)?;
    Ok(total)
}

/// Takes the marks out, for whoever builds or shortens the list, and the copies that only gave
/// a moved value a number of its own (even when other marks or drops sit between the copy and
/// the `mark moved`). The drops stay.
pub fn strip_marks(func: &mut MirFunc) {
    let mut same: BTreeMap<ValueId, ValueId> = BTreeMap::new();
    for bb in &mut func.blocks {
        let mut copies: BTreeMap<ValueId, ValueId> = BTreeMap::new();
        for inst in &bb.insts {
            if let (MirOp::Copy(from), Some(to)) = (&inst.op, inst.dest) {
                copies.insert(*from, to);
            } else if let MirOp::Mark { kind: MarkKind::Moved, value, path } = &inst.op {
                if path.is_empty() {
                    if let Some(to) = copies.remove(value) {
                        same.insert(to, *value);
                    }
                }
            }
        }
        bb.insts.retain(|i| {
            !matches!(i.op, MirOp::Mark { .. }) && !i.dest.is_some_and(|d| same.contains_key(&d))
        });
    }
    for bb in &mut func.blocks {
        for i in &mut bb.insts {
            rewrite_inst_uses(i, |v| resolve_subst(&same, v));
        }
        rewrite_term_uses(&mut bb.term, |v| resolve_subst(&same, v));
    }
}

/// Promote non-address-taken scalar `SlotAlloc`/`Load`/`Store` chains into
/// direct SSA values and `Phi` nodes in a single [`MirFunc`].
///
/// Address-taken, non-scalar, uninitialized-on-some-path, or unreachable-used
/// slots are left completely untouched.
pub fn run_mem2reg_func(func: &mut MirFunc) -> Mem2RegStats {
    strip_marks(func);
    let mut stats = Mem2RegStats::default();
    if func.blocks.is_empty() {
        return stats;
    }

    // 1. Build CFG, RPO, reachability, dominators, dominator tree, and dominance frontiers.
    let mut block_map: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (idx, bb) in func.blocks.iter().enumerate() {
        block_map.insert(bb.id, idx);
    }
    let entry = func.blocks[0].id;
    let rpo = compute_rpo(entry, func, &block_map);
    let reachable: BTreeSet<BlockId> = rpo.iter().copied().collect();

    let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for bb in &func.blocks {
        preds.entry(bb.id).or_default();
    }
    for bb in &func.blocks {
        for succ in bb.term.successors() {
            if block_map.contains_key(&succ) {
                let list = preds.entry(succ).or_default();
                if !list.contains(&bb.id) {
                    list.push(bb.id);
                }
            }
        }
    }

    let idom = compute_dominators(&rpo, &preds);
    let mut dom_children: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for &b in &rpo {
        dom_children.entry(b).or_default();
    }
    for (&node, &parent) in &idom {
        if node != parent {
            dom_children.entry(parent).or_default().push(node);
        }
    }
    for children in dom_children.values_mut() {
        children.sort();
    }

    let df = compute_dom_frontiers(&rpo, &preds, &reachable, &idom);

    // 2. Discover candidate SlotAlloc instructions.
    let mut all_slots: BTreeMap<ValueId, SlotInfo> = BTreeMap::new();
    let mut next_val_id: u32 = 0;
    for p in &func.params {
        next_val_id = next_val_id.max(p.id.0 + 1);
    }
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let Some(d) = inst.dest {
                next_val_id = next_val_id.max(d.0 + 1);
                if let MirOp::SlotAlloc { elem_ty } = &inst.op {
                    all_slots.insert(
                        d,
                        SlotInfo {
                            slot: d,
                            def_block: bb.id,
                            elem_ty: elem_ty.clone(),
                            promotable: elem_ty.is_scalar() && reachable.contains(&bb.id),
                            def_blocks: BTreeSet::new(),
                            use_blocks: BTreeSet::new(),
                        },
                    );
                }
            }
        }
    }

    stats.slots_considered = all_slots.len();
    if all_slots.is_empty() {
        // Still simplify any trivial existing Phis if present? Keep mem2reg focused on
        // promoted slots plus trivial Phis created or exposed by promotion.
        return stats;
    }

    // 3. Strictly filter out address-taken slots and slots accessed from unreachable blocks.
    for bb in &func.blocks {
        let is_reach = reachable.contains(&bb.id);
        for inst in &bb.insts {
            match &inst.op {
                MirOp::Load { ptr } => {
                    if let Some(info) = all_slots.get_mut(ptr) {
                        if !is_reach {
                            info.promotable = false;
                        } else {
                            info.use_blocks.insert(bb.id);
                        }
                    }
                }
                MirOp::Store { ptr, value } => {
                    // If a slot pointer is stored as a VALUE, its address escapes!
                    if let Some(info) = all_slots.get_mut(value) {
                        info.promotable = false;
                    }
                    if let Some(info) = all_slots.get_mut(ptr) {
                        if !is_reach {
                            info.promotable = false;
                        } else {
                            info.def_blocks.insert(bb.id);
                        }
                    }
                }
                other => {
                    for u in other.uses() {
                        if let Some(info) = all_slots.get_mut(&u) {
                            info.promotable = false;
                        }
                    }
                }
            }
        }
        for u in bb.term.uses() {
            if let Some(info) = all_slots.get_mut(&u) {
                info.promotable = false;
            }
        }
    }
    for c in &func.contracts {
        if let Some(target) = c.target {
            if let Some(info) = all_slots.get_mut(&target) {
                info.promotable = false;
            }
        }
    }

    // 4. For each still-promotable slot, compute definite-initialization availability
    // and liveness, and verify every Load and every needed Phi has a reaching Store.
    let mut promoted_slots: BTreeMap<ValueId, SlotPlan> = BTreeMap::new();
    for (slot_id, info) in &all_slots {
        if !info.promotable {
            stats.slots_kept += 1;
            continue;
        }
        match build_slot_plan(func, info, &rpo, &preds, &reachable, &df, &block_map) {
            Some(plan) => {
                promoted_slots.insert(*slot_id, plan);
            }
            None => {
                stats.slots_kept += 1;
            }
        }
    }

    if promoted_slots.is_empty() {
        return stats;
    }
    stats.slots_promoted = promoted_slots.len();

    // 5. Insert placeholder Phi nodes at iterated dominance frontier sites.
    // Map: (BlockId, phi_dest) -> slot_id, and per-block list of (phi_dest, slot_id).
    let mut phi_to_slot: BTreeMap<ValueId, ValueId> = BTreeMap::new();
    let mut block_inserted_phis: BTreeMap<BlockId, Vec<(ValueId, ValueId)>> = BTreeMap::new();

    for (&slot_id, plan) in &promoted_slots {
        for &bb_id in &plan.phi_blocks {
            let phi_dest = ValueId(next_val_id);
            next_val_id += 1;
            phi_to_slot.insert(phi_dest, slot_id);
            block_inserted_phis
                .entry(bb_id)
                .or_default()
                .push((phi_dest, slot_id));
            stats.phis_inserted += 1;
        }
    }

    for (bb_id, phis) in &block_inserted_phis {
        if let Some(&bidx) = block_map.get(bb_id) {
            let mut new_insts = Vec::with_capacity(phis.len() + func.blocks[bidx].insts.len());
            for &(phi_dest, slot_id) in phis {
                let elem_ty = all_slots[&slot_id].elem_ty.clone();
                new_insts.push(MirInst {
                    dest: Some(phi_dest),
                    ty: elem_ty,
                    op: MirOp::Phi(Vec::new()),
                    fact: None,
                    loc: None,
                });
            }
            new_insts.append(&mut func.blocks[bidx].insts);
            func.blocks[bidx].insts = new_insts;
        }
    }

    // 6. Dominator-tree pre-order DFS renaming pass.
    let mut stacks: BTreeMap<ValueId, Vec<ValueId>> = BTreeMap::new();
    for &slot_id in promoted_slots.keys() {
        stacks.insert(slot_id, Vec::new());
    }
    let mut subst: BTreeMap<ValueId, ValueId> = BTreeMap::new();
    let mut remove_insts: BTreeMap<BlockId, BTreeSet<usize>> = BTreeMap::new();

    let mut rename_ctx = RenameCtx {
        func,
        block_map: &block_map,
        dom_children: &dom_children,
        promoted_slots: &promoted_slots,
        phi_to_slot: &phi_to_slot,
        stacks: &mut stacks,
        subst: &mut subst,
        remove_insts: &mut remove_insts,
        loads_eliminated: 0,
        stores_eliminated: 0,
    };
    rename_block(entry, &mut rename_ctx);
    stats.loads_eliminated = rename_ctx.loads_eliminated;
    stats.stores_eliminated = rename_ctx.stores_eliminated;

    // 7. Apply SSA substitutions and strip eliminated SlotAlloc/Load/Store instructions.
    for bb in &mut func.blocks {
        let to_drop = remove_insts.get(&bb.id);
        let mut kept = Vec::with_capacity(bb.insts.len());
        for (idx, mut inst) in bb.insts.drain(..).enumerate() {
            if to_drop.is_some_and(|s| s.contains(&idx)) {
                continue;
            }
            rewrite_inst_uses(&mut inst, |v| resolve_subst(&subst, v));
            kept.push(inst);
        }
        bb.insts = kept;
        rewrite_term_uses(&mut bb.term, |v| resolve_subst(&subst, v));
    }
    for c in &mut func.contracts {
        if let Some(target) = &mut c.target {
            *target = resolve_subst(&subst, *target);
        }
    }

    // 8. Sort inserted Phi incoming edges deterministically by BlockId.
    for bb in &mut func.blocks {
        for inst in &mut bb.insts {
            if let MirOp::Phi(entries) = &mut inst.op {
                entries.sort_by_key(|(bid, _)| *bid);
            }
        }
    }

    // 9. Trivial-Phi elimination (Braun et al. fixpoint) + dead inserted-Phi cleanup.
    let inserted_phi_ids: BTreeSet<ValueId> = phi_to_slot.keys().copied().collect();
    stats.trivial_phis_eliminated =
        eliminate_trivial_and_dead_phis(func, &reachable, &inserted_phi_ids);

    stats
}

#[derive(Debug, Clone)]
struct SlotInfo {
    slot: ValueId,
    def_block: BlockId,
    elem_ty: crate::ir::MirType,
    promotable: bool,
    def_blocks: BTreeSet<BlockId>,
    use_blocks: BTreeSet<BlockId>,
}

#[derive(Debug, Clone)]
struct SlotPlan {
    phi_blocks: BTreeSet<BlockId>,
}

/// Build a safe promotion plan for `info`. Returns `None` (leaving the slot
/// untouched) if any Load or required Phi incoming edge lacks a definite
/// reaching Store.
fn build_slot_plan(
    func: &MirFunc,
    info: &SlotInfo,
    rpo: &[BlockId],
    preds: &BTreeMap<BlockId, Vec<BlockId>>,
    reachable: &BTreeSet<BlockId>,
    df: &BTreeMap<BlockId, BTreeSet<BlockId>>,
    block_map: &BTreeMap<BlockId, usize>,
) -> Option<SlotPlan> {
    let slot = info.slot;
    let entry = rpo[0];

    // Per-block summary for this slot:
    // - `needs_in`: block loads `slot` before any store to `slot` in that block.
    // - `has_store_after_alloc`: block ends with a store to `slot` (either after SlotAlloc or with no SlotAlloc).
    // - `alloc_without_store`: block allocates `slot` without storing to it afterward.
    let mut needs_in: BTreeMap<BlockId, bool> = BTreeMap::new();
    let mut kills_or_defines_before_load: BTreeMap<BlockId, bool> = BTreeMap::new();
    let mut has_store_out: BTreeMap<BlockId, bool> = BTreeMap::new();
    let mut kills_out: BTreeMap<BlockId, bool> = BTreeMap::new();

    for &bb_id in rpo {
        let bb = &func.blocks[block_map[&bb_id]];
        let mut seen_store = false;
        let mut seen_alloc = false;
        let mut block_needs_in = false;
        for inst in &bb.insts {
            if inst.dest == Some(slot) && matches!(inst.op, MirOp::SlotAlloc { .. }) {
                seen_alloc = true;
                seen_store = false;
            } else if let MirOp::Store { ptr, .. } = &inst.op {
                if *ptr == slot {
                    seen_store = true;
                }
            } else if let MirOp::Load { ptr } = &inst.op {
                if *ptr == slot && !seen_store {
                    if seen_alloc {
                        // Load directly after SlotAlloc before any Store -> uninitialized read!
                        return None;
                    }
                    block_needs_in = true;
                }
            }
        }
        needs_in.insert(bb_id, block_needs_in);
        kills_or_defines_before_load.insert(bb_id, seen_store || seen_alloc);
        has_store_out.insert(bb_id, seen_store);
        kills_out.insert(bb_id, seen_alloc && !seen_store);
    }

    // Forward greatest-fixpoint definite-availability analysis:
    // avail_in[entry] = false;
    // avail_in[b] = all reachable preds p of b have avail_out[p] == true;
    // avail_out[b] = if has_store_out[b] { true } else if kills_out[b] { false } else { avail_in[b] }.
    let mut avail_in: BTreeMap<BlockId, bool> = BTreeMap::new();
    let mut avail_out: BTreeMap<BlockId, bool> = BTreeMap::new();
    for &b in rpo {
        avail_in.insert(b, b != entry);
        let init_out = if has_store_out[&b] {
            true
        } else if kills_out[&b] {
            false
        } else {
            b != entry
        };
        avail_out.insert(b, init_out);
    }

    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo {
            let new_in = if b == entry {
                false
            } else {
                let mut all_ok = true;
                let mut had_pred = false;
                if let Some(ps) = preds.get(&b) {
                    for &p in ps {
                        if reachable.contains(&p) {
                            had_pred = true;
                            if !avail_out.get(&p).copied().unwrap_or(false) {
                                all_ok = false;
                                break;
                            }
                        }
                    }
                }
                had_pred && all_ok
            };
            let new_out = if has_store_out[&b] {
                true
            } else if kills_out[&b] {
                false
            } else {
                new_in
            };
            if avail_in[&b] != new_in || avail_out[&b] != new_out {
                avail_in.insert(b, new_in);
                avail_out.insert(b, new_out);
                changed = true;
            }
        }
    }

    // Every block that reads `slot` before writing it must have `slot` definitely initialized on entry.
    for &b in rpo {
        if needs_in[&b] && !avail_in[&b] {
            return None;
        }
    }

    // Backward liveness analysis for `slot` so we only place Phis where `slot` is live-in.
    let mut live_in: BTreeMap<BlockId, bool> = BTreeMap::new();
    let mut live_out: BTreeMap<BlockId, bool> = BTreeMap::new();
    for &b in rpo {
        live_in.insert(b, needs_in[&b]);
        live_out.insert(b, false);
    }
    let mut live_changed = true;
    while live_changed {
        live_changed = false;
        for &b in rpo.iter().rev() {
            let bb = &func.blocks[block_map[&b]];
            let new_out = bb
                .term
                .successors()
                .into_iter()
                .any(|s| reachable.contains(&s) && live_in.get(&s).copied().unwrap_or(false));
            let new_in = needs_in[&b] || (new_out && !kills_or_defines_before_load[&b]);
            if live_out[&b] != new_out || live_in[&b] != new_in {
                live_out.insert(b, new_out);
                live_in.insert(b, new_in);
                live_changed = true;
            }
        }
    }

    // Compute iterated dominance frontier IDF(def_blocks), filtered by live_in.
    let mut phi_blocks: BTreeSet<BlockId> = BTreeSet::new();
    let mut worklist: VecDeque<BlockId> = info.def_blocks.iter().copied().collect();
    let mut in_worklist: BTreeSet<BlockId> = info.def_blocks.clone();

    while let Some(b) = worklist.pop_front() {
        if let Some(frontier) = df.get(&b) {
            for &y in frontier {
                if !live_in.get(&y).copied().unwrap_or(false) {
                    continue;
                }
                if y == info.def_block {
                    // Slot is re-allocated in `y`; cannot place a Phi before SlotAlloc.
                    return None;
                }
                if !avail_in.get(&y).copied().unwrap_or(false) {
                    // At least one reachable predecessor of `y` does not initialize `slot`.
                    return None;
                }
                if phi_blocks.insert(y) && in_worklist.insert(y) {
                    worklist.push_back(y);
                }
            }
        }
    }

    Some(SlotPlan { phi_blocks })
}

struct RenameCtx<'a> {
    func: &'a mut MirFunc,
    block_map: &'a BTreeMap<BlockId, usize>,
    dom_children: &'a BTreeMap<BlockId, Vec<BlockId>>,
    promoted_slots: &'a BTreeMap<ValueId, SlotPlan>,
    phi_to_slot: &'a BTreeMap<ValueId, ValueId>,
    stacks: &'a mut BTreeMap<ValueId, Vec<ValueId>>,
    subst: &'a mut BTreeMap<ValueId, ValueId>,
    remove_insts: &'a mut BTreeMap<BlockId, BTreeSet<usize>>,
    loads_eliminated: usize,
    stores_eliminated: usize,
}

fn rename_block(bb_id: BlockId, ctx: &mut RenameCtx<'_>) {
    let saved_depths: Vec<(ValueId, usize)> = ctx
        .stacks
        .iter()
        .map(|(&slot, st)| (slot, st.len()))
        .collect();

    let bidx = ctx.block_map[&bb_id];
    let inst_len = ctx.func.blocks[bidx].insts.len();
    for idx in 0..inst_len {
        let inst = &ctx.func.blocks[bidx].insts[idx];
        match &inst.op {
            MirOp::Phi(_) => {
                if let Some(dest) = inst.dest {
                    if let Some(&slot) = ctx.phi_to_slot.get(&dest) {
                        ctx.stacks.get_mut(&slot).expect("slot stack").push(dest);
                    }
                }
            }
            MirOp::SlotAlloc { .. } => {
                if let Some(dest) = inst.dest {
                    if ctx.promoted_slots.contains_key(&dest) {
                        ctx.remove_insts.entry(bb_id).or_default().insert(idx);
                    }
                }
            }
            MirOp::Load { ptr } => {
                if ctx.promoted_slots.contains_key(ptr) {
                    if let Some(dest) = inst.dest {
                        let current_val = *ctx
                            .stacks
                            .get(ptr)
                            .and_then(|s| s.last())
                            .expect("definite-init guarantees reaching value for promoted load");
                        ctx.subst.insert(dest, current_val);
                        ctx.remove_insts.entry(bb_id).or_default().insert(idx);
                        ctx.loads_eliminated += 1;
                    }
                }
            }
            MirOp::Store { ptr, value } => {
                if ctx.promoted_slots.contains_key(ptr) {
                    let resolved = resolve_subst(ctx.subst, *value);
                    ctx.stacks.get_mut(ptr).expect("slot stack").push(resolved);
                    ctx.remove_insts.entry(bb_id).or_default().insert(idx);
                    ctx.stores_eliminated += 1;
                }
            }
            _ => {}
        }
    }

    // Populate incoming edges for our newly inserted Phis in CFG successors.
    let succs = ctx.func.blocks[bidx].term.successors();
    for succ in succs {
        if let Some(&sidx) = ctx.block_map.get(&succ) {
            for inst in &mut ctx.func.blocks[sidx].insts {
                if let MirOp::Phi(entries) = &mut inst.op {
                    if let Some(dest) = inst.dest {
                        if let Some(&slot) = ctx.phi_to_slot.get(&dest) {
                            let val = *ctx
                                .stacks
                                .get(&slot)
                                .and_then(|s| s.last())
                                .expect("definite-init guarantees reaching value for promoted phi");
                            if !entries.iter().any(|(pred_bb, _)| *pred_bb == bb_id) {
                                entries.push((bb_id, val));
                            }
                        }
                    }
                } else {
                    break;
                }
            }
        }
    }

    // Recurse on dominator-tree children in deterministic BlockId order.
    let children = ctx
        .dom_children
        .get(&bb_id)
        .cloned()
        .unwrap_or_default();
    for child in children {
        rename_block(child, ctx);
    }

    // Restore stacks on exit from this dominator subtree.
    for (slot, depth) in saved_depths {
        ctx.stacks.get_mut(&slot).expect("slot stack").truncate(depth);
    }
}

fn eliminate_trivial_and_dead_phis(
    func: &mut MirFunc,
    reachable: &BTreeSet<BlockId>,
    inserted_phi_ids: &BTreeSet<ValueId>,
) -> usize {
    let mut eliminated = 0usize;
    loop {
        let mut replacements: BTreeMap<ValueId, ValueId> = BTreeMap::new();
        let mut dead_phis: BTreeSet<ValueId> = BTreeSet::new();

        // Count uses of all SSA values across instructions, terminators, and contracts.
        let mut use_counts: BTreeMap<ValueId, usize> = BTreeMap::new();
        for bb in &func.blocks {
            for inst in &bb.insts {
                for u in inst.op.uses() {
                    if Some(u) != inst.dest {
                        *use_counts.entry(u).or_insert(0) += 1;
                    }
                }
            }
            for u in bb.term.uses() {
                *use_counts.entry(u).or_insert(0) += 1;
            }
        }
        for c in &func.contracts {
            if let Some(t) = c.target {
                *use_counts.entry(t).or_insert(0) += 1;
            }
        }

        for bb in &func.blocks {
            if !reachable.contains(&bb.id) {
                continue;
            }
            for inst in &bb.insts {
                let MirOp::Phi(entries) = &inst.op else {
                    break;
                };
                let Some(dest) = inst.dest else {
                    continue;
                };
                if inserted_phi_ids.contains(&dest)
                    && use_counts.get(&dest).copied().unwrap_or(0) == 0
                {
                    dead_phis.insert(dest);
                    continue;
                }
                if let Some(unique_val) = trivial_phi_target(dest, entries) {
                    replacements.insert(dest, unique_val);
                }
            }
        }

        if replacements.is_empty() && dead_phis.is_empty() {
            break;
        }

        for bb in &mut func.blocks {
            bb.insts.retain(|inst| {
                let Some(d) = inst.dest else {
                    return true;
                };
                if replacements.contains_key(&d) || dead_phis.contains(&d) {
                    eliminated += 1;
                    false
                } else {
                    true
                }
            });
            for inst in &mut bb.insts {
                rewrite_inst_uses(inst, |v| resolve_subst(&replacements, v));
            }
            rewrite_term_uses(&mut bb.term, |v| resolve_subst(&replacements, v));
        }
        for c in &mut func.contracts {
            if let Some(t) = &mut c.target {
                *t = resolve_subst(&replacements, *t);
            }
        }
    }
    eliminated
}

fn trivial_phi_target(dest: ValueId, entries: &[(BlockId, ValueId)]) -> Option<ValueId> {
    let mut unique: Option<ValueId> = None;
    for &(_, v) in entries {
        if v == dest {
            continue;
        }
        match unique {
            None => unique = Some(v),
            Some(prev) if prev == v => {}
            Some(_) => return None,
        }
    }
    unique
}

fn resolve_subst(subst: &BTreeMap<ValueId, ValueId>, mut v: ValueId) -> ValueId {
    let mut hops = 0usize;
    let max_hops = subst.len().saturating_add(1);
    while let Some(&next) = subst.get(&v) {
        if next == v || hops >= max_hops {
            break;
        }
        v = next;
        hops += 1;
    }
    v
}

pub(crate) fn rewrite_inst_uses(inst: &mut MirInst, mut f: impl FnMut(ValueId) -> ValueId) {
    match &mut inst.op {
        MirOp::Const(_)
        | MirOp::SlotAlloc { .. }
        | MirOp::RegionEnter { .. }
        | MirOp::RegionExit { .. } => {}
        MirOp::Copy(v)
        | MirOp::UnOp { operand: v, .. }
        | MirOp::Cast { value: v, .. }
        | MirOp::Load { ptr: v }
        | MirOp::FieldGet { base: v, .. }
        | MirOp::FieldAddr { base: v, .. }
        | MirOp::SliceView { base: v, .. }
        | MirOp::Assert { cond: v, .. }
        | MirOp::AssumeFact { value: v, .. }
        | MirOp::Drop { value: v, .. }
        | MirOp::Mark { value: v, .. } => {
            *v = f(*v);
        }
        MirOp::Phi(entries) => {
            for (_, v) in entries.iter_mut() {
                *v = f(*v);
            }
        }
        MirOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            *cond = f(*cond);
            *then_val = f(*then_val);
            *else_val = f(*else_val);
        }
        MirOp::BinOp { lhs, rhs, .. } => {
            *lhs = f(*lhs);
            *rhs = f(*rhs);
        }
        MirOp::Store { ptr, value } => {
            *ptr = f(*ptr);
            *value = f(*value);
        }
        MirOp::MakeAggregate { elems, .. } => {
            for e in elems.iter_mut() {
                *e = f(*e);
            }
        }
        MirOp::IndexGet { base, index, .. } | MirOp::IndexAddr { base, index, .. } => {
            *base = f(*base);
            *index = f(*index);
        }
        MirOp::IndexSet {
            base, index, value, ..
        } => {
            *base = f(*base);
            *index = f(*index);
            *value = f(*value);
        }
        MirOp::RegionAlloc { count, init, .. } => {
            *count = f(*count);
            if let Some(iv) = init {
                *iv = f(*iv);
            }
        }
        MirOp::Call { args, .. } | MirOp::Intrinsic { args, .. } => {
            for a in args.iter_mut() {
                *a = f(*a);
            }
        }
        MirOp::ParFor {
            start,
            end,
            captures,
            ..
        } => {
            *start = f(*start);
            *end = f(*end);
            for c in captures.iter_mut() {
                *c = f(*c);
            }
        }
    }
}

pub(crate) fn rewrite_term_uses(term: &mut MirTerm, mut f: impl FnMut(ValueId) -> ValueId) {
    match term {
        MirTerm::Branch { cond, .. } => *cond = f(*cond),
        MirTerm::Return(Some(v)) => *v = f(*v),
        MirTerm::Goto { .. }
        | MirTerm::Return(None)
        | MirTerm::Trap { .. }
        | MirTerm::Unreachable => {}
    }
}

pub(crate) fn compute_rpo(
    entry: BlockId,
    func: &MirFunc,
    block_map: &BTreeMap<BlockId, usize>,
) -> Vec<BlockId> {
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::new();
    let mut stack: Vec<(BlockId, bool)> = vec![(entry, false)];

    while let Some((bb_id, expanded)) = stack.pop() {
        if expanded {
            postorder.push(bb_id);
            continue;
        }
        if !visited.insert(bb_id) {
            continue;
        }
        stack.push((bb_id, true));
        if let Some(&idx) = block_map.get(&bb_id) {
            let succs = func.blocks[idx].term.successors();
            for succ in succs.into_iter().rev() {
                if block_map.contains_key(&succ) && !visited.contains(&succ) {
                    stack.push((succ, false));
                }
            }
        }
    }

    postorder.reverse();
    postorder
}

fn compute_dominators(
    rpo: &[BlockId],
    preds: &BTreeMap<BlockId, Vec<BlockId>>,
) -> BTreeMap<BlockId, BlockId> {
    let mut rpo_num: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, &bb) in rpo.iter().enumerate() {
        rpo_num.insert(bb, i);
    }

    let mut idom: BTreeMap<BlockId, BlockId> = BTreeMap::new();
    let Some(&entry) = rpo.first() else {
        return idom;
    };
    idom.insert(entry, entry);

    let intersect = |mut b1: BlockId, mut b2: BlockId, idom: &BTreeMap<BlockId, BlockId>| {
        while b1 != b2 {
            while rpo_num[&b1] > rpo_num[&b2] {
                b1 = idom[&b1];
            }
            while rpo_num[&b2] > rpo_num[&b1] {
                b2 = idom[&b2];
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &bb in &rpo[1..] {
            let Some(bb_preds) = preds.get(&bb) else {
                continue;
            };
            let mut new_idom: Option<BlockId> = None;
            for &p in bb_preds {
                if idom.contains_key(&p) {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom),
                    });
                }
            }
            if let Some(d) = new_idom {
                if idom.get(&bb) != Some(&d) {
                    idom.insert(bb, d);
                    changed = true;
                }
            }
        }
    }

    idom
}

fn compute_dom_frontiers(
    rpo: &[BlockId],
    preds: &BTreeMap<BlockId, Vec<BlockId>>,
    reachable: &BTreeSet<BlockId>,
    idom: &BTreeMap<BlockId, BlockId>,
) -> BTreeMap<BlockId, BTreeSet<BlockId>> {
    let mut df: BTreeMap<BlockId, BTreeSet<BlockId>> = BTreeMap::new();
    for &b in rpo {
        let rpreds: Vec<BlockId> = preds
            .get(&b)
            .map(|ps| {
                ps.iter()
                    .copied()
                    .filter(|p| reachable.contains(p))
                    .collect()
            })
            .unwrap_or_default();
        if rpreds.len() >= 2 {
            let Some(&b_idom) = idom.get(&b) else {
                continue;
            };
            for p in rpreds {
                let mut runner = p;
                while runner != b_idom {
                    df.entry(runner).or_default().insert(b);
                    let Some(&parent) = idom.get(&runner) else {
                        break;
                    };
                    if parent == runner {
                        break;
                    }
                    runner = parent;
                }
            }
        }
    }
    df
}

#[allow(dead_code)]
fn count_slots(blocks: &[BasicBlock]) -> usize {
    blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter(|i| matches!(i.op, MirOp::SlotAlloc { .. }))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ConstVal, MirParam, MirType, ParamMode};
    use crate::lower::lower_hir_to_mir;
    use crate::text::{format_mir, parse_mir};
    use phase_hir::check_program;
    use phase_lexer::tokenize;
    use phase_parser::parse_program;

    fn lower_and_mem2reg(src: &str) -> (MirModule, Mem2RegStats) {
        let toks = tokenize(0, src).expect("tokenize");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let mut mir = lower_hir_to_mir(&prog, &hir).expect("lower");
        verify_mir(&mir).expect("pre-mem2reg verify");
        let stats = run_mem2reg(&mut mir).expect("mem2reg + post-verify");
        let text = format_mir(&mir);
        let reparsed = parse_mir(&text).expect("reparse after mem2reg");
        assert_eq!(reparsed, mir);
        verify_mir(&reparsed).expect("verify reparsed");
        (mir, stats)
    }

    #[test]
    fn mem2reg_promotes_straight_line_and_loop_slots() {
        let (mir, stats) = lower_and_mem2reg(
            r#"
fn sum_squares(n: i64) -> i64 {
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < n {
        acc += i * i
        i += 1
    }
    acc
}
"#,
        );
        assert_eq!(stats.slots_considered, 2);
        assert_eq!(stats.slots_promoted, 2);
        assert_eq!(stats.slots_kept, 0);
        assert!(stats.loads_eliminated >= 4);
        assert!(stats.stores_eliminated >= 4);
        assert!(stats.phis_inserted >= 2);
        assert_eq!(count_slots(&mir.funcs[0].blocks), 0);
        let phis = mir.funcs[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter(|i| matches!(i.op, MirOp::Phi(_)))
            .count();
        assert_eq!(phis, 2, "expected 2 loop-carried Phi nodes for i and acc");
    }

    #[test]
    fn mem2reg_diamond_and_trivial_phi_elimination() {
        let (mir, stats) = lower_and_mem2reg(
            r#"
fn diamond_same(flag: bool, x: i64) -> i64 {
    let mut a: i64 = x
    let mut b: i64 = 0
    if flag {
        a = x
        b = 10
    } else {
        a = x
        b = 20
    }
    a + b
}
"#,
        );
        assert_eq!(stats.slots_promoted, 2);
        assert_eq!(stats.slots_kept, 0);
        assert!(
            stats.trivial_phis_eliminated >= 1,
            "expected trivial phi elimination for `a`, got {stats:?}"
        );
        assert_eq!(count_slots(&mir.funcs[0].blocks), 0);
        let phis = mir.funcs[0]
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter(|i| matches!(i.op, MirOp::Phi(_)))
            .count();
        assert_eq!(phis, 1, "only `b` should retain a non-trivial Phi");
    }

    #[test]
    fn mem2reg_preserves_address_taken_slot_safely() {
        let (mir, stats) = lower_and_mem2reg(
            r#"
fn inc_ref(p: &mut i64) {
    *p += 1
}

fn caller(x: i64) -> i64 {
    let mut taken: i64 = x
    let mut local: i64 = 5
    inc_ref(&mut taken)
    local += taken
    local
}
"#,
        );
        let caller = mir
            .funcs
            .iter()
            .find(|f| f.name == "caller")
            .expect("caller");
        assert_eq!(count_slots(&caller.blocks), 1, "address-taken slot must remain");
        assert_eq!(stats.slots_promoted, 1, "non-address-taken `local` promoted");
        assert_eq!(stats.slots_kept, 1, "address-taken `taken` kept");
    }

    #[test]
    fn mem2reg_keeps_partially_uninitialized_slot_fail_closed() {
        // Construct MIR where bb0 allocates %1 without storing; bb1 stores, bb2 does not,
        // and bb3 loads %1. Must fail closed and leave slot untouched!
        let mut module = MirModule::new("uninit");
        module.funcs.push(MirFunc {
            name: "partial".to_string(),
            attrs: vec![],
            params: vec![MirParam {
                id: ValueId(0),
                name: "cond".to_string(),
                ty: MirType::Bool,
                mode: ParamMode::Let,
                fact: None,
            }],
            ret_type: MirType::Int(64),
            contracts: vec![],
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    insts: vec![MirInst {
                        dest: Some(ValueId(1)),
                        ty: MirType::ptr(true, MirType::Int(64)),
                        op: MirOp::SlotAlloc {
                            elem_ty: MirType::Int(64),
                        },
                        fact: None,
                        loc: None,
                    }],
                    term: MirTerm::Branch {
                        cond: ValueId(0),
                        then_bb: BlockId(1),
                        else_bb: BlockId(2),
                    },
                },
                BasicBlock {
                    id: BlockId(1),
                    insts: vec![
                        MirInst {
                            dest: Some(ValueId(2)),
                            ty: MirType::Int(64),
                            op: MirOp::Const(ConstVal::Int(7)),
                            fact: None,
                            loc: None,
                        },
                        MirInst {
                            dest: None,
                            ty: MirType::Unit,
                            op: MirOp::Store {
                                ptr: ValueId(1),
                                value: ValueId(2),
                            },
                            fact: None,
                            loc: None,
                        },
                    ],
                    term: MirTerm::Goto { target: BlockId(3) },
                },
                BasicBlock {
                    id: BlockId(2),
                    insts: vec![],
                    term: MirTerm::Goto { target: BlockId(3) },
                },
                BasicBlock {
                    id: BlockId(3),
                    insts: vec![MirInst {
                        dest: Some(ValueId(3)),
                        ty: MirType::Int(64),
                        op: MirOp::Load { ptr: ValueId(1) },
                        fact: None,
                        loc: None,
                    }],
                    term: MirTerm::Return(Some(ValueId(3))),
                },
            ],
        });
        verify_mir(&module).expect("valid input");
        let stats = run_mem2reg(&mut module).expect("must succeed leaving uninit slot untouched");
        assert_eq!(stats.slots_promoted, 0);
        assert_eq!(stats.slots_kept, 1);
        assert_eq!(count_slots(&module.funcs[0].blocks), 1);
    }

    #[test]
    fn mem2reg_handles_nested_loops_and_mut_param() {
        let (mir, stats) = lower_and_mem2reg(
            r#"
fn nested(mut x: i64, rows: i64, cols: i64) -> i64 {
    let mut r: i64 = 0
    while r < rows {
        let mut c: i64 = 0
        while c < cols {
            x += r + c
            c += 1
        }
        r += 1
    }
    x
}
"#,
        );
        assert_eq!(stats.slots_considered, 3);
        assert_eq!(stats.slots_promoted, 3);
        assert_eq!(stats.slots_kept, 0);
        assert_eq!(count_slots(&mir.funcs[0].blocks), 0);
    }

    #[test]
    fn mem2reg_keeps_slot_whose_address_is_stored_into_another_slot() {
        // Negative address-taken test: storing %slot_a's pointer as a value into %slot_ptr
        // escapes %slot_a's address, so %slot_a MUST NOT be promoted!
        let mut module = MirModule::new("escape");
        module.funcs.push(MirFunc {
            name: "escape_store".to_string(),
            attrs: vec![],
            params: vec![MirParam {
                id: ValueId(0),
                name: "x".to_string(),
                ty: MirType::Int(64),
                mode: ParamMode::Let,
                fact: None,
            }],
            ret_type: MirType::Int(64),
            contracts: vec![],
            blocks: vec![BasicBlock {
                id: BlockId(0),
                insts: vec![
                    MirInst {
                        dest: Some(ValueId(1)),
                        ty: MirType::ptr(true, MirType::Int(64)),
                        op: MirOp::SlotAlloc {
                            elem_ty: MirType::Int(64),
                        },
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: None,
                        ty: MirType::Unit,
                        op: MirOp::Store {
                            ptr: ValueId(1),
                            value: ValueId(0),
                        },
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: Some(ValueId(2)),
                        ty: MirType::ptr(true, MirType::ptr(true, MirType::Int(64))),
                        op: MirOp::SlotAlloc {
                            elem_ty: MirType::ptr(true, MirType::Int(64)),
                        },
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: None,
                        ty: MirType::Unit,
                        op: MirOp::Store {
                            ptr: ValueId(2),
                            value: ValueId(1),
                        },
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: Some(ValueId(3)),
                        ty: MirType::ptr(true, MirType::Int(64)),
                        op: MirOp::Load { ptr: ValueId(2) },
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: Some(ValueId(4)),
                        ty: MirType::Int(64),
                        op: MirOp::Load { ptr: ValueId(3) },
                        fact: None,
                        loc: None,
                    },
                ],
                term: MirTerm::Return(Some(ValueId(4))),
            }],
        });
        verify_mir(&module).expect("valid escape input");
        let stats = run_mem2reg(&mut module).expect("mem2reg");
        // %2 (slot holding pointer) is itself non-address-taken and scalar (Ptr), so %2 promotes,
        // while %1 (whose address was stored into %2) MUST be kept!
        assert_eq!(stats.slots_considered, 2);
        assert_eq!(stats.slots_promoted, 1);
        assert_eq!(stats.slots_kept, 1);
        assert_eq!(count_slots(&module.funcs[0].blocks), 1);
    }
}
