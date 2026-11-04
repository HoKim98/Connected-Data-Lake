use super::*;

#[derive(Clone, Default, Debug, Eq, Hash, PartialEq)]
struct Bytes(Vec<(u64, u64)>);

impl Bytes {
    fn range(start: u64, end: u64) -> Self {
        Self(if start < end {
            vec![(start, end)]
        } else {
            Vec::new()
        })
    }

    fn union(&self, other: &Self) -> Self {
        let mut spans = self.0.clone();
        spans.extend_from_slice(&other.0);
        spans.sort_unstable();
        let mut result: Vec<(u64, u64)> = Vec::new();
        for (start, end) in spans {
            if let Some(last) = result.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                result.push((start, end));
            }
        }
        Self(result)
    }

    fn intersection(&self, other: &Self) -> Self {
        let mut result = Vec::new();
        for &(a, b) in &self.0 {
            for &(c, d) in &other.0 {
                if a.max(c) < b.min(d) {
                    result.push((a.max(c), b.min(d)));
                }
            }
        }
        Self(result)
    }

    fn remove(&self, start: u64, end: u64) -> Self {
        let mut result = Vec::new();
        for &(a, b) in &self.0 {
            if b <= start || a >= end {
                result.push((a, b));
            } else {
                if a < start {
                    result.push((a, start));
                }
                if b > end {
                    result.push((end, b));
                }
            }
        }
        Self(result)
    }

    fn slice(&self, start: u64, size: u64) -> Self {
        Self(
            self.intersection(&Self::range(start, start.saturating_add(size)))
                .0
                .into_iter()
                .map(|(a, b)| (a - start, b - start))
                .collect(),
        )
    }

    fn shift(&self, offset: u64) -> Self {
        Self(
            self.0
                .iter()
                .filter_map(|&(a, b)| {
                    Some((a.checked_add(offset)?, b.checked_add(offset)?))
                })
                .collect(),
        )
    }

    fn covers(&self, other: &Self) -> bool {
        self.intersection(other) == *other
    }
}

#[derive(Clone, Default, Debug, Eq, Hash, PartialEq)]
struct Initialized<'tcx> {
    certain: Bytes,
    possible: Bytes,
    enums: Vec<EnumBytes<'tcx>>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct VariantBytes {
    variant: rustc_abi::VariantIdx,
    certain: Bytes,
    possible: Bytes,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct EnumBytes<'tcx> {
    offset: u64,
    size: u64,
    ty: Ty<'tcx>,
    variants: Vec<VariantBytes>,
}

impl EnumBytes<'_> {
    fn meet(&self, other: &Self) -> Self {
        let mut variants = self.variants.clone();
        for incoming in &other.variants {
            if let Some(held) = variants
                .iter_mut()
                .find(|held| held.variant == incoming.variant)
            {
                held.certain = held.certain.intersection(&incoming.certain);
                held.possible = held.possible.union(&incoming.possible);
            } else {
                variants.push(incoming.clone());
            }
        }
        variants.sort_unstable_by_key(|variant| variant.variant);
        Self {
            variants,
            ..self.clone()
        }
    }
}

impl<'tcx> Open for Initialized<'tcx> {
    fn open() -> Self {
        Self::default()
    }
}

impl<'tcx> Initialized<'tcx> {
    fn known(bytes: Bytes) -> Self {
        Self {
            certain: bytes.clone(),
            possible: bytes,
            enums: Vec::new(),
        }
    }

    fn unknown(size: u64) -> Self {
        Self {
            certain: Bytes::default(),
            possible: Bytes::range(0, size),
            enums: Vec::new(),
        }
    }

    fn meet(&self, other: &Self) -> Self {
        Self {
            certain: self.certain.intersection(&other.certain),
            possible: self.possible.union(&other.possible),
            enums: self
                .enums
                .iter()
                .filter_map(|held| {
                    let incoming = other.enums.iter().find(|incoming| {
                        held.offset == incoming.offset
                            && held.size == incoming.size
                            && held.ty == incoming.ty
                    })?;
                    Some(held.meet(incoming))
                })
                .collect(),
        }
    }

    fn slice(&self, start: u64, size: u64) -> Self {
        Self {
            certain: self.certain.slice(start, size),
            possible: self.possible.slice(start, size),
            enums: self
                .enums
                .iter()
                .filter_map(|value| {
                    (value.offset >= start
                        && value.offset.checked_add(value.size)?
                            <= start.checked_add(size)?)
                    .then(|| EnumBytes {
                        offset: value.offset - start,
                        ..value.clone()
                    })
                })
                .collect(),
        }
    }

    fn write(&mut self, start: u64, size: u64, value: &Self) {
        self.enums.retain(|value| {
            value.offset >= start.saturating_add(size)
                || value.offset.saturating_add(value.size) <= start
        });
        self.enums
            .extend(value.slice(0, size).enums.into_iter().map(|value| {
                EnumBytes {
                    offset: value.offset + start,
                    ..value
                }
            }));
        self.certain = self
            .certain
            .remove(start, start.saturating_add(size))
            .union(&value.certain.slice(0, size).shift(start));
        self.possible = self
            .possible
            .remove(start, start.saturating_add(size))
            .union(&value.possible.slice(0, size).shift(start));
    }

    fn select(
        &mut self,
        offset: u64,
        ty: Ty<'tcx>,
        variant: rustc_abi::VariantIdx,
    ) -> bool {
        let Some(value) = self
            .enums
            .iter_mut()
            .find(|value| value.offset == offset && value.ty == ty)
        else {
            return false;
        };
        let Some(selected) = value
            .variants
            .iter()
            .find(|held| held.variant == variant)
            .cloned()
        else {
            return false;
        };
        value.variants = vec![selected.clone()];
        self.certain = self
            .certain
            .remove(offset, offset + value.size)
            .union(&selected.certain.shift(offset));
        self.possible = self
            .possible
            .remove(offset, offset + value.size)
            .union(&selected.possible.shift(offset));
        true
    }
}

#[derive(Clone, Eq, PartialEq)]
struct State<'tcx> {
    locals: Locals<Initialized<'tcx>>,
    arguments: Vec<Initialized<'tcx>>,
    globals: Globals<'tcx>,
}

impl<'tcx> State<'tcx> {
    fn meet(&mut self, other: &Self, tcx: TyCtxt<'tcx>) -> bool {
        let mut changed = self.locals.join(&other.locals, Initialized::meet);
        for (current, incoming) in
            self.arguments.iter_mut().zip(&other.arguments)
        {
            let next = current.meet(incoming);
            changed |= next != *current;
            *current = next;
        }
        changed |= self.globals.meet(&other.globals, tcx);
        changed
    }
}

/// Mutable static values stay open, while their declared representation
/// establishes the initialized bytes at a Rust entry boundary. Explicit
/// writes and callees carry changes to those bytes independently of values.
#[derive(Clone, Default, Eq, Hash, PartialEq)]
struct Globals<'tcx> {
    bytes: Vec<(DefId, Initialized<'tcx>)>,
    open: bool,
}

impl<'tcx> Globals<'tcx> {
    fn mutable(tcx: TyCtxt<'tcx>, id: DefId) -> bool {
        tcx.is_mutable_static(id) || !tcx.type_of(id).instantiate_identity()
            .skip_norm_wip().is_freeze(tcx, ty::TypingEnv::fully_monomorphized())
    }

    fn get(&self, tcx: TyCtxt<'tcx>, id: DefId) -> Initialized<'tcx> {
        self.bytes.iter().find(|(held, _)| *held == id).map(|(_, bytes)| bytes.clone()).unwrap_or_else(|| {
            let ty = tcx.type_of(id).instantiate_identity().skip_norm_wip();
            if self.open || tcx.is_foreign_item(id) {
                Initialized::unknown(memory_layout(tcx, ty).map_or(0, |layout| layout.bytes))
            } else {
                typed_value(tcx, ty)
            }
        })
    }

    fn meet(&mut self, other: &Self, tcx: TyCtxt<'tcx>) -> bool {
        let mut next = Self { bytes: Default::default(), open: self.open || other.open };
        for (id, _) in self.bytes.iter().chain(&other.bytes) {
            next.set(*id, self.get(tcx, *id).meet(&other.get(tcx, *id)));
        }
        let changed = *self != next;
        *self = next;
        changed
    }

    fn set(&mut self, id: DefId, bytes: Initialized<'tcx>) {
        let key = |id: DefId| (id.krate.as_u32(), id.index.as_u32());
        match self.bytes.binary_search_by_key(&key(id), |(id, _)| key(*id)) {
            Ok(at) => self.bytes[at].1 = bytes,
            Err(at) => self.bytes.insert(at, (id, bytes)),
        }
    }

    fn forget(&mut self) {
        self.bytes.clear();
        self.open = true;
    }
}

#[derive(Clone, Copy)]
enum Storage {
    Local(Local),
    Argument(usize),
    Constant(AllocId),
    Static(DefId),
}

#[derive(Clone, Copy)]
struct Area {
    storage: Storage,
    start: u64,
    size: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Issue {
    pub(super) span: Span,
    pub(super) certain: bool,
    pub(super) capabilities: u32,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct Inputs<'tcx> {
    provenance: Vec<MemoryProvenance>,
    bytes: Vec<Initialized<'tcx>>,
    values: Vec<Initialized<'tcx>>,
    aliases: Vec<usize>,
    globals: Globals<'tcx>,
}

#[derive(Clone)]
struct Outcome<'tcx> {
    returns: bool,
    arguments: Vec<Initialized<'tcx>>,
    returned: Initialized<'tcx>,
    globals: Globals<'tcx>,
}

type Summaries<'tcx> = FxHashMap<
    (
        Instance<'tcx>,
        Option<Inputs<'tcx>>,
        Option<bounds::Arguments>,
        Option<slices::Arguments>,
    ),
    Result<Outcome<'tcx>, Issue>,
>;

#[derive(Clone)]
struct Flow<'tcx> {
    memory: State<'tcx>,
    scalars: Option<bounds::State>,
    provenance: Locals<MemoryProvenance>,
}

fn tag_bytes<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Bytes> {
    let layout = tcx
        .layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
        .ok()?;
    Some(match &layout.variants {
        rustc_abi::Variants::Empty => return None,
        rustc_abi::Variants::Single { .. } => Bytes::default(),
        rustc_abi::Variants::Multiple { tag, tag_field, .. } => {
            let start = layout.fields.offset(tag_field.as_usize()).bytes();
            Bytes::range(start, start.checked_add(tag.size(&tcx).bytes())?)
        }
    })
}

fn written_tag<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    variant: rustc_abi::VariantIdx,
) -> Option<Bytes> {
    let layout = tcx
        .layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
        .ok()?;
    if let rustc_abi::Variants::Multiple {
        tag_encoding:
            rustc_abi::TagEncoding::Niche {
                untagged_variant, ..
            },
        ..
    } = &layout.variants
        && *untagged_variant == variant
    {
        return Some(Bytes::default());
    }
    tag_bytes(tcx, ty)
}

fn variant_bytes<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    variant: rustc_abi::VariantIdx,
) -> Option<Bytes> {
    let ty::Adt(definition, args) = *ty.kind() else {
        return None;
    };
    let layout = tcx
        .layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
        .ok()?;
    let layout = layout.for_variant(
        &rustc_middle::ty::layout::LayoutCx::new(
            tcx,
            ty::TypingEnv::fully_monomorphized(),
        ),
        variant,
    );
    let mut bytes = tag_bytes(tcx, ty)?;
    for (index, field) in definition.variant(variant).fields.iter().enumerate()
    {
        let field = field.ty(tcx, args).skip_norm_wip();
        bytes = bytes.union(
            &typed_bytes(tcx, field)?
                .shift(layout.fields.offset(index).bytes()),
        );
    }
    Some(bytes)
}

fn typed_value<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Initialized<'tcx> {
    let Ok(layout) =
        tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
    else {
        return Initialized::unknown(0);
    };
    if let ty::Adt(definition, _) = *ty.kind()
        && definition.is_enum()
    {
        let mut variants = Vec::new();
        for (variant, _) in definition.variants().iter_enumerated() {
            let Some(bytes) = variant_bytes(tcx, ty, variant) else {
                return Initialized::unknown(layout.size.bytes());
            };
            variants.push(VariantBytes {
                variant,
                certain: bytes.clone(),
                possible: bytes,
            });
        }
        let Some(first) = variants.first() else {
            return Initialized::unknown(layout.size.bytes());
        };
        let certain = variants
            .iter()
            .skip(1)
            .fold(first.certain.clone(), |bytes, variant| {
                bytes.intersection(&variant.certain)
            });
        let possible =
            variants.iter().fold(Bytes::default(), |bytes, variant| {
                bytes.union(&variant.possible)
            });
        return Initialized {
            certain,
            possible,
            enums: vec![EnumBytes {
                offset: 0,
                size: layout.size.bytes(),
                ty,
                variants,
            }],
        };
    }
    let fields = match ty.kind() {
        ty::Tuple(fields) => Some(fields.iter().collect::<Vec<_>>()),
        ty::Adt(definition, args) if definition.is_struct() => Some(
            definition
                .non_enum_variant()
                .fields
                .iter()
                .map(|field| field.ty(tcx, args).skip_norm_wip())
                .collect(),
        ),
        _ => None,
    };
    if let Some(fields) = fields {
        let mut result = Initialized::default();
        for (index, field) in fields.into_iter().enumerate() {
            let Some(size) =
                memory_layout(tcx, field).map(|layout| layout.bytes)
            else {
                return Initialized::unknown(layout.size.bytes());
            };
            result.write(
                layout.fields.offset(index).bytes(),
                size,
                &typed_value(tcx, field),
            );
        }
        return result;
    }
    typed_bytes(tcx, ty).map_or_else(
        || Initialized::unknown(layout.size.bytes()),
        Initialized::known,
    )
}

fn typed_bytes<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Bytes> {
    let layout = tcx
        .layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
        .ok()?;
    Some(match ty.kind() {
        ty::Adt(definition, _) if definition.is_union() => Bytes::default(),
        ty::Tuple(fields) => fields.iter().enumerate().try_fold(
            Bytes::default(),
            |bytes, (index, field)| {
                Some(
                    bytes.union(
                        &typed_bytes(tcx, field)?
                            .shift(layout.fields.offset(index).bytes()),
                    ),
                )
            },
        )?,
        ty::Adt(definition, args) if definition.is_struct() => definition
            .non_enum_variant()
            .fields
            .iter()
            .enumerate()
            .try_fold(Bytes::default(), |bytes, (index, field)| {
                Some(
                    bytes.union(
                        &typed_bytes(tcx, field.ty(tcx, args).skip_norm_wip())?
                            .shift(layout.fields.offset(index).bytes()),
                    ),
                )
            })?,
        ty::Adt(definition, _)
            if definition
                .variants()
                .iter()
                .all(|variant| variant.fields.is_empty()) =>
        {
            tag_bytes(tcx, ty)?
        }
        ty::Adt(..) => return None,
        ty::Array(element, count) => {
            let count = count.try_to_target_usize(tcx)?;
            let size = memory_layout(tcx, *element)?.bytes;
            let element = typed_bytes(tcx, *element)?;
            if element == Bytes::range(0, size) {
                return Some(Bytes::range(0, layout.size.bytes()));
            }
            if count > 512 {
                return None;
            }
            (0..count).fold(Bytes::default(), |bytes, index| {
                bytes.union(&element.shift(index * size))
            })
        }
        _ => Bytes::range(0, layout.size.bytes()),
    })
}

fn uncertain_storage<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    visiting: &mut FxHashSet<Ty<'tcx>>,
) -> bool {
    if !visiting.insert(ty) {
        return false;
    }
    let result = match ty.kind() {
        ty::Ref(_, pointee, _)
        | ty::RawPtr(pointee, _)
        | ty::Array(pointee, _)
        | ty::Slice(pointee) => uncertain_storage(tcx, *pointee, visiting),
        ty::Tuple(fields) => {
            fields
                .iter()
                .any(|field| uncertain_storage(tcx, field, visiting))
                || !typed_bytes(tcx, ty)
                    .zip(memory_layout(tcx, ty))
                    .is_some_and(|(bytes, layout)| {
                        bytes == Bytes::range(0, layout.bytes)
                    })
        }
        ty::Adt(definition, args) => {
            definition.is_union()
                || definition.variants().iter().any(|variant| {
                    variant.fields.iter().any(|field| {
                        uncertain_storage(
                            tcx,
                            field.ty(tcx, args).skip_norm_wip(),
                            visiting,
                        )
                    })
                })
                || !typed_bytes(tcx, ty)
                    .zip(memory_layout(tcx, ty))
                    .is_some_and(|(bytes, layout)| {
                        bytes == Bytes::range(0, layout.bytes)
                    })
        }
        _ => false,
    };
    visiting.remove(&ty);
    result
}

fn needs_tracking<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    visited: &mut FxHashSet<Instance<'tcx>>,
) -> bool {
    if matches!(instance.def, ty::InstanceKind::Virtual(..))
        || tcx.intrinsic(instance.def_id()).is_some()
        || tcx.is_foreign_item(instance.def_id())
        || super::instructions::is_execute(tcx, instance.def_id())
        || super::instructions::is_alu(tcx, instance.def_id())
        || !visited.insert(instance)
    {
        return false;
    }
    let body = tcx.instance_mir(instance.def);
    let requires_initialization = |ty: Ty<'tcx>| {
        let ty = monomorphize(tcx, instance, ty);
        uncertain_storage(tcx, ty, &mut FxHashSet::default())
    };
    let found = body
        .local_decls
        .iter()
        .any(|declaration| requires_initialization(declaration.ty))
        || body.basic_blocks.iter().any(|block| {
            let TerminatorKind::Call { func, .. } = &block.terminator().kind
            else {
                return false;
            };
            let Some((def_id, args)) = func.const_fn_def() else {
                return false;
            };
            let args = monomorphize(tcx, instance, args);
            let Ok(Some(callee)) = Instance::try_resolve(
                tcx,
                ty::TypingEnv::fully_monomorphized(),
                def_id,
                args,
            ) else {
                return false;
            };
            kernel::is_global(tcx, callee.def_id()) || needs_tracking(tcx, callee, visited)
        });
    found
}

pub(super) fn check<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    runtime_alu: bool,
) -> Option<Issue> {
    if !needs_tracking(tcx, instance, &mut FxHashSet::default()) {
        return None;
    }
    let context = if runtime_alu { bounds::Context::runtime_alu() } else { bounds::Context::new() };
    walk(
        tcx,
        instance,
        None,
        None,
        None,
        &mut FxHashSet::default(),
        &mut Summaries::default(),
        &context,
        runtime_alu,
    )
    .err()
}

pub(super) fn callback<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    provenance: &[MemoryProvenance],
    values: Option<&bounds::Arguments>,
    slices: &slices::Arguments,
    runtime: bool,
) -> Option<Issue> {
    let body = tcx.instance_mir(instance.def);
    let mut inputs = Inputs {
        provenance: provenance.to_vec(),
        values: body.args_iter().map(|local| typed_value(tcx,
            monomorphize(tcx, instance, body.local_decls[local].ty))).collect(),
        // Actual initialized fields and nested bytes come from the current
        // memory summary. Raw-pointer types alone establish zero such bytes.
        bytes: provenance.iter().map(|source| Initialized::unknown(
            source.access().map_or(0, |access| access.allocation.bytes))).collect(),
        aliases: Vec::new(),
        globals: Globals::default(),
    };
    for (index, source) in provenance.iter().enumerate() {
        inputs.aliases.push(provenance[..index].iter().position(|prior|
            matches!((prior, source), (MemoryProvenance::Proven { origin: a, .. },
                MemoryProvenance::Proven { origin: b, .. }) if same_storage(*a, *b)))
            .unwrap_or(index));
    }
    let context = if runtime { bounds::Context::runtime_alu() } else { bounds::Context::new() };
    walk(tcx, instance, Some(&inputs), values, Some(slices),
        &mut FxHashSet::default(), &mut Summaries::default(), &context, runtime).err()
}

struct Reading<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    body: &'a Body<'tcx>,
    inputs: Option<&'a Inputs<'tcx>>,
}

impl<'tcx> Reading<'_, 'tcx> {
    fn size(&self, ty: Ty<'tcx>) -> u64 {
        memory_layout(self.tcx, monomorphize(self.tcx, self.instance, ty))
            .map_or(0, |layout| layout.bytes)
    }

    fn typed(&self, ty: Ty<'tcx>) -> Initialized<'tcx> {
        typed_value(self.tcx, ty)
    }

    fn forget_memory(&self, state: &mut State<'tcx>, borrowed: &[Local]) {
        for local in borrowed {
            state.locals.set(local.as_usize(), Initialized::unknown(
                self.size(self.body.local_decls[*local].ty)));
        }
        for (index, bytes) in state.arguments.iter_mut().enumerate() {
            let size = self.inputs.and_then(|inputs| inputs.provenance.get(index))
                .and_then(|source| source.access()).map(|access| access.allocation.bytes)
                .unwrap_or_else(|| self.body.args_iter().nth(index)
                    .and_then(|local| monomorphize(self.tcx, self.instance,
                        self.body.local_decls[local].ty).builtin_deref(true))
                    .map_or(0, |pointee| self.size(pointee)));
            *bytes = Initialized::unknown(size);
        }
    }

    fn pointer(&self, provenance: MemoryProvenance, size: u64) -> Option<Area> {
        let MemoryProvenance::Proven { access, origin } = provenance else {
            return None;
        };
        let (low, high) = access.extent();
        if low != high {
            return None;
        }
        let storage = match origin {
            MemoryOrigin::Local(local) => Storage::Local(local),
            MemoryOrigin::Argument(local) => {
                let index = local.as_usize().checked_sub(1)?;
                Storage::Argument(
                    self.inputs.map_or(index, |inputs| inputs.aliases[index]),
                )
            }
            MemoryOrigin::Constant(id) if !access.writable => {
                Storage::Constant(id)
            }
            MemoryOrigin::FixedStatic(id) => {
                Storage::Static(id)
            }
            _ => return None,
        };
        Some(Area {
            storage,
            start: u64::try_from(low).ok()?,
            size,
        })
    }

    fn place(
        &self,
        place: Place<'tcx>,
        provenance: &Locals<MemoryProvenance>,
    ) -> Option<Area> {
        self.projected(place, provenance).map(|(area, _)| area)
    }

    fn possible_places(
        &self,
        place: Place<'tcx>,
        provenance: &Locals<MemoryProvenance>,
    ) -> Option<Vec<(Area, Vec<(u64, Ty<'tcx>, rustc_abi::VariantIdx)>)>> {
        if let Some(area) = self.projected(place, provenance) {
            return Some(vec![area]);
        }
        if let Some((index, _)) =
            place.projection.iter().enumerate().find(|(_, projection)| {
                matches!(projection, ProjectionElem::Index(_))
            })
        {
            let prefix = Place {
                local: place.local,
                projection: self.tcx.mk_place_elems(&place.projection[..index]),
            };
            let ty = monomorphize(
                self.tcx,
                self.instance,
                prefix.ty(&self.body.local_decls, self.tcx).ty,
            );
            let ty::Array(_, count) = ty.kind() else {
                return None;
            };
            let count = count.try_to_target_usize(self.tcx)?;
            if count == 0 || count > 512 {
                return None;
            }
            let mut places = Vec::new();
            for offset in 0..count {
                let mut projection = place.projection.to_vec();
                projection[index] = ProjectionElem::ConstantIndex {
                    offset,
                    min_length: count,
                    from_end: false,
                };
                let place = Place {
                    local: place.local,
                    projection: self.tcx.mk_place_elems(&projection),
                };
                places.extend(self.possible_places(place, provenance)?);
                if places.len() > 512 {
                    return None;
                }
            }
            return Some(places);
        }
        if !matches!(place.projection.first(), Some(ProjectionElem::Deref)) {
            return None;
        }
        let MemoryProvenance::Proven { access, origin } =
            provenance[place.local.as_usize()]
        else {
            return None;
        };
        // Each alternative retains its own byte position. A broad unresolved
        // range leaves the read or write open for a symbolic relation.
        if access.high.checked_sub(access.low)? > 512
            || access.high < access.low
        {
            return None;
        }
        (access.low..=access.high)
            .map(|at| {
                let mut at_provenance = provenance.clone();
                at_provenance.set(
                    place.local.as_usize(),
                    MemoryProvenance::Proven {
                        access: MemoryAccess {
                            low: at,
                            high: at,
                            ..access
                        },
                        origin,
                    },
                );
                self.projected(place, &at_provenance)
            })
            .collect()
    }

    fn projected(
        &self,
        place: Place<'tcx>,
        provenance: &Locals<MemoryProvenance>,
    ) -> Option<(Area, Vec<(u64, Ty<'tcx>, rustc_abi::VariantIdx)>)> {
        let mut selected = Vec::new();
        let mut ty = PlaceTy::from_ty(monomorphize(
            self.tcx,
            self.instance,
            self.body.local_decls[place.local].ty,
        ));
        let mut area = Area {
            storage: Storage::Local(place.local),
            start: 0,
            size: self.size(ty.ty),
        };
        for (index, projection) in place.projection.iter().enumerate() {
            match projection {
                ProjectionElem::Deref if index == 0 => {
                    area = self.pointer(
                        provenance[place.local.as_usize()],
                        self.size(ty.ty.builtin_deref(true)?),
                    )?;
                }
                ProjectionElem::Field(field, _) => {
                    let layout = self
                        .tcx
                        .layout_of(
                            ty::TypingEnv::fully_monomorphized()
                                .as_query_input(ty.ty),
                        )
                        .ok()?;
                    let layout = ty.variant_index.map_or(layout, |variant| {
                        layout.for_variant(
                            &rustc_middle::ty::layout::LayoutCx::new(
                                self.tcx,
                                ty::TypingEnv::fully_monomorphized(),
                            ),
                            variant,
                        )
                    });
                    area.start = area.start.checked_add(
                        layout.fields.offset(field.index()).bytes(),
                    )?;
                }
                ProjectionElem::Downcast(_, variant) => {
                    selected.push((area.start, ty.ty, variant));
                }
                ProjectionElem::ConstantIndex {
                    offset,
                    from_end: false,
                    ..
                } => {
                    let ty::Array(element, _) = ty.ty.kind() else {
                        return None;
                    };
                    area.start = area.start.checked_add(
                        offset.checked_mul(self.size(*element))?,
                    )?;
                }
                ProjectionElem::OpaqueCast(_) => {}
                _ => return None,
            }
            ty = ty.projection_ty(self.tcx, projection);
            area.size = self.size(ty.ty);
        }
        Some((area, selected))
    }

    fn bytes(&self, state: &State<'tcx>, area: Area) -> Initialized<'tcx> {
        match area.storage {
            Storage::Local(local) => {
                state.locals[local.as_usize()].slice(area.start, area.size)
            }
            Storage::Argument(index) => {
                state.arguments[index].slice(area.start, area.size)
            }
            Storage::Static(id) if Globals::mutable(self.tcx, id) =>
                state.globals.get(self.tcx, id).slice(area.start, area.size),
            Storage::Constant(_) | Storage::Static(_) => self
                .constant_bytes(area)
                .unwrap_or_else(|| Initialized::unknown(area.size)),
        }
    }

    fn constant_bytes(&self, area: Area) -> Option<Initialized<'tcx>> {
        let allocation = match area.storage {
            Storage::Constant(id) => match self.tcx.global_alloc(id) {
                GlobalAlloc::Memory(allocation) => allocation,
                _ => return None,
            },
            Storage::Static(id) => self.tcx.eval_static_initializer(id).ok()?,
            _ => return None,
        };
        let allocation = allocation.inner();
        if allocation.mutability != hir::Mutability::Not
            || area.start.checked_add(area.size)? > allocation.size().bytes()
        {
            return None;
        }
        let range = rustc_middle::mir::interpret::AllocRange {
            start: rustc_abi::Size::from_bytes(area.start),
            size: rustc_abi::Size::from_bytes(area.size),
        };
        let mut bytes = Bytes::default();
        for chunk in allocation.init_mask().range_as_init_chunks(range) {
            if chunk.is_init() {
                let range = chunk.range();
                bytes = bytes.union(&Bytes::range(
                    range.start.bytes() - area.start,
                    range.end.bytes() - area.start,
                ));
            }
        }
        Some(Initialized::known(bytes))
    }

    fn write(
        &self,
        state: &mut State<'tcx>,
        area: Area,
        value: &Initialized<'tcx>,
    ) {
        match area.storage {
            Storage::Local(local) => {
                let mut bytes = state.locals[local.as_usize()].clone();
                bytes.write(area.start, area.size, value);
                state.locals.set(local.as_usize(), bytes);
            }
            Storage::Argument(index) => {
                state.arguments[index].write(area.start, area.size, value)
            }
            Storage::Static(id) if Globals::mutable(self.tcx, id) => {
                let mut bytes = state.globals.get(self.tcx, id);
                bytes.write(area.start, area.size, value);
                state.globals.set(id, bytes);
            }
            // Immutable allocations keep their CTFE byte mask. The memory
            // access pass rejects writes through their read-only authority.
            Storage::Constant(_) | Storage::Static(_) => {}
        }
    }

    fn write_places(
        &self,
        state: &mut State<'tcx>,
        places: &[(Area, Vec<(u64, Ty<'tcx>, rustc_abi::VariantIdx)>)],
        value: &Initialized<'tcx>,
    ) -> Option<()> {
        if let [(area, _)] = places {
            self.write(state, *area, value);
            return Some(());
        }
        let mut written: Option<State<'tcx>> = None;
        for (area, _) in places {
            let mut alternative = state.clone();
            self.write(&mut alternative, *area, value);
            if let Some(held) = &mut written {
                held.meet(&alternative, self.tcx);
            } else {
                written = Some(alternative);
            }
        }
        *state = written?;
        Some(())
    }

    fn operand(
        &self,
        state: &State<'tcx>,
        operand: &Operand<'tcx>,
        provenance: &Locals<MemoryProvenance>,
    ) -> Initialized<'tcx> {
        let ty = monomorphize(
            self.tcx,
            self.instance,
            operand.ty(&self.body.local_decls, self.tcx),
        );
        match operand.place() {
            Some(place) => self.possible_places(place, provenance).map_or_else(
                || Initialized::unknown(self.size(ty)),
                |places| {
                    let mut read: Option<Initialized<'tcx>> = None;
                    for (area, selected) in places {
                        let mut bytes = match area.storage {
                            Storage::Local(local) => {
                                state.locals[local.as_usize()].clone()
                            }
                            Storage::Argument(index) => {
                                state.arguments[index].clone()
                            }
                            Storage::Static(id) if Globals::mutable(self.tcx, id) =>
                                state.globals.get(self.tcx, id),
                            Storage::Constant(_) | Storage::Static(_) => self
                                .constant_bytes(Area {
                                    start: 0,
                                    size: area.start.saturating_add(area.size),
                                    ..area
                                })
                                .unwrap_or_else(|| {
                                    Initialized::unknown(
                                        area.start.saturating_add(area.size),
                                    )
                                }),
                        };
                        for (offset, ty, variant) in selected {
                            bytes.select(offset, ty, variant);
                        }
                        let bytes = bytes.slice(area.start, area.size);
                        read = Some(read.map_or_else(
                            || bytes.clone(),
                            |held| held.meet(&bytes),
                        ));
                    }
                    read.unwrap_or_else(|| Initialized::unknown(self.size(ty)))
                },
            ),
            None => self.typed(ty),
        }
    }

    fn read_operand(
        &self,
        state: &State<'tcx>,
        operand: &Operand<'tcx>,
        provenance: &Locals<MemoryProvenance>,
        span: Span,
    ) -> Result<(), Issue> {
        let ty = monomorphize(
            self.tcx,
            self.instance,
            operand.ty(&self.body.local_decls, self.tcx),
        );
        let bytes = self.operand(state, operand, provenance);
        self.read_value(ty, &bytes, span)
    }

    fn read_value(
        &self,
        ty: Ty<'tcx>,
        bytes: &Initialized<'tcx>,
        span: Span,
    ) -> Result<(), Issue> {
        if let Some(value) = bytes
            .enums
            .iter()
            .find(|value| value.offset == 0 && value.ty == ty)
        {
            if value.variants.is_empty() {
                return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span,
                    certain: false,
                });
            }
            for variant in &value.variants {
                let required = variant_bytes(self.tcx, ty, variant.variant)
                    .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span,
                        certain: false,
                    })?;
                if !variant.certain.covers(&required) {
                    return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span,
                        certain: !variant.possible.covers(&required),
                    });
                }
            }
            return Ok(());
        }
        if let Some(required) = typed_bytes(self.tcx, ty) {
            return Self::require_bytes(bytes, &required, span);
        }
        let layout = self
            .tcx
            .layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(ty))
            .map_err(|_| Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                span,
                certain: false,
            })?;
        let fields = match ty.kind() {
            ty::Tuple(fields) => Some(fields.iter().collect::<Vec<_>>()),
            ty::Adt(definition, args) if definition.is_struct() => Some(
                definition
                    .non_enum_variant()
                    .fields
                    .iter()
                    .map(|field| field.ty(self.tcx, args).skip_norm_wip())
                    .collect(),
            ),
            _ => None,
        };
        if let Some(fields) = fields {
            for (index, field) in fields.into_iter().enumerate() {
                self.read_value(
                    field,
                    &bytes.slice(
                        layout.fields.offset(index).bytes(),
                        self.size(field),
                    ),
                    span,
                )?;
            }
            return Ok(());
        }
        Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span,
            certain: false,
        })
    }

    fn require_bytes(
        bytes: &Initialized<'tcx>,
        required: &Bytes,
        span: Span,
    ) -> Result<(), Issue> {
        if bytes.certain.covers(&required) {
            Ok(())
        } else {
            Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                span,
                certain: !bytes.possible.covers(&required),
            })
        }
    }

    fn read_discriminant(
        &self,
        state: &State<'tcx>,
        place: Place<'tcx>,
        provenance: &Locals<MemoryProvenance>,
        span: Span,
    ) -> Result<(), Issue> {
        let ty = monomorphize(
            self.tcx,
            self.instance,
            place.ty(&self.body.local_decls, self.tcx).ty,
        );
        let required = tag_bytes(self.tcx, ty).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span,
            certain: false,
        })?;
        Self::require_bytes(
            &self.operand(state, &Operand::Copy(place), provenance),
            &required,
            span,
        )
    }

    fn discriminant(
        &self,
        bytes: &mut Initialized<'tcx>,
        ty: Ty<'tcx>,
        variant: rustc_abi::VariantIdx,
    ) {
        let Some(tag) = written_tag(self.tcx, ty, variant) else {
            *bytes = Initialized::unknown(self.size(ty));
            return;
        };
        for &(start, end) in &tag.0 {
            bytes.write(
                start,
                end - start,
                &Initialized::known(Bytes::range(0, end - start)),
            );
        }
        bytes.enums.retain(|held| held.offset != 0 || held.ty != ty);
        bytes.enums.push(EnumBytes {
            offset: 0,
            size: self.size(ty),
            ty,
            variants: vec![VariantBytes {
                variant,
                certain: bytes.certain.clone(),
                possible: bytes.possible.clone(),
            }],
        });
    }

    fn global_memory(
        &self,
        state: &State<'tcx>,
        callee: Instance<'tcx>,
        args: &[rustc_span::Spanned<Operand<'tcx>>],
        provenance: &Locals<MemoryProvenance>,
        ranges: &bounds::Ranges<'_, 'tcx>,
        location: Location,
        span: Span,
    ) -> Result<(), Issue> {
        let tcx = self.tcx;
        let body = tcx.instance_mir(callee.def);
        let unresolved = || Issue { span, certain: false, capabilities: XDP | LINUX_SAFE };
        if args.len() != body.arg_count { return Err(unresolved()); }
        for (argument, parameter) in args.iter().zip(body.args_iter()) {
            let ty = monomorphize(tcx, callee, body.local_decls[parameter].ty);
            let (pointee, nullable) = match *ty.kind() {
                ty::Ref(_, pointee, _) => (pointee, false),
                ty::RawPtr(pointee, _) => (pointee, true),
                _ => continue,
            };
            if kernel::is_context(tcx, pointee) || kernel::is_kernel_object(tcx, pointee) {
                continue;
            }
            if nullable && (null_operand(tcx, self.instance, self.body, location, &argument.node)
                || operand_memory_provenance(tcx, self.instance, &argument.node, provenance)
                    == MemoryProvenance::Null
                || ranges.operand(location, &argument.node).and_then(|value| value.scalar())
                    .is_some_and(|value| value.bit_width() == tcx.data_layout.pointer_size().bits() as u32
                        && value.known() == Some(0)))
            {
                continue;
            }
            let bytes = memory_layout(tcx, pointee).ok_or_else(unresolved)?.bytes;
            if bytes == 0 { continue; }
            let source = operand_memory_provenance(tcx, self.instance, &argument.node, provenance);
            let area = self.pointer(source, bytes).ok_or_else(unresolved)?;
            // `check_mem_reg` reads the complete declared memory range before
            // it checks write access. Padding and uninitialized storage keep
            // their actual byte masks even when this body only stores there.
            Self::require_bytes(&self.bytes(state, area), &Bytes::range(0, bytes), span)
                .map_err(|mut issue| { issue.capabilities = XDP | LINUX_SAFE; issue })?;
        }
        Ok(())
    }

    fn call_memory(
        &self,
        state: &mut State<'tcx>,
        def_id: DefId,
        generic_args: ty::GenericArgsRef<'tcx>,
        args: &[rustc_span::Spanned<Operand<'tcx>>],
        provenance: &Locals<MemoryProvenance>,
        ranges: &bounds::Ranges<'_, 'tcx>,
        location: Location,
        span: Span,
    ) -> Result<(), Issue> {
        if let Some(kernel::Helper::Kernel(_, _, prototype)) = kernel::helper(self.tcx, def_id)
            && prototype.arguments.len() == args.len()
            && prototype.arguments.iter().all(|argument| matches!(argument,
                kernel::Argument::Anything | kernel::Argument::Size | kernel::Argument::SizeOrZero
                | kernel::Argument::Integer | kernel::Argument::Constant | kernel::Argument::Zero
                | kernel::Argument::Ignored | kernel::Argument::Read | kernel::Argument::ReadOrNull
                | kernel::Argument::Written | kernel::Argument::WrittenOrNull | kernel::Argument::Memory
                | kernel::Argument::Fixed(_) | kernel::Argument::Output(_) | kernel::Argument::Object(_)))
        {
            let mut accesses = Vec::new();
            for (index, kind) in prototype.arguments.iter().enumerate() {
                use kernel::Argument as A;
                let (read, write, complete, size, aligned) = match kind {
                    A::Fixed(bytes) => (true, true, false, *bytes, true),
                    A::Output(bytes) => (false, true, true, *bytes, true),
                    A::Object(bytes) => (true, true, false, *bytes, false),
                    A::Read | A::ReadOrNull | A::Written | A::WrittenOrNull | A::Memory => {
                        let size = args.get(index + 1)
                            .and_then(|argument| ranges.operand(location, &argument.node))
                            .and_then(|value| value.scalar())
                            .filter(|scalar| scalar.smin() >= 0)
                            .map(|scalar| scalar.umax())
                            .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span, certain: false })?;
                        (matches!(kind, A::Read | A::ReadOrNull | A::Memory),
                            matches!(kind, A::Written | A::WrittenOrNull | A::Memory), false, size, false)
                    }
                    _ => continue,
                };
                if size == 0 { continue }
                let source = operand_memory_provenance(
                    self.tcx, self.instance, &args[index].node, provenance);
                let access = source.access().ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span, certain: false })?;
                let (low, high) = access.extent();
                if low < 0 || high.checked_add(i128::from(size))
                    .is_none_or(|end| end > i128::from(access.allocation.bytes))
                    || (write && !access.writable)
                    || (aligned && effective_alignment(access) < size)
                {
                    return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span, certain: false });
                }
                let area = self.pointer(source, size).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span, certain: false })?;
                accesses.push((area, read, write, complete));
            }
            // Every input reads the pre-call state, including aliases of an
            // output. A successful output transfer then updates that exact
            // byte range; conditional writes preserve the earlier certainty.
            for &(area, read, _, _) in &accesses {
                if read {
                    Self::require_bytes(&self.bytes(state, area), &Bytes::range(0, area.size), span)?;
                }
            }
            state.globals.forget();
            for (area, _, write, complete) in accesses {
                if write {
                    let initialized = if complete {
                        Initialized::known(Bytes::range(0, area.size))
                    } else {
                        Initialized {
                            certain: self.bytes(state, area).certain,
                            possible: Bytes::range(0, area.size),
                            enums: Vec::new(),
                        }
                    };
                    self.write(state, area, &initialized);
                }
            }
            return Ok(());
        }
        let Some(intrinsic) = self.tcx.intrinsic(def_id) else {
            state.globals.forget();
            for argument in args {
                let ty = monomorphize(
                    self.tcx,
                    self.instance,
                    argument.node.ty(&self.body.local_decls, self.tcx),
                );
                if ty.builtin_deref(true).is_none() {
                    continue;
                }
                let source = operand_memory_provenance(
                    self.tcx,
                    self.instance,
                    &argument.node,
                    provenance,
                );
                {
                    let access = source.access().ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span,
                        certain: false,
                    })?;
                    let area = self
                        .pointer(source, access.pointee.bytes)
                        .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span,
                            certain: false,
                        })?;
                    let bytes = self.bytes(state, area);
                    let required = Bytes::range(0, area.size);
                    if !bytes.certain.covers(&required) {
                        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span,
                            certain: false,
                        });
                    }
                    if access.writable {
                        self.write(
                            state,
                            area,
                            &Initialized::unknown(area.size),
                        );
                    }
                }
            }
            return Ok(());
        };
        let name = intrinsic.name.as_str();
        let pointee_size = generic_args
            .types()
            .next()
            .and_then(|ty| memory_layout(self.tcx, ty))
            .map(|layout| layout.bytes);
        let memory_size = || {
            pointee_size.ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                span,
                certain: false,
            })
        };
        let count = |index: usize| {
            args.get(index)
                .and_then(|arg| ranges.operand(location, &arg.node))
                .and_then(|value| value.scalar())
                .and_then(|value| value.known())
        };
        let pointer = |index: usize, size| {
            args.get(index)
                .map(|arg| {
                    operand_memory_provenance(
                        self.tcx,
                        self.instance,
                        &arg.node,
                        provenance,
                    )
                })
                .and_then(|source| self.pointer(source, size))
                .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span,
                    certain: false,
                })
        };
        match name {
            "raw_eq" => {
                let size = memory_size()?;
                for index in [0, 1] {
                    let area = pointer(index, size)?;
                    let bytes = self.bytes(state, area);
                    let required = Bytes::range(0, size);
                    if !bytes.certain.covers(&required) {
                        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span, certain: !bytes.possible.covers(&required) });
                    }
                }
            }
            "copy" | "copy_nonoverlapping" => {
                let pointee_size = memory_size()?;
                let Some(size) =
                    count(2).and_then(|count| count.checked_mul(pointee_size))
                else {
                    return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span,
                        certain: false,
                    });
                };
                {
                    let target = pointer(1, size)?;
                    let bytes = pointer(0, size).map_or_else(
                        |_| Initialized::unknown(size),
                        |source| self.bytes(state, source),
                    );
                    self.write(state, target, &bytes);
                }
            }
            "write_bytes" => {
                let pointee_size = memory_size()?;
                let Some(size) =
                    count(2).and_then(|count| count.checked_mul(pointee_size))
                else {
                    return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span,
                        certain: false,
                    });
                };
                {
                    let target = pointer(0, size)?;
                    self.write(
                        state,
                        target,
                        &Initialized::known(Bytes::range(0, size)),
                    );
                }
            }
            "volatile_store" | "atomic_store" => {
                let pointee_size = memory_size()?;
                {
                    let target = pointer(0, pointee_size)?;
                    let value = args.get(1).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span,
                        certain: false,
                    })?;
                    let value = self.operand(state, &value.node, provenance);
                    self.write(state, target, &value);
                }
            }
            "volatile_load" | "atomic_load" | "atomic_xadd" | "atomic_xsub"
            | "atomic_and" | "atomic_nand" | "atomic_or" | "atomic_xor"
            | "atomic_xchg" | "atomic_max" | "atomic_min" | "atomic_umax"
            | "atomic_umin" | "atomic_cxchg" | "atomic_cxchgweak" => {
                let pointee_size = memory_size()?;
                {
                    let source = pointer(0, pointee_size)?;
                    let bytes = self.bytes(state, source);
                    let required = Bytes::range(0, pointee_size);
                    if !bytes.certain.covers(&required) {
                        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span,
                            certain: !bytes.possible.covers(&required),
                        });
                    }
                }
            }
            "arith_offset"
            | "offset"
            | "ptr_offset_from"
            | "ptr_offset_from_unsigned"
            | "size_of_val"
            | "align_of_val"
            | "ptr_guaranteed_cmp" => {}
            _ => {
                for argument in args {
                    let source = operand_memory_provenance(
                        self.tcx,
                        self.instance,
                        &argument.node,
                        provenance,
                    );
                    if let Some(access) = source.access()
                        && access.writable
                    {
                        let area = self
                            .pointer(source, access.pointee.bytes)
                            .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span,
                            certain: false,
                        })?;
                        self.write(
                            state,
                            area,
                            &Initialized::unknown(area.size),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn rvalue(
        &self,
        state: &State<'tcx>,
        value: &Rvalue<'tcx>,
        target: Ty<'tcx>,
        provenance: &Locals<MemoryProvenance>,
    ) -> Initialized<'tcx> {
        match value {
            Rvalue::Use(operand, _)
            | Rvalue::WrapUnsafeBinder(operand, _)
            | Rvalue::Cast(CastKind::Transmute, operand, _) => {
                self.operand(state, operand, provenance)
            }
            Rvalue::CopyForDeref(place) => {
                self.operand(state, &Operand::Copy(*place), provenance)
            }
            Rvalue::Aggregate(kind, operands) => {
                let Ok(layout) = self.tcx.layout_of(
                    ty::TypingEnv::fully_monomorphized().as_query_input(target),
                ) else {
                    return Initialized::unknown(self.size(target));
                };
                let variant = match &**kind {
                    AggregateKind::Adt(definition, variant, ..)
                        if self.tcx.adt_def(*definition).is_enum() =>
                    {
                        Some(*variant)
                    }
                    _ => None,
                };
                let layout = variant.map_or(layout, |variant| {
                    layout.for_variant(
                        &rustc_middle::ty::layout::LayoutCx::new(
                            self.tcx,
                            ty::TypingEnv::fully_monomorphized(),
                        ),
                        variant,
                    )
                });
                let mut result = Initialized::default();
                for (index, operand) in operands.iter().enumerate() {
                    let offset = match &**kind {
                        AggregateKind::Adt(definition, _, _, _, _)
                            if self.tcx.adt_def(*definition).is_union() =>
                        {
                            0
                        }
                        _ => layout.fields.offset(index).bytes(),
                    };
                    let value = self.operand(state, operand, provenance);
                    result.write(
                        offset,
                        self.size(operand.ty(&self.body.local_decls, self.tcx)),
                        &value,
                    );
                }
                if let Some(variant) = variant {
                    self.discriminant(&mut result, target, variant);
                }
                result
            }
            Rvalue::Repeat(operand, _) => {
                let size =
                    self.size(operand.ty(&self.body.local_decls, self.tcx));
                let whole = self.size(target);
                let element = self.operand(state, operand, provenance);
                if size == 0 {
                    return Initialized::default();
                }
                if element == Initialized::known(Bytes::range(0, size)) {
                    return Initialized::known(Bytes::range(0, whole));
                }
                if whole / size > 512 {
                    return Initialized::unknown(whole);
                }
                let mut result = Initialized::default();
                for index in 0..whole / size {
                    result.write(index * size, size, &element);
                }
                result
            }
            _ => self.typed(target),
        }
    }
}

fn walk<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    inputs: Option<&Inputs<'tcx>>,
    values: Option<&bounds::Arguments>,
    slices: Option<&slices::Arguments>,
    open: &mut FxHashSet<DefId>,
    summaries: &mut Summaries<'tcx>,
    context: &bounds::Context<'tcx>,
    runtime_alu: bool,
) -> Result<Outcome<'tcx>, Issue> {
    let key = (instance, inputs.cloned(), values.cloned(), slices.cloned());
    if !open.contains(&instance.def_id())
        && let Some(outcome) = summaries.get(&key)
    {
        return outcome.clone();
    }
    let ancestors = open.clone();
    let result = walk_body(
        tcx,
        instance,
        inputs,
        values,
        slices,
        open,
        summaries,
        context,
        false,
        runtime_alu,
    );
    *open = ancestors.clone();
    if let Ok(outcome) = &result {
        summaries.insert(key, Ok(outcome.clone()));
        return result;
    }
    let result = walk_body(
        tcx,
        instance,
        inputs,
        values,
        slices,
        open,
        summaries,
        context,
        true,
        runtime_alu,
    );
    *open = ancestors;
    summaries.insert(key, result.clone());
    result
}

fn walk_body<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    inputs: Option<&Inputs<'tcx>>,
    values: Option<&bounds::Arguments>,
    slices: Option<&slices::Arguments>,
    open: &mut FxHashSet<DefId>,
    summaries: &mut Summaries<'tcx>,
    context: &bounds::Context<'tcx>,
    paths: bool,
    runtime_alu: bool,
) -> Result<Outcome<'tcx>, Issue> {
    if matches!(instance.def, ty::InstanceKind::Virtual(..))
        || !open.insert(instance.def_id())
    {
        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span: tcx.def_span(instance.def_id()),
            certain: false,
        });
    }
    let body = tcx.instance_mir(instance.def);
    let reading = Reading {
        tcx,
        instance,
        body,
        inputs,
    };
    if inputs.is_some_and(|inputs| {
        inputs.values.len() != body.arg_count
            || inputs.bytes.len() != body.arg_count
            || inputs.provenance.len() != body.arg_count
            || inputs.aliases.len() != body.arg_count
    }) {
        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span: body.span,
            certain: false,
        });
    }
    if body.local_decls.iter().any(|declaration| {
        memory_layout(tcx, monomorphize(tcx, instance, declaration.ty))
            .is_none()
    }) {
        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span: body.span,
            certain: false,
        });
    }
    let mut ranges = bounds::Ranges::analyze(
        tcx, instance, body, values, slices, context, 0,
    );
    let slice_witness = ranges.memory().clone();
    let live = ranges.live();
    let borrowed = sorted_locals(&borrowed_locals(body));
    let normalized: Option<Vec<_>> = inputs.map(|inputs| {
        inputs
            .provenance
            .iter()
            .enumerate()
            .map(|(index, provenance)| match *provenance {
                fixed @ MemoryProvenance::Proven { origin: MemoryOrigin::FixedStatic(_), .. } => fixed,
                MemoryProvenance::Proven { access, .. } => {
                    MemoryProvenance::Proven {
                        access,
                        origin: MemoryOrigin::Argument(Local::from_usize(
                            index + 1,
                        )),
                    }
                }
                other => other,
            })
            .collect()
    });
    let provenance_entries = memory_provenance_entries(
        tcx,
        instance,
        body,
        normalized.as_deref(),
        &ranges,
        &borrowed,
    );
    let mut initial = State {
        locals: Locals::new(body.local_decls.len()),
        arguments: Vec::new(),
        globals: inputs.map_or_else(Globals::default, |inputs| inputs.globals.clone()),
    };
    for argument in body.args_iter() {
        let ty = monomorphize(tcx, instance, body.local_decls[argument].ty);
        initial.locals.set(
            argument.as_usize(),
            inputs.map_or_else(
                || reading.typed(ty),
                |inputs| inputs.values[argument.as_usize() - 1].clone(),
            ),
        );
        initial.arguments.push(inputs.map_or_else(
            || {
                ty.builtin_deref(true)
                    .or_else(|| nullable_reference(tcx, ty).map(|(pointee, _)| pointee))
                    .map_or_else(Initialized::default, |pointee| {
                        reading.typed(pointee)
                    })
            },
            |inputs| inputs.bytes[argument.as_usize() - 1].clone(),
        ));
    }
    let scalars = if paths {
        Some(ranges.initial_path().ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span: body.span,
            certain: false,
        })?)
    } else {
        None
    };
    let mut entries: Vec<Vec<Flow<'tcx>>> =
        vec![Vec::new(); body.basic_blocks.len()];
    entries[START_BLOCK.as_usize()].push(Flow {
        memory: initial,
        scalars,
        provenance: provenance_entries[START_BLOCK.as_usize()].clone().ok_or(
            Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                span: body.span,
                certain: false,
            },
        )?,
    });
    let mut queue = VecDeque::from([(START_BLOCK, 0)]);
    let mut queued = FxHashSet::from_iter([(START_BLOCK, 0)]);
    let mut returned: Option<State<'tcx>> = None;
    let mut exited = false;
    let mut steps = 0;
    while let Some((block, entry)) = queue.pop_front() {
        queued.remove(&(block, entry));
        if !ranges.reachable(block) {
            continue;
        }
        steps += 1;
        let blocks = body.basic_blocks.len();
        let budget = blocks
            .saturating_mul(if paths { 1024 } else { 16 })
            .min(16384.max(blocks.saturating_mul(4)));
        if steps > budget {
            return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                span: body.span,
                certain: false,
            });
        }
        let flow = entries[block.as_usize()][entry].clone();
        let mut state = flow.memory;
        if let Some(scalars) = flow.scalars {
            ranges.use_path(block, scalars);
        }
        let Some(mut provenance) = (if paths {
            Some(flow.provenance)
        } else {
            provenance_entries[block.as_usize()].clone()
        }) else {
            continue;
        };
        let data = &body.basic_blocks[block];
        for (statement_index, statement) in data.statements.iter().enumerate() {
            let location = Location {
                block,
                statement_index,
            };
            match &statement.kind {
                StatementKind::Assign(assignment) => {
                    let (destination, value) = &**assignment;
                    for operand in rvalue_operands(value) {
                        if !slice_witness.initialized(location) {
                            reading.read_operand(
                                &state,
                                operand,
                                &provenance,
                                statement.source_info.span,
                            )?;
                        }
                    }
                    if let Rvalue::CopyForDeref(place) = value
                        && !slice_witness.initialized(location)
                    {
                        reading.read_operand(
                            &state,
                            &Operand::Copy(*place),
                            &provenance,
                            statement.source_info.span,
                        )?;
                    }
                    if let Rvalue::Discriminant(place) = value {
                        reading.read_discriminant(
                            &state,
                            *place,
                            &provenance,
                            statement.source_info.span,
                        )?;
                    }
                    let ty = monomorphize(
                        tcx,
                        instance,
                        destination.ty(&body.local_decls, tcx).ty,
                    );
                    let initialized = if slice_witness.initialized(location) {
                        reading.typed(ty)
                    } else {
                        reading.rvalue(&state, value, ty, &provenance)
                    };
                    for operand in rvalue_operands(value) {
                        if let Operand::Move(place) = operand {
                            let places = reading
                                .possible_places(*place, &provenance)
                                .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                                    span: statement.source_info.span,
                                    certain: false,
                                })?;
                            reading
                                .write_places(
                                    &mut state,
                                    &places,
                                    &Initialized::default(),
                                )
                                .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                                    span: statement.source_info.span,
                                    certain: false,
                                })?;
                        }
                    }
                    if let Some(places) = reading.possible_places(*destination, &provenance) {
                        reading.write_places(&mut state, &places, &initialized).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: statement.source_info.span, certain: false,
                        })?;
                    } else if destination.is_indirect() && slice_witness.write(location) {
                        // The current memory model owns the precise write.
                        // This coarser mask model forgets possible aliases;
                        // subsequent reads still require their actual bytes.
                        reading.forget_memory(&mut state, &borrowed);
                        state.globals.forget();
                    } else {
                        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span: statement.source_info.span, certain: false });
                    }
                }
                StatementKind::SetDiscriminant {
                    place,
                    variant_index,
                } => {
                    let area =
                        reading.place(**place, &provenance).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: statement.source_info.span,
                            certain: false,
                        })?;
                    let mut bytes = reading.bytes(&state, area);
                    let ty = monomorphize(
                        tcx,
                        instance,
                        place.ty(&body.local_decls, tcx).ty,
                    );
                    reading.discriminant(&mut bytes, ty, *variant_index);
                    reading.write(&mut state, area, &bytes);
                }
                StatementKind::StorageLive(local)
                | StatementKind::StorageDead(local) => {
                    state.locals.set(local.as_usize(), Initialized::default())
                }
                StatementKind::Intrinsic(intrinsic) => {
                    if let NonDivergingIntrinsic::CopyNonOverlapping(copy) =
                        &**intrinsic
                    {
                        let count = ranges
                            .operand(location, &copy.count)
                            .and_then(|value| value.scalar())
                            .and_then(|value| value.known());
                        let pointee = monomorphize(
                            tcx,
                            instance,
                            copy.src.ty(&body.local_decls, tcx),
                        )
                        .builtin_deref(true);
                        let size =
                            count.zip(pointee).and_then(|(count, ty)| {
                                count.checked_mul(reading.size(ty))
                            });
                        let Some(size) = size else {
                            return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                                span: statement.source_info.span,
                                certain: false,
                            });
                        };
                        let source = operand_memory_provenance(
                            tcx,
                            instance,
                            &copy.src,
                            &provenance,
                        );
                        let target = operand_memory_provenance(
                            tcx,
                            instance,
                            &copy.dst,
                            &provenance,
                        );
                        {
                            let target =
                                reading.pointer(target, size).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                                    span: statement.source_info.span,
                                    certain: false,
                                })?;
                            let value =
                                reading.pointer(source, size).map_or_else(
                                    || Initialized::unknown(size),
                                    |source| reading.bytes(&state, source),
                                );
                            reading.write(&mut state, target, &value);
                        }
                    }
                }
                _ => {}
            }
            transfer_memory_statement(
                tcx,
                instance,
                body,
                &borrowed,
                &ranges,
                location,
                statement,
                &mut provenance,
            );
        }
        let location = Location {
            block,
            statement_index: data.statements.len(),
        };
        let terminator = data.terminator();
        match &terminator.kind {
            TerminatorKind::SwitchInt { discr, .. } => reading.read_operand(
                &state,
                discr,
                &provenance,
                terminator.source_info.span,
            )?,
            TerminatorKind::Assert { cond, .. } => reading.read_operand(
                &state,
                cond,
                &provenance,
                terminator.source_info.span,
            )?,
            TerminatorKind::Return => reading.read_operand(
                &state,
                &Operand::Copy(Place::from(RETURN_PLACE)),
                &provenance,
                terminator.source_info.span,
            )?,
            _ => {}
        }
        if let TerminatorKind::Call {
            func,
            args,
            destination,
            target,
            ..
        } = &terminator.kind
        {
            for (index, argument) in args.iter().enumerate() {
                if !slice_witness.argument_initialized(block, index) {
                    reading.read_operand(
                    &state,
                    &argument.node,
                    &provenance,
                    terminator.source_info.span,
                    )?;
                }
            }
            let mut answer = reading.typed(monomorphize(
                tcx,
                instance,
                destination.ty(&body.local_decls, tcx).ty,
            ));
            if let Some((def_id, args_ty)) = func.const_fn_def() {
                let args_ty = monomorphize(tcx, instance, args_ty);
                let callee = Instance::try_resolve(
                    tcx,
                    ty::TypingEnv::fully_monomorphized(),
                    def_id,
                    args_ty,
                )
                .ok()
                .flatten();
                let mapping = callee
                    .map(|callee| call_inputs(tcx, callee, def_id, args.len()))
                    .unwrap_or_else(|| {
                        Some(
                            (0..args.len())
                                .map(|argument| CallInput {
                                    argument,
                                    field: None,
                                })
                                .collect(),
                        )
                    })
                    .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span: terminator.source_info.span,
                        certain: false,
                    })?;
                let passed_operands = call_operands(
                    tcx, instance, body, args, &mapping,
                )
                .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span: terminator.source_info.span,
                    certain: false,
                })?;
                let mut passed = Inputs {
                    provenance: Vec::new(),
                    bytes: Vec::new(),
                    values: Vec::new(),
                    aliases: Vec::new(),
                    globals: state.globals.clone(),
                };
                for (index, argument) in passed_operands.iter().enumerate() {
                    let source = operand_memory_provenance(
                        tcx,
                        instance,
                        &argument.node,
                        &provenance,
                    );
                    let size = source
                        .access()
                        .map_or(0, |access| access.allocation.bytes);
                    let area = match source {
                        MemoryProvenance::Proven { access, origin } => reading
                            .pointer(
                                MemoryProvenance::Proven {
                                    access: MemoryAccess {
                                        offset: 0,
                                        low: 0,
                                        high: 0,
                                        ..access
                                    },
                                    origin,
                                },
                                size,
                            ),
                        _ => None,
                    };
                    let value = area.map_or_else(
                        || Initialized::unknown(size),
                        |area| reading.bytes(&state, area),
                    );
                    let alias = passed.provenance.iter().position(|prior| matches!((prior, source), (MemoryProvenance::Proven { origin: a, .. }, MemoryProvenance::Proven { origin: b, .. }) if same_storage(*a, b))).unwrap_or(index);
                    passed.provenance.push(source);
                    passed.bytes.push(value);
                    passed.values.push(if mapping[index].field.is_none()
                        && slice_witness.argument_initialized(block, mapping[index].argument)
                    {
                        reading.typed(monomorphize(tcx, instance,
                            argument.node.ty(&body.local_decls, tcx)))
                    } else {
                        reading.operand(&state, &argument.node, &provenance)
                    });
                    passed.aliases.push(alias);
                }
                if is_polyasm_compiler_marker(tcx, def_id) || kernel::is_global_mark(tcx, def_id) {
                    // Compiler declarations consume their operands and emit
                    // zero instructions, preserving current storage bytes.
                } else if matches!(kernel::helper(tcx, def_id),
                    Some(kernel::Helper::Kernel(_, _, prototype))
                        if prototype.answer == kernel::Answer::Exit)
                {
                    // A program exit consumes the helper's actual inputs.
                    // Its path contributes no return value or caller writes.
                    reading.call_memory(&mut state, def_id, args_ty, args,
                        &provenance, &ranges, location, terminator.source_info.span)?;
                    exited = true;
                    continue;
                } else if super::instructions::is_alu(tcx, def_id) {
                    // The scalar entry point consumes its initialized integer
                    // operands and returns a fully initialized u64.
                } else if super::instructions::is_execute(tcx, def_id) {
                    if !args.first().is_some_and(|argument| {
                        super::instructions::program(
                            tcx,
                            instance,
                            body,
                            &argument.node,
                            &provenance,
                        )
                        .is_some()
                    }) {
                        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: terminator.source_info.span,
                            certain: false,
                        });
                    }
                    if super::instructions::is_input(tcx, def_id) {
                        let memory = args.get(2).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: terminator.source_info.span, certain: false,
                        })?;
                        let ty = monomorphize(tcx, instance, memory.node.ty(&body.local_decls, tcx));
                        let ty::Ref(_, array, _) = *ty.kind() else {
                            return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span: terminator.source_info.span, certain: false });
                        };
                        let required = typed_bytes(tcx, array).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: terminator.source_info.span, certain: false,
                        })?;
                        let bytes = passed.bytes.get(2).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: terminator.source_info.span, certain: false,
                        })?;
                        Reading::require_bytes(bytes, &required, terminator.source_info.span)?;
                    }
                } else if matches!(kernel::helper(tcx, def_id),
                    Some(kernel::Helper::Kernel(_, "loop", _)))
                {
                    if let Some(callback) = slice_witness.callback(block)
                        && callback.complete
                    {
                        let callee = Instance::mono(tcx, callback.function);
                        let callback_body = tcx.instance_mir(callee.def);
                        let source = passed.provenance.get(2).copied()
                            .unwrap_or(MemoryProvenance::Unknown);
                        let mut stable = callback.entries.is_empty();
                        for _ in 0..32 {
                            let before = state.globals.clone();
                            for entry in &callback.entries {
                                let parameters = Inputs {
                                    provenance: vec![MemoryProvenance::Unknown, source],
                                    values: callback_body.args_iter().map(|local|
                                        typed_value(tcx, monomorphize(tcx, callee,
                                            callback_body.local_decls[local].ty))).collect(),
                                    bytes: vec![Initialized::unknown(0), Initialized::unknown(
                                        source.access().map_or(0, |access| access.allocation.bytes))],
                                    aliases: vec![0, 1],
                                    globals: state.globals.clone(),
                                };
                                let values = bounds::Arguments::constants(&entry.integers());
                                let outcome = walk(tcx, callee, Some(&parameters), Some(&values),
                                    Some(entry), open, summaries, context, runtime_alu)?;
                                // Include caller bypass and every possible
                                // callback visit. A stable byte state also
                                // covers additional loop iterations.
                                if outcome.returns {
                                    state.globals.meet(&outcome.globals, tcx);
                                }
                            }
                            if state.globals == before { stable = true; break; }
                        }
                        if !stable {
                            return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE, span: terminator.source_info.span, certain: false });
                        }
                    } else {
                        state.globals.forget();
                    }
                    // Nested raw aliases can reach caller allocations beyond
                    // the u8 context view. The memory summary carries their
                    // actual current state; this independent mask walk drops
                    // old writable facts instead of reviving a pre-call mask.
                    reading.forget_memory(&mut state, &borrowed);
                } else if tcx.intrinsic(def_id).is_some()
                    || tcx.is_foreign_item(def_id)
                {
                    if !slice_witness.initialized_write(block) {
                        reading.call_memory(
                            &mut state,
                            def_id,
                            args_ty,
                            args,
                            &provenance,
                            &ranges,
                            location,
                            terminator.source_info.span,
                        )?;
                    }
                } else if let Some(callee) = callee {
                    if !runtime_alu && kernel::is_global(tcx, callee.def_id()) {
                        reading.global_memory(&state, callee, &passed_operands, &provenance,
                            &ranges, location, terminator.source_info.span)?;
                    }
                    let values = ranges
                        .arguments(block)
                        .map(|arguments| arguments.remap(&mapping));
                    let slices = slice_witness
                        .arguments(block)
                        .map(|arguments| arguments.remap(&mapping));
                    let outcome = walk(
                        tcx,
                        callee,
                        Some(&passed),
                        values.as_ref(),
                        slices.as_ref(),
                        open,
                        summaries,
                        context,
                        runtime_alu,
                    )?;
                    if !outcome.returns {
                        exited = true;
                        continue;
                    }
                    answer = outcome.returned;
                    state.globals = outcome.globals;
                    for (index, source) in passed.provenance.iter().enumerate()
                    {
                        if let MemoryProvenance::Proven { access, origin } =
                            *source
                            && !matches!(origin, MemoryOrigin::FixedStatic(_))
                            && let Some(area) = reading.pointer(
                                MemoryProvenance::Proven {
                                    access: MemoryAccess {
                                        offset: 0,
                                        low: 0,
                                        high: 0,
                                        ..access
                                    },
                                    origin,
                                },
                                access.allocation.bytes,
                            )
                        {
                            reading.write(
                                &mut state,
                                area,
                                &outcome.arguments[passed.aliases[index]],
                            );
                        }
                    }
                } else {
                    return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span: terminator.source_info.span,
                        certain: false,
                    });
                }
            } else {
                return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span: terminator.source_info.span,
                    certain: false,
                });
            }
            if target.is_none() {
                return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span: terminator.source_info.span, certain: false });
            }
            for argument in args {
                if let Operand::Move(place) = argument.node {
                    let places = reading
                        .possible_places(place, &provenance)
                        .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: terminator.source_info.span,
                            certain: false,
                        })?;
                    reading
                        .write_places(
                            &mut state,
                            &places,
                            &Initialized::default(),
                        )
                        .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                            span: terminator.source_info.span,
                            certain: false,
                        })?;
                }
            }
            let area =
                reading.place(*destination, &provenance).ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span: terminator.source_info.span,
                    certain: false,
                })?;
            reading.write(&mut state, area, &answer);
        }
        if matches!(terminator.kind, TerminatorKind::InlineAsm { .. })
            || matches!(terminator.kind, TerminatorKind::Drop { place, .. }
                if monomorphize(tcx, instance, place.ty(&body.local_decls, tcx).ty)
                    .needs_drop(tcx, ty::TypingEnv::fully_monomorphized()))
        {
            return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                span: terminator.source_info.span,
                certain: false,
            });
        }
        if matches!(terminator.kind, TerminatorKind::Return) {
            match &mut returned {
                Some(returned) => {
                    returned.meet(&state, tcx);
                }
                None => returned = Some(state.clone()),
            }
        }
        let successors = if paths {
            transfer_memory_terminator(
                tcx,
                instance,
                body,
                &borrowed,
                &ranges,
                location,
                &terminator.kind,
                &mut provenance,
            );
            ranges
                .path_successors(block)
                .ok_or(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                    span: terminator.source_info.span,
                    certain: false,
                })?
                .into_iter()
                .map(|(block, state)| (block, Some(state)))
                .collect::<Vec<_>>()
        } else if let TerminatorKind::Drop { target, .. } = terminator.kind {
            vec![(target, None)]
        } else {
            terminator.successors().map(|block| (block, None)).collect()
        };
        for (next, mut scalars) in successors {
            if !ranges.reachable(next) {
                continue;
            }
            let keep = &live[next.as_usize()];
            if let Some(scalars) = &mut scalars {
                scalars.retain(keep);
            }
            let mut state = state.clone();
            state
                .locals
                .retain(|index| keep.contains(Local::from_usize(index)));
            let mut provenance = provenance.clone();
            provenance.retain(|index| keep.contains(Local::from_usize(index)));
            let entries = &mut entries[next.as_usize()];
            let at = entries.iter().position(|entry| {
                !paths
                    || (entry.scalars == scalars
                        && entry.provenance == provenance
                        && entry.memory == state)
            });
            let (at, changed) = if let Some(at) = at {
                (at, entries[at].memory.meet(&state, tcx))
            } else {
                if entries.len() >= 512 {
                    return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
                        span: body.span,
                        certain: false,
                    });
                }
                let at = entries.len();
                entries.push(Flow {
                    memory: state.clone(),
                    scalars,
                    provenance: provenance.clone(),
                });
                (at, true)
            };
            if changed && queued.insert((next, at)) {
                queue.push_back((next, at))
            }
        }
    }
    open.remove(&instance.def_id());
    let Some(returned) = returned else {
        if exited {
            return Ok(Outcome {
                returns: false,
                arguments: Vec::new(),
                returned: Initialized::default(),
                globals: Globals::default(),
            });
        }
        return Err(Issue { capabilities: EBPF | XDP | LINUX_SAFE,
            span: body.span,
            certain: false,
        });
    };
    Ok(Outcome {
        returns: true,
        arguments: returned.arguments,
        returned: returned.locals[RETURN_PLACE.as_usize()].clone(),
        globals: returned.globals,
    })
}
