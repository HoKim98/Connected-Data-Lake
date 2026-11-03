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
}

impl<'tcx> State<'tcx> {
    fn meet(&mut self, other: &Self) -> bool {
        let mut changed = self.locals.join(&other.locals, Initialized::meet);
        for (current, incoming) in
            self.arguments.iter_mut().zip(&other.arguments)
        {
            let next = current.meet(incoming);
            changed |= next != *current;
            *current = next;
        }
        changed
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
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct Inputs<'tcx> {
    provenance: Vec<MemoryProvenance>,
    bytes: Vec<Initialized<'tcx>>,
    values: Vec<Initialized<'tcx>>,
    aliases: Vec<usize>,
}

#[derive(Clone)]
struct Outcome<'tcx> {
    arguments: Vec<Initialized<'tcx>>,
    returned: Initialized<'tcx>,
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
            needs_tracking(tcx, callee, visited)
        });
    found
}

pub(super) fn check<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
) -> Option<Issue> {
    if !needs_tracking(tcx, instance, &mut FxHashSet::default()) {
        return None;
    }
    walk(
        tcx,
        instance,
        None,
        None,
        None,
        &mut FxHashSet::default(),
        &mut Summaries::default(),
    )
    .err()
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
            MemoryOrigin::FixedStatic(id) if !access.writable => {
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
            // Immutable allocations keep their CTFE byte mask. The memory
            // access pass rejects writes through their read-only authority.
            Storage::Constant(_) | Storage::Static(_) => {}
        }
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
                return Err(Issue {
                    span,
                    certain: false,
                });
            }
            for variant in &value.variants {
                let required = variant_bytes(self.tcx, ty, variant.variant)
                    .ok_or(Issue {
                        span,
                        certain: false,
                    })?;
                if !variant.certain.covers(&required) {
                    return Err(Issue {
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
            .map_err(|_| Issue {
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
        Err(Issue {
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
            Err(Issue {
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
        let required = tag_bytes(self.tcx, ty).ok_or(Issue {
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
        let Some(intrinsic) = self.tcx.intrinsic(def_id) else {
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
                    let access = source.access().ok_or(Issue {
                        span,
                        certain: false,
                    })?;
                    let area = self
                        .pointer(source, access.pointee.bytes)
                        .ok_or(Issue {
                            span,
                            certain: false,
                        })?;
                    let bytes = self.bytes(state, area);
                    let required = Bytes::range(0, area.size);
                    if !bytes.certain.covers(&required) {
                        return Err(Issue {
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
            pointee_size.ok_or(Issue {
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
                .ok_or(Issue {
                    span,
                    certain: false,
                })
        };
        match name {
            "copy" | "copy_nonoverlapping" => {
                let pointee_size = memory_size()?;
                let Some(size) =
                    count(2).and_then(|count| count.checked_mul(pointee_size))
                else {
                    return Err(Issue {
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
                    return Err(Issue {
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
                    let value = args.get(1).ok_or(Issue {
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
                        return Err(Issue {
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
                            .ok_or(Issue {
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
) -> Result<Outcome<'tcx>, Issue> {
    let key = (instance, inputs.cloned(), values.cloned(), slices.cloned());
    if !open.contains(&instance.def_id())
        && let Some(outcome) = summaries.get(&key)
    {
        return outcome.clone();
    }
    let ancestors = open.clone();
    let context = bounds::Context::new();
    let result = walk_body(
        tcx, instance, inputs, values, slices, open, summaries, &context, false,
    );
    *open = ancestors.clone();
    if let Ok(outcome) = &result {
        summaries.insert(key, Ok(outcome.clone()));
        return result;
    }
    let result = walk_body(
        tcx, instance, inputs, values, slices, open, summaries, &context, true,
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
) -> Result<Outcome<'tcx>, Issue> {
    if matches!(instance.def, ty::InstanceKind::Virtual(..))
        || !open.insert(instance.def_id())
    {
        return Err(Issue {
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
    if body.local_decls.iter().any(|declaration| {
        memory_layout(tcx, monomorphize(tcx, instance, declaration.ty))
            .is_none()
    }) {
        return Err(Issue {
            span: body.span,
            certain: false,
        });
    }
    let mut ranges = bounds::Ranges::analyze(
        tcx, instance, body, values, slices, context, 0,
    );
    let slice_witness = ranges.memory().clone();
    let borrowed = sorted_locals(&borrowed_locals(body));
    let normalized: Option<Vec<_>> = inputs.map(|inputs| {
        inputs
            .provenance
            .iter()
            .enumerate()
            .map(|(index, provenance)| match *provenance {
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
                    .map_or_else(Initialized::default, |pointee| {
                        reading.typed(pointee)
                    })
            },
            |inputs| inputs.bytes[argument.as_usize() - 1].clone(),
        ));
    }
    let scalars = if paths {
        Some(ranges.initial_path().ok_or(Issue {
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
            Issue {
                span: body.span,
                certain: false,
            },
        )?,
    });
    let mut queue = VecDeque::from([(START_BLOCK, 0)]);
    let mut returned: Option<State<'tcx>> = None;
    let mut steps = 0;
    while let Some((block, entry)) = queue.pop_front() {
        if !ranges.reachable(block) {
            continue;
        }
        steps += 1;
        if steps > body.basic_blocks.len().saturating_mul(1024).min(16384) {
            return Err(Issue {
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
                        if let Operand::Move(place) = operand
                            && let Some(area) =
                                reading.place(*place, &provenance)
                        {
                            reading.write(
                                &mut state,
                                area,
                                &Initialized::default(),
                            );
                        }
                    }
                    let places = reading
                        .possible_places(*destination, &provenance)
                        .ok_or(Issue {
                            span: statement.source_info.span,
                            certain: false,
                        })?;
                    if let [(area, _)] = &places[..] {
                        reading.write(&mut state, *area, &initialized);
                    } else {
                        let mut written: Option<State<'tcx>> = None;
                        for (area, _) in places {
                            let mut alternative = state.clone();
                            reading.write(&mut alternative, area, &initialized);
                            if let Some(held) = &mut written {
                                held.meet(&alternative);
                            } else {
                                written = Some(alternative);
                            }
                        }
                        state = written.ok_or(Issue {
                            span: statement.source_info.span,
                            certain: false,
                        })?;
                    }
                }
                StatementKind::SetDiscriminant {
                    place,
                    variant_index,
                } => {
                    let area =
                        reading.place(**place, &provenance).ok_or(Issue {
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
                            return Err(Issue {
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
                                reading.pointer(target, size).ok_or(Issue {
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
            TerminatorKind::Call { target: None, .. } => {
                return Err(Issue {
                    span: terminator.source_info.span,
                    certain: false,
                });
            }
            _ => {}
        }
        if let TerminatorKind::Call {
            func,
            args,
            destination,
            target: Some(_),
            ..
        } = &terminator.kind
        {
            for argument in args {
                reading.read_operand(
                    &state,
                    &argument.node,
                    &provenance,
                    terminator.source_info.span,
                )?;
            }
            let mut answer = reading.typed(monomorphize(
                tcx,
                instance,
                destination.ty(&body.local_decls, tcx).ty,
            ));
            if let Some((def_id, args_ty)) = func.const_fn_def() {
                let args_ty = monomorphize(tcx, instance, args_ty);
                let mut passed = Inputs {
                    provenance: Vec::new(),
                    bytes: Vec::new(),
                    values: Vec::new(),
                    aliases: Vec::new(),
                };
                for (index, argument) in args.iter().enumerate() {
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
                    passed.values.push(reading.operand(
                        &state,
                        &argument.node,
                        &provenance,
                    ));
                    passed.aliases.push(alias);
                }
                if super::instructions::is_execute(tcx, def_id) {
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
                        return Err(Issue {
                            span: terminator.source_info.span,
                            certain: false,
                        });
                    }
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
                } else if let Ok(Some(callee)) = Instance::try_resolve(
                    tcx,
                    ty::TypingEnv::fully_monomorphized(),
                    def_id,
                    args_ty,
                ) {
                    let outcome = walk(
                        tcx,
                        callee,
                        Some(&passed),
                        ranges.arguments(block).as_ref(),
                        slice_witness.arguments(block),
                        open,
                        summaries,
                    )?;
                    answer = outcome.returned;
                    for (index, source) in passed.provenance.iter().enumerate()
                    {
                        if let MemoryProvenance::Proven { access, origin } =
                            *source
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
                    return Err(Issue {
                        span: terminator.source_info.span,
                        certain: false,
                    });
                }
            } else {
                return Err(Issue {
                    span: terminator.source_info.span,
                    certain: false,
                });
            }
            for argument in args {
                if let Operand::Move(place) = argument.node
                    && let Some(area) = reading.place(place, &provenance)
                {
                    reading.write(&mut state, area, &Initialized::default());
                }
            }
            let area =
                reading.place(*destination, &provenance).ok_or(Issue {
                    span: terminator.source_info.span,
                    certain: false,
                })?;
            reading.write(&mut state, area, &answer);
        }
        if matches!(
            terminator.kind,
            TerminatorKind::Drop { .. } | TerminatorKind::InlineAsm { .. }
        ) {
            return Err(Issue {
                span: terminator.source_info.span,
                certain: false,
            });
        }
        if matches!(terminator.kind, TerminatorKind::Return) {
            match &mut returned {
                Some(returned) => {
                    returned.meet(&state);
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
                .ok_or(Issue {
                    span: terminator.source_info.span,
                    certain: false,
                })?
                .into_iter()
                .map(|(block, state)| (block, Some(state)))
                .collect::<Vec<_>>()
        } else {
            terminator.successors().map(|block| (block, None)).collect()
        };
        for (next, scalars) in successors {
            if !ranges.reachable(next) {
                continue;
            }
            let entries = &mut entries[next.as_usize()];
            let at = entries.iter().position(|entry| {
                !paths
                    || (entry.scalars == scalars
                        && entry.provenance == provenance)
            });
            let (at, changed) = if let Some(at) = at {
                (at, entries[at].memory.meet(&state))
            } else {
                if entries.len() >= 512 {
                    return Err(Issue {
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
            if changed {
                queue.push_back((next, at))
            }
        }
    }
    open.remove(&instance.def_id());
    let Some(returned) = returned else {
        return Err(Issue {
            span: body.span,
            certain: false,
        });
    };
    Ok(Outcome {
        arguments: returned.arguments,
        returned: returned.locals[RETURN_PLACE.as_usize()].clone(),
    })
}
