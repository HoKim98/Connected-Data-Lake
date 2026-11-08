//! Marks a function item and a closure, whose empty bodies hold every
//! property.

use super::*;

const _: () = {
    fn void() {}

    require_always::<BoundedMemory, _>(void);
    require_always::<BoundedCost, _>(void);
    require_always::<BoundedSteps, _>(void);
    require_always::<BoundedLoops, _>(void);
    require_always::<BoundedMemory, _>(|| {});
    require_always::<BoundedCost, _>(|| {});
    require_always::<BoundedSteps, _>(|| {});
    require_always::<BoundedLoops, _>(|| {});
};
