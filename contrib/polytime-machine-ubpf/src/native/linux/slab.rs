use std::{collections::BTreeMap, string::String};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PageDescriptor {
    pub compound_head: u64,
    pub page_type: u32,
    pub slab_cache: u64,
}

#[derive(Clone)]
pub struct SlabMemory {
    page_shift: u8,
    slab_type: u8,
    translations: BTreeMap<u64, u64>,
    descriptors: BTreeMap<u64, PageDescriptor>,
}

impl SlabMemory {
    pub fn new(page_shift: u8, slab_type: u8) -> Result<Self, String> {
        if !(12..=24).contains(&page_shift) || slab_type < 0x80 {
            return Err("slab page representation".into());
        }
        Ok(Self {
            page_shift,
            slab_type,
            translations: BTreeMap::new(),
            descriptors: BTreeMap::new(),
        })
    }

    pub fn bind_page(
        &mut self,
        address: u64,
        descriptor: u64,
    ) -> Result<(), String> {
        if address == 0
            || address & ((1u64 << self.page_shift) - 1) != 0
            || descriptor == 0
            || descriptor & 7 != 0
        {
            return Err("slab page address".into());
        }
        if self
            .translations
            .get(&address)
            .is_some_and(|&previous| previous != descriptor)
        {
            return Err("slab page translation conflict".into());
        }
        self.translations.insert(address, descriptor);
        Ok(())
    }

    pub fn bind_descriptor(
        &mut self,
        address: u64,
        descriptor: PageDescriptor,
    ) -> Result<(), String> {
        if address == 0 || address & 7 != 0 {
            return Err("slab descriptor address".into());
        }
        if self
            .descriptors
            .get(&address)
            .is_some_and(|previous| *previous != descriptor)
        {
            return Err("slab descriptor conflict".into());
        }
        self.descriptors.insert(address, descriptor);
        Ok(())
    }

    pub fn cache(&self, address: u64) -> Result<u64, String> {
        if address == 0 {
            return Ok(0);
        }
        let page = address & !((1u64 << self.page_shift) - 1);
        let descriptor =
            self.translations.get(&page).ok_or("slab page input")?;
        let mut descriptor = self
            .descriptors
            .get(descriptor)
            .ok_or("slab descriptor input")?;
        if descriptor.compound_head & 1 != 0 {
            descriptor = self
                .descriptors
                .get(&(descriptor.compound_head - 1))
                .ok_or("slab compound head input")?;
        }
        if descriptor.page_type >> 24 != u32::from(self.slab_type) {
            return Ok(0);
        }
        if descriptor.slab_cache == 0 || descriptor.slab_cache & 7 != 0 {
            return Err("slab cache address".into());
        }
        Ok(descriptor.slab_cache)
    }
}
