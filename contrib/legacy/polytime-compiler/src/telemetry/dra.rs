//! Typed Kubernetes Dynamic Resource Allocation ingestion.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    environment::{
        DeviceClass as DeviceKind, DeviceInventory, DeviceResource, DraClaim,
        target_device_class,
    },
    target::Target,
};

/// A typed Kubernetes DRA `DeviceClass` projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceClass {
    pub driver: String,
    pub kind: DeviceKind,
    pub name: String,
    pub targets: Vec<Target>,
}

/// One opaque device advertised by a DRA `ResourceSlice`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub opaque_id: String,
}

/// A typed Kubernetes DRA `ResourceSlice` projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceSlice {
    pub class_name: String,
    pub devices: Vec<Device>,
    pub driver: String,
    pub node_name: Option<String>,
    pub pool: String,
    pub uid: String,
}

/// A typed Kubernetes DRA `ResourceClaim` projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceClaim {
    pub class_name: String,
    pub devices: Vec<String>,
    pub identity: DraClaim,
}

/// A rejected DRA object or lifecycle transition.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DraError {
    ClaimNotFound,
    ClassBusy,
    ClassConflict,
    ClassNotFound,
    DeviceBusy,
    DeviceConflict,
    DeviceNotFound,
    InvalidIdentity,
    InvalidTarget,
    SliceBusy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    class_name: String,
    opaque_id: String,
    slice_uid: String,
}

/// A typed, deterministic Kubernetes DRA lifecycle adapter.
///
/// Resource slices advertise unavailable physical devices. Preparing a claim
/// makes only its allocated opaque identities available to placement;
/// unpreparing disables them while retaining claim identity, and deleting the
/// claim removes that identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KubernetesDra {
    bindings: Vec<Binding>,
    classes: Vec<DeviceClass>,
}

impl KubernetesDra {
    /// Adds or updates one typed DRA device class.
    pub fn apply_device_class(
        &mut self,
        class: DeviceClass,
    ) -> Result<(), DraError> {
        validate_class(&class)?;
        if let Some(existing) = self
            .classes
            .iter_mut()
            .find(|existing| existing.name == class.name)
        {
            if *existing != class
                && self
                    .bindings
                    .iter()
                    .any(|binding| binding.class_name == class.name)
            {
                return Err(DraError::ClassBusy);
            }
            *existing = class;
        } else {
            self.classes.push(class);
        }
        self.classes.sort_by(|lhs, rhs| lhs.name.cmp(&rhs.name));
        Ok(())
    }

    /// Atomically applies one DRA resource slice to an inventory.
    pub fn apply_resource_slice(
        &mut self,
        inventory: &mut DeviceInventory,
        slice: ResourceSlice,
    ) -> Result<(), DraError> {
        validate_slice(&slice)?;
        let class = self
            .classes
            .iter()
            .find(|class| class.name == slice.class_name)
            .ok_or(DraError::ClassNotFound)?;
        if class.driver != slice.driver {
            return Err(DraError::ClassConflict);
        }
        let old = self
            .bindings
            .iter()
            .filter(|binding| binding.slice_uid == slice.uid)
            .collect::<Vec<_>>();
        if old.iter().any(|binding| {
            inventory
                .resource(&binding.opaque_id)
                .is_some_and(|device| device.claim.is_some())
        }) {
            return Err(DraError::SliceBusy);
        }
        for device in &slice.devices {
            if self.bindings.iter().any(|binding| {
                binding.opaque_id == device.opaque_id
                    && binding.slice_uid != slice.uid
            }) || inventory.resource(&device.opaque_id).is_some()
                && !old
                    .iter()
                    .any(|binding| binding.opaque_id == device.opaque_id)
            {
                return Err(DraError::DeviceConflict);
            }
        }

        let mut next_inventory = inventory.clone();
        let old_ids = old
            .iter()
            .map(|binding| binding.opaque_id.clone())
            .collect::<Vec<_>>();
        for id in &old_ids {
            next_inventory.remove(id);
        }
        self.bindings
            .retain(|binding| binding.slice_uid != slice.uid);
        for device in slice.devices {
            let mut resource = DeviceResource::new(
                device.opaque_id.clone(),
                class.kind,
                class.targets.clone(),
            );
            resource.available = false;
            next_inventory.insert(resource);
            self.bindings.push(Binding {
                class_name: slice.class_name.clone(),
                opaque_id: device.opaque_id,
                slice_uid: slice.uid.clone(),
            });
        }
        self.bindings
            .sort_by(|lhs, rhs| lhs.opaque_id.cmp(&rhs.opaque_id));
        *inventory = next_inventory;
        Ok(())
    }

    /// Deletes a claim and clears every matching opaque claim identity.
    pub fn delete_claim(
        &self,
        inventory: &mut DeviceInventory,
        identity: &DraClaim,
    ) -> Result<(), DraError> {
        transition_claim(inventory, identity, ClaimTransition::Delete)
    }

    /// Removes one unclaimed resource slice and all of its devices.
    pub fn delete_resource_slice(
        &mut self,
        inventory: &mut DeviceInventory,
        uid: &str,
    ) -> Result<(), DraError> {
        if uid.is_empty() {
            return Err(DraError::InvalidIdentity);
        }
        let devices = self
            .bindings
            .iter()
            .filter(|binding| binding.slice_uid == uid)
            .map(|binding| binding.opaque_id.clone())
            .collect::<Vec<_>>();
        if devices.is_empty() {
            return Err(DraError::DeviceNotFound);
        }
        if devices.iter().any(|id| {
            inventory
                .resource(id)
                .is_some_and(|device| device.claim.is_some())
        }) {
            return Err(DraError::SliceBusy);
        }
        for id in &devices {
            inventory.remove(id);
        }
        self.bindings.retain(|binding| binding.slice_uid != uid);
        Ok(())
    }

    /// Atomically prepares a resource claim for compiler placement.
    pub fn prepare_claim(
        &self,
        inventory: &mut DeviceInventory,
        claim: &ResourceClaim,
    ) -> Result<(), DraError> {
        validate_claim(claim)?;
        if !self
            .classes
            .iter()
            .any(|class| class.name == claim.class_name)
        {
            return Err(DraError::ClassNotFound);
        }
        for id in &claim.devices {
            let binding = self
                .bindings
                .iter()
                .find(|binding| binding.opaque_id == *id)
                .ok_or(DraError::DeviceNotFound)?;
            if binding.class_name != claim.class_name {
                return Err(DraError::ClassConflict);
            }
            let device =
                inventory.resource(id).ok_or(DraError::DeviceNotFound)?;
            if device
                .claim
                .as_ref()
                .is_some_and(|existing| existing != &claim.identity)
            {
                return Err(DraError::DeviceBusy);
            }
        }

        let mut next = inventory.clone();
        for id in &claim.devices {
            let device = next
                .resource_mut(id)
                .ok_or(DraError::DeviceNotFound)?;
            device.available = true;
            device.claim = Some(claim.identity.clone());
        }
        *inventory = next;
        Ok(())
    }

    /// Marks a prepared claim unavailable while preserving its identity.
    pub fn unprepare_claim(
        &self,
        inventory: &mut DeviceInventory,
        identity: &DraClaim,
    ) -> Result<(), DraError> {
        transition_claim(inventory, identity, ClaimTransition::Unprepare)
    }
}

#[derive(Copy, Clone)]
enum ClaimTransition {
    Delete,
    Unprepare,
}

fn transition_claim(
    inventory: &mut DeviceInventory,
    identity: &DraClaim,
    transition: ClaimTransition,
) -> Result<(), DraError> {
    validate_identity(identity)?;
    if !inventory
        .resources()
        .iter()
        .any(|device| device.claim.as_ref() == Some(identity))
    {
        return Err(DraError::ClaimNotFound);
    }
    let ids = inventory
        .resources()
        .iter()
        .filter(|device| device.claim.as_ref() == Some(identity))
        .map(|device| device.id.clone())
        .collect::<Vec<_>>();
    for id in ids {
        let device = inventory
            .resource_mut(&id)
            .ok_or(DraError::DeviceNotFound)?;
        device.available = false;
        if matches!(transition, ClaimTransition::Delete) {
            device.claim = None;
        }
    }
    Ok(())
}

fn validate_claim(claim: &ResourceClaim) -> Result<(), DraError> {
    validate_identity(&claim.identity)?;
    if claim.class_name.is_empty() || claim.devices.is_empty() {
        return Err(DraError::InvalidIdentity);
    }
    validate_unique(claim.devices.iter().map(String::as_str))
}

fn validate_class(class: &DeviceClass) -> Result<(), DraError> {
    if class.driver.is_empty()
        || class.name.is_empty()
        || class.targets.is_empty()
    {
        return Err(DraError::InvalidIdentity);
    }
    if class
        .targets
        .iter()
        .any(|target| target_device_class(target) != class.kind)
    {
        return Err(DraError::InvalidTarget);
    }
    let mut targets = class.targets.clone();
    targets.sort();
    targets.dedup();
    if targets.len() != class.targets.len() {
        return Err(DraError::InvalidTarget);
    }
    Ok(())
}

fn validate_identity(identity: &DraClaim) -> Result<(), DraError> {
    if identity.namespace.is_empty()
        || identity.name.is_empty()
        || identity.uid.is_empty()
    {
        return Err(DraError::InvalidIdentity);
    }
    Ok(())
}

fn validate_slice(slice: &ResourceSlice) -> Result<(), DraError> {
    if slice.class_name.is_empty()
        || slice.driver.is_empty()
        || slice.pool.is_empty()
        || slice.uid.is_empty()
        || slice.node_name.as_deref().is_some_and(str::is_empty)
        || slice
            .devices
            .iter()
            .any(|device| device.opaque_id.is_empty())
    {
        return Err(DraError::InvalidIdentity);
    }
    validate_unique(
        slice.devices.iter().map(|device| device.opaque_id.as_str()),
    )
}

fn validate_unique<'a>(
    values: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), DraError> {
    for (index, value) in values.clone().enumerate() {
        if values.clone().take(index).any(|seen| seen == value) {
            return Err(DraError::DeviceConflict);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::{
        environment::{DeviceClass as DeviceKind, DeviceInventory, DraClaim},
        target::Target,
        telemetry::dra::{
            Device, DeviceClass, DraError, KubernetesDra, ResourceClaim,
            ResourceSlice,
        },
    };

    fn class() -> DeviceClass {
        DeviceClass {
            driver: String::from("gpu.example.io"),
            kind: DeviceKind::Gpu,
            name: String::from("gpu.example.io/fast"),
            targets: vec![Target::Cuda, Target::Ptx],
        }
    }

    fn claim() -> ResourceClaim {
        ResourceClaim {
            class_name: String::from("gpu.example.io/fast"),
            devices: vec![String::from("opaque-gpu-a")],
            identity: DraClaim {
                namespace: String::from("default"),
                name: String::from("work"),
                uid: String::from("claim-uid"),
            },
        }
    }

    fn slice() -> ResourceSlice {
        ResourceSlice {
            class_name: String::from("gpu.example.io/fast"),
            devices: vec![Device {
                opaque_id: String::from("opaque-gpu-a"),
            }],
            driver: String::from("gpu.example.io"),
            node_name: Some(String::from("worker-a")),
            pool: String::from("pool-a"),
            uid: String::from("slice-uid"),
        }
    }

    #[test]
    fn claim_lifecycle_controls_availability_and_identity() {
        let mut dra = KubernetesDra::default();
        let mut inventory = DeviceInventory::default();
        dra.apply_device_class(class()).unwrap();
        dra.apply_resource_slice(&mut inventory, slice()).unwrap();
        assert!(!inventory.resource("opaque-gpu-a").unwrap().available);
        assert_eq!(inventory.resource("opaque-gpu-a").unwrap().claim, None);

        let claim = claim();
        dra.prepare_claim(&mut inventory, &claim).unwrap();
        let prepared = inventory.resource("opaque-gpu-a").unwrap();
        assert!(prepared.available);
        assert_eq!(prepared.claim.as_ref(), Some(&claim.identity));

        dra.unprepare_claim(&mut inventory, &claim.identity)
            .unwrap();
        let unprepared = inventory.resource("opaque-gpu-a").unwrap();
        assert!(!unprepared.available);
        assert_eq!(unprepared.claim.as_ref(), Some(&claim.identity));

        dra.delete_claim(&mut inventory, &claim.identity).unwrap();
        assert_eq!(inventory.resource("opaque-gpu-a").unwrap().claim, None);
        dra.delete_resource_slice(&mut inventory, "slice-uid")
            .unwrap();
        assert!(inventory.resource("opaque-gpu-a").is_none());
    }

    #[test]
    fn failed_multi_device_prepare_is_atomic() {
        let mut dra = KubernetesDra::default();
        let mut inventory = DeviceInventory::default();
        dra.apply_device_class(class()).unwrap();
        dra.apply_resource_slice(&mut inventory, slice()).unwrap();
        let mut claim = claim();
        claim.devices.push(String::from("missing"));
        assert_eq!(
            dra.prepare_claim(&mut inventory, &claim),
            Err(DraError::DeviceNotFound)
        );
        let device = inventory.resource("opaque-gpu-a").unwrap();
        assert!(!device.available);
        assert_eq!(device.claim, None);
    }
}
