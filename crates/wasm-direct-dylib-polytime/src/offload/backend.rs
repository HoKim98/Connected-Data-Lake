//! The backends a plan group opens through, by the runtime target its class
//! names.
//!
//! Every backend registers the classes it drives with the namespace a plan
//! reads and opens a held group as one resident execution with every
//! compiled stage loaded. The host lane runs a task's CPU body in place.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::sync::Arc;

use polytime_machine_npu::compiler::compile::PreparedOffloads;
use polytime_machine_npu::runtime::{
    DriverConfig, Hold, RngdBackend,
    backend::{self, AcceleratorClass, Endpoint, Held},
    driver::PeerDescriptor,
    resident::ResidentProgram,
};

use super::ResidentExecution;

/// One runtime target.
pub(super) trait Backend: Send + Sync {
    /// The target its classes name.
    fn target(&self) -> &'static str;
    /// The classes it drives.
    fn classes(&self) -> Vec<AcceleratorClass>;
    /// One held group as a resident execution with every stage loaded.
    fn open(
        &self,
        held: Held,
        prepared: &PreparedOffloads,
        members: &[String],
    ) -> Result<Box<dyn ResidentExecution>, String>;
}

/// Every backend this build carries.
pub(super) fn registry() -> Vec<Box<dyn Backend>> {
    vec![Box::new(Rngd)]
}

/// The RNGD cards the own driver serves.
struct Rngd;

impl Backend for Rngd {
    fn target(&self) -> &'static str {
        backend::TARGET
    }

    fn classes(&self) -> Vec<AcceleratorClass> {
        backend::classes()
    }

    /// Sessions over the group's cards in ring order, the group's chips joined
    /// as one peer group, the own bootstrap started on every card, and the
    /// stages loaded once over the group.
    fn open(
        &self,
        held: Held,
        prepared: &PreparedOffloads,
        members: &[String],
    ) -> Result<Box<dyn ResidentExecution>, String> {
        if held.endpoint != Endpoint::InProcess {
            return Err(format!(
                "group {} on {} runs behind an executor",
                held.group.id, held.group.machine
            ));
        }
        let (lease, shape) =
            (held.claim.lease().clone(), held.group.shape.clone());
        let hold: Hold = Arc::new(held);
        let template = DriverConfig {
            cache_programs: true,
            batch_runs: true,
            ..DriverConfig::default()
        };
        let mut sessions = RngdBackend::new()
            .and_then(|backend| backend.open(&lease, &shape, hold, &template))
            .map_err(|error| format!("device open: {error}"))?;
        for session in &mut sessions {
            session
                .configure_window()
                .map_err(|error| format!("device window: {error}"))?;
        }
        // Peer-group ordinals, and with them the stage chip indices, follow the
        // ring order of the group; a group of one card forms too, so every
        // card's own window and default slave follow its lease.
        let ids = sessions
            .iter()
            .zip(0_u32..)
            .map(|(session, ordinal)| (ordinal, session.config().chip))
            .collect::<Vec<_>>();
        for (session, ordinal) in sessions.iter_mut().zip(0_u32..) {
            let mut peers = ids
                .iter()
                .filter(|(index, _)| *index != ordinal)
                .map(|&(file_id, npu_id)| PeerDescriptor {
                    file_id,
                    npu_id,
                    dram_addr: 0,
                    dram_size: 0,
                })
                .collect::<Vec<_>>();
            session
                .set_peer_group(ordinal, false, &mut peers)
                .map_err(|error| format!("device peers: {error}"))?;
        }
        let bootstrap =
            polytime_machine_npu::runtime::pe_bootstrap::emit_image()?;
        std::thread::scope(|scope| {
            let booting = sessions
                .iter_mut()
                .map(|session| {
                    let image = &bootstrap;
                    scope.spawn(move || {
                        session.upload_bootstrap(image).map_err(|error| {
                            format!("bootstrap upload: {error}")
                        })?;
                        session
                            .start_pe()
                            .map_err(|error| format!("PE start: {error}"))
                    })
                })
                .collect::<Vec<_>>();
            for boot in booting {
                boot.join().map_err(|_| {
                    String::from("PE startup thread completed with a panic")
                })??;
            }
            Ok::<_, String>(())
        })?;
        // The cards' device records, with the cells the bootstrap installed,
        // describe the target every later compile lowers for.
        let target = RngdBackend::new()
            .and_then(|backend| backend.target(&lease))
            .map_err(|error| {
                format!("target of lease {}: {error}", lease.id)
            })?;
        polytime_machine_npu::compiler::target::install(target);
        Ok(Box::new(ResidentProgram::load(
            polytime_machine_npu::stage::StageSet::open(&prepared.output)?,
            members,
            sessions,
        )?))
    }
}
