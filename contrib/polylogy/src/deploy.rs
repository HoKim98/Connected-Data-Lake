//! A deployment: the groups of a plan held as claims, each with the endpoint
//! its work runs behind.
//!
//! [`crate::Namespace::deploy`] takes every group of a [`Plan`] from the
//! owner of its machine in the group's form: this machine's ledger, the
//! peer gateway serving the machine, or a holder Pod on a writable cluster.
//! A group in the physical form on this machine runs in the calling
//! process; every other group runs behind an executor on the machine that
//! holds it. Dropping the deployment returns every group.

use alloc::{string::String, vec::Vec};

use polylogy_graph::{Calibration, Graph, Group, Plan};

use crate::{Report, Result, namespace::Claim};

/// Where the work of one group runs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Endpoint {
    /// In the calling process: the group sits on this machine in the
    /// physical form.
    InProcess,
    /// Behind an executor on the machine that holds the group.
    Executor {
        machine: String,
        /// The peer gateway serving the machine; `None` on this machine.
        gateway: Option<String>,
        lease: String,
    },
}

/// One group of a plan and the claim that holds it.
#[derive(Debug)]
#[must_use = "dropping a held group returns its devices"]
pub struct Held {
    pub group: Group,
    pub claim: Claim,
    pub endpoint: Endpoint,
}

/// The groups of one plan, held.
#[derive(Debug)]
#[must_use = "dropping a deployment returns its devices"]
pub struct Deployment {
    plan: Plan,
    held: Vec<Held>,
    graph: Graph,
    calibration: Calibration,
}

impl Deployment {
    pub(crate) const fn new(
        plan: Plan,
        held: Vec<Held>,
        graph: Graph,
        calibration: Calibration,
    ) -> Self {
        Self {
            plan,
            held,
            graph,
            calibration,
        }
    }

    /// The plan the deployment holds.
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The held groups in plan order.
    pub fn held(&self) -> &[Held] {
        &self.held
    }

    /// The namespace graph the plan read.
    pub const fn graph(&self) -> &Graph {
        &self.graph
    }

    /// The calibration the plan read.
    pub const fn calibration(&self) -> &Calibration {
        &self.calibration
    }

    /// Hands the held groups over; each returns its devices when it drops.
    pub fn into_held(self) -> Vec<Held> {
        self.held
    }

    /// Returns every group and answers the reports of the releases.
    pub async fn release(self) -> Result<Vec<Report>> {
        let mut reports = Vec::with_capacity(self.held.len());
        for held in self.held {
            reports.push(held.claim.release().await?);
        }
        Ok(reports)
    }
}
