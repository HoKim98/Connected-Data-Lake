//! Admission of complete request routes under host memory and ownership limits.
//!
//! The caller supplies complete routes, including their role placement and all
//! objects held through completion acknowledgement. It keeps each admitted
//! route in [`Active`] until that acknowledgement releases its objects and
//! exclusive tokens. The caller sizes the queued window for exhaustive search.
//! Shared inputs use `(host, domain, key)` identities. The caller guarantees
//! immutable contents and every participant's authority within the domain.
//! Each guest's private maximum, including worst-case copy-on-write pages,
//! remains a separate [`Object`] reservation alongside the shared input bytes.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use wasm_direct_core::primitive::Primitive;

/// Memory available for complete request objects on one host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBudget {
    pub host: String,
    pub bytes: u64,
}

/// One private reservation charged separately for each complete request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Object {
    pub key: String,
    pub host: String,
    pub bytes: u64,
}

/// Immutable input backing reserved once per `(host, domain, key)` identity.
/// The caller supplies a common byte size and grants every user domain access.
/// Each route names an identity once; duplicate identities make it ineligible.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedObject {
    pub key: String,
    pub host: String,
    pub domain: String,
    pub bytes: u64,
}

/// The host that executes one role of a complete route.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub role: String,
    pub host: String,
}

/// A complete execution candidate supplied by the caller.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub key: String,
    pub roles: Vec<Role>,
    pub objects: Vec<Object>,
    /// Shared inputs, separate from each guest's private maximum reservation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared: Vec<SharedObject>,
    /// GPU identities and object domains owned through completion ACK.
    pub exclusive: Vec<String>,
    /// Finite, positive completion cost for the whole route.
    pub seconds: f64,
}

/// One queued request and the explicit host policy for each role.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Demand {
    pub id: u32,
    pub allowed_hosts: BTreeMap<String, Vec<String>>,
    pub routes: Vec<Route>,
}

/// A previously admitted request retaining its full route reservations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Active {
    pub id: u32,
    pub route: Route,
}

/// New admissions and the combined active and newly admitted reservations.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Admission {
    pub chosen: Vec<(u32, Route)>,
    /// Private sums plus shared identities on each host, including zero
    /// totals.
    pub reserved: BTreeMap<String, u64>,
    /// Longest route in the new cohort; an empty cohort has cost zero.
    pub seconds: f64,
}

/// Choose the largest feasible cohort, then its smallest longest-route cost.
/// Equal outcomes retain queued request order and candidate route order.
///
/// Every role in `allowed_hosts` appears exactly once at an allowed host.
/// A candidate participates when its cost is finite and positive, its object
/// keys are distinct, and its objects fit known host budgets. Existing active
/// routes retain the policy decision under which the caller admitted them.
/// Shared identities are distinct within each route and retain the same byte
/// size across active and chosen routes. Active conflicts return an error;
/// conflicting candidate combinations are skipped. Each shared identity costs
/// its bytes once across the full active and newly admitted set.
///
/// Budget hosts and request IDs across both input lists must be distinct.
/// Malformed active state and conflicting active ownership return an error;
/// candidate eligibility selects which queued routes enter the search.
/// Search explores the caller-sized window with memory and token pruning.
pub fn admit(
    budgets: &[HostBudget],
    active: &[Active],
    queued: &[Demand],
) -> Result<Admission, String> {
    let mut limits = BTreeMap::new();
    let mut reserved = BTreeMap::new();
    for budget in budgets {
        if limits.insert(budget.host.clone(), budget.bytes).is_some() {
            return Err(format!("duplicate budget host {}", budget.host));
        }
        reserved.insert(budget.host.clone(), 0_u64);
    }

    let mut ids = BTreeSet::new();
    let mut exclusive = BTreeSet::new();
    let mut shared = BTreeMap::new();
    for request in active {
        if !ids.insert(request.id) {
            return Err(format!("duplicate request id {}", request.id));
        }
        let bytes = reservations(&request.route, &limits, &mut shared)
            .map_err(|reason| {
                format!("active request {}: {reason}", request.id)
            })?;
        for token in &request.route.exclusive {
            if exclusive.contains(token) {
                return Err(format!(
                    "active request {} conflicts on token {token}",
                    request.id
                ));
            }
        }
        for (host, bytes) in bytes {
            let total =
                reserved[&host].checked_add(bytes).ok_or_else(|| {
                    format!("active reservation overflow on host {host}")
                })?;
            if total > limits[&host] {
                return Err(format!(
                    "active reservations exceed budget on host {host}"
                ));
            }
            reserved.insert(host, total);
        }
        exclusive.extend(request.route.exclusive.iter().cloned());
    }

    let mut candidates = Vec::with_capacity(queued.len());
    for demand in queued {
        if !ids.insert(demand.id) {
            return Err(format!("duplicate request id {}", demand.id));
        }
        let mut routes = Vec::new();
        for route in &demand.routes {
            let roles: BTreeSet<_> =
                route.roles.iter().map(|role| &role.role).collect();
            let allowed = roles.len() == route.roles.len()
                && roles.len() == demand.allowed_hosts.len()
                && route.roles.iter().all(|role| {
                    demand
                        .allowed_hosts
                        .get(&role.role)
                        .is_some_and(|hosts| hosts.contains(&role.host))
                });
            if allowed
                && reservations(route, &limits, &mut BTreeMap::new()).is_ok()
            {
                routes.push(route);
            }
        }
        candidates.push(routes);
    }

    let mut current = Admission {
        chosen: Vec::new(),
        reserved,
        seconds: 0.0,
    };
    let mut best = current.clone();
    Search {
        queued,
        candidates,
        limits: &limits,
    }
    .walk(0, &mut current, &mut exclusive, &shared, &mut best);
    Ok(best)
}

type SharedIdentity = (String, String, String);
type SharedReservations = BTreeMap<SharedIdentity, u64>;

/// Add a route's private bytes and newly encountered shared identities.
fn reservations(
    route: &Route,
    limits: &BTreeMap<String, u64>,
    shared: &mut SharedReservations,
) -> Result<BTreeMap<String, u64>, String> {
    if !route.seconds.is_finite() || route.seconds <= 0.0 {
        return Err(format!(
            "route {} requires finite positive seconds",
            route.key
        ));
    }
    let mut keys = BTreeSet::new();
    let mut reserved = BTreeMap::<String, u64>::new();
    for object in &route.objects {
        if !keys.insert(&object.key) {
            return Err(format!(
                "route {} repeats object key {}",
                route.key, object.key
            ));
        }
        let limit = limits.get(&object.host).ok_or_else(|| {
            format!(
                "object {} requires host budget {}",
                object.key, object.host
            )
        })?;
        let bytes = reserved.entry(object.host.clone()).or_default();
        *bytes = bytes.checked_add(object.bytes).ok_or_else(|| {
            format!(
                "route {} reservation overflow on {}",
                route.key, object.host
            )
        })?;
        if *bytes > *limit {
            return Err(format!(
                "route {} exceeds host budget {}",
                route.key, object.host
            ));
        }
    }
    let mut identities = BTreeSet::new();
    for object in &route.shared {
        let identity = (
            object.host.clone(),
            object.domain.clone(),
            object.key.clone(),
        );
        if !identities.insert(identity.clone()) {
            return Err(format!(
                "route {} repeats shared identity {identity:?}",
                route.key
            ));
        }
        let limit = limits.get(&object.host).ok_or_else(|| {
            format!(
                "shared object {} requires host budget {}",
                object.key, object.host
            )
        })?;
        if let Some(bytes) = shared.get(&identity) {
            if *bytes != object.bytes {
                return Err(format!(
                    "shared identity {identity:?} has conflicting byte sizes"
                ));
            }
            continue;
        }
        let bytes = reserved.entry(object.host.clone()).or_default();
        *bytes = bytes.checked_add(object.bytes).ok_or_else(|| {
            format!(
                "route {} reservation overflow on {}",
                route.key, object.host
            )
        })?;
        if *bytes > *limit {
            return Err(format!(
                "route {} exceeds host budget {}",
                route.key, object.host
            ));
        }
        shared.insert(identity, object.bytes);
    }
    Ok(reserved)
}

struct Search<'a> {
    queued: &'a [Demand],
    candidates: Vec<Vec<&'a Route>>,
    limits: &'a BTreeMap<String, u64>,
}

impl Search<'_> {
    fn walk(
        &self,
        position: usize,
        current: &mut Admission,
        exclusive: &mut BTreeSet<String>,
        shared: &SharedReservations,
        best: &mut Admission,
    ) {
        if current.chosen.len() + self.queued.len() - position
            < best.chosen.len()
        {
            return;
        }
        if position == self.queued.len() {
            if current.chosen.len() > best.chosen.len()
                || (current.chosen.len() == best.chosen.len()
                    && current.seconds < best.seconds)
            {
                *best = current.clone();
            }
            return;
        }

        for &route in &self.candidates[position] {
            if route
                .exclusive
                .iter()
                .any(|token| exclusive.contains(token))
            {
                continue;
            }
            let mut next_shared = shared.clone();
            let added = match reservations(route, self.limits, &mut next_shared)
            {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            if added.iter().any(|(host, bytes)| {
                *bytes > self.limits[host] - current.reserved[host]
            }) {
                continue;
            }

            let seconds = current.seconds;
            current.seconds = current.seconds.max(route.seconds);
            current
                .chosen
                .push((self.queued[position].id, route.clone()));
            for (host, bytes) in &added {
                *current.reserved.entry(host.clone()).or_default() += bytes;
            }
            exclusive.extend(route.exclusive.iter().cloned());
            self.walk(position + 1, current, exclusive, &next_shared, best);
            for token in &route.exclusive {
                exclusive.remove(token);
            }
            for (host, bytes) in &added {
                *current.reserved.entry(host.clone()).or_default() -= bytes;
            }
            current.chosen.pop();
            current.seconds = seconds;
        }

        self.walk(position + 1, current, exclusive, shared, best);
    }
}

/// One barrier-delimited cohort and its immutable input ownership changes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BatchStep {
    pub chosen: Vec<(u32, Route)>,
    /// Return these resident inputs before loading or starting the cohort.
    pub release_before: Vec<SharedObject>,
    /// Materialize these inputs once before starting the cohort.
    pub load: Vec<SharedObject>,
    /// Retain these inputs after every chosen request acknowledges completion.
    /// Return every other live input and all private objects at that barrier.
    pub keep_after: Vec<SharedObject>,
    /// All live shared inputs plus the chosen requests' private reservations.
    pub reserved: BTreeMap<String, u64>,
    /// Maximum complete-route cost among the chosen requests.
    pub seconds: f64,
}

/// Complete execution of the caller's finite, independent request window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BatchPlan {
    pub steps: Vec<BatchStep>,
    /// Sum of wave costs, reported with ordinary f64 addition.
    pub seconds: f64,
    /// Input bytes loaded across all waves; initial residents are already
    /// held.
    pub loaded_bytes: u64,
}

/// Jointly choose every request's route, wave, and retained immutable inputs.
///
/// The caller starts at a barrier with no active requests. All jobs are
/// independent and every supplied route is a complete execution choice.
/// Private objects and exclusive tokens last through their wave's completion
/// acknowledgements. Shared identities, domain authority, and private COW
/// maxima retain the meanings used by [`admit`]. Each identity has one byte
/// size across the initial residents and every supplied route. Initial
/// residents are distinct and fit their host budgets. Ineligible routes are
/// skipped; every queued request must have an eligible route.
///
/// The objective minimizes the sum of maximum route costs, then loaded input
/// bytes. Cost comparisons accumulate the positive f64 inputs as exact binary
/// sums; the public total is rounded by f64 addition. Equal objectives retain
/// the first request/route traversal. Optional retention considers keeping an
/// input before dropping it. The final step retains zero inputs. An empty
/// request window returns a zero-cost cleanup step when residents exist.
///
/// States consist of completed jobs and retained shared identities. The search
/// enumerates feasible route cohorts and retained-input subsets, merges
/// equivalent cohorts, and memoizes states. Budget pruning and admissible cost
/// and load lower bounds preserve the full objective. Route combinations and
/// job/input subsets remain exponential; the caller controls the window size.
/// This API has no fixed job-count limit. Unrepresentable output totals return
/// an error.
pub fn plan_batch(
    budgets: &[HostBudget],
    resident: &[SharedObject],
    queued: &[Demand],
) -> Result<BatchPlan, String> {
    let mut limits = BTreeMap::new();
    for budget in budgets {
        if limits.insert(budget.host.clone(), budget.bytes).is_some() {
            return Err(format!("duplicate budget host {}", budget.host));
        }
    }
    let hosts: Vec<_> = limits.keys().cloned().collect();
    let host_positions: BTreeMap<_, _> = hosts
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, host)| (host, index))
        .collect();
    let host_limits: Vec<_> = hosts.iter().map(|host| limits[host]).collect();
    let mut initial_bytes = alloc::vec![0_u64; hosts.len()];
    let mut initial_identities = BTreeSet::new();
    for object in resident {
        let identity = (
            object.host.clone(),
            object.domain.clone(),
            object.key.clone(),
        );
        if !initial_identities.insert(identity.clone()) {
            return Err(format!("duplicate resident identity {identity:?}"));
        }
        let host = *host_positions.get(&object.host).ok_or_else(|| {
            format!("resident object requires host budget {}", object.host)
        })?;
        initial_bytes[host] = initial_bytes[host]
            .checked_add(object.bytes)
            .ok_or_else(|| {
                format!("resident reservation overflow on {}", object.host)
            })?;
        if initial_bytes[host] > host_limits[host] {
            return Err(format!(
                "resident reservations exceed budget on {}",
                object.host
            ));
        }
    }
    let mut sizes = BTreeMap::new();
    for object in resident.iter().chain(
        queued
            .iter()
            .flat_map(|job| job.routes.iter())
            .flat_map(|route| route.shared.iter()),
    ) {
        let identity = (
            object.host.clone(),
            object.domain.clone(),
            object.key.clone(),
        );
        if sizes
            .insert(identity.clone(), object.bytes)
            .is_some_and(|bytes| bytes != object.bytes)
        {
            return Err(format!(
                "shared identity {identity:?} has conflicting byte sizes"
            ));
        }
    }
    let mut ids = BTreeSet::new();
    let mut eligible = Vec::with_capacity(queued.len());
    for demand in queued {
        if !ids.insert(demand.id) {
            return Err(format!("duplicate request id {}", demand.id));
        }
        let mut routes = Vec::new();
        for route in &demand.routes {
            let roles: BTreeSet<_> =
                route.roles.iter().map(|role| &role.role).collect();
            let allowed = roles.len() == route.roles.len()
                && roles.len() == demand.allowed_hosts.len()
                && route.roles.iter().all(|role| {
                    demand
                        .allowed_hosts
                        .get(&role.role)
                        .is_some_and(|allowed| allowed.contains(&role.host))
                });
            if allowed
                && reservations(route, &limits, &mut BTreeMap::new()).is_ok()
            {
                routes.push(route);
            }
        }
        if routes.is_empty() {
            return Err(format!("request {} has no eligible route", demand.id));
        }
        eligible.push(routes);
    }
    if queued.is_empty() {
        let steps = if resident.is_empty() {
            Vec::new()
        } else {
            alloc::vec![BatchStep {
                release_before: resident.to_vec(),
                reserved: hosts.iter().cloned().map(|host| (host, 0)).collect(),
                ..BatchStep::default()
            }]
        };
        return Ok(BatchPlan {
            steps,
            ..BatchPlan::default()
        });
    }
    let mut catalog = BTreeMap::new();
    for object in resident.iter().chain(
        eligible
            .iter()
            .flat_map(|routes| routes.iter())
            .flat_map(|route| route.shared.iter()),
    ) {
        let identity = (
            object.host.clone(),
            object.domain.clone(),
            object.key.clone(),
        );
        catalog.entry(identity).or_insert_with(|| object.clone());
    }
    let object_positions: BTreeMap<_, _> = catalog
        .keys()
        .cloned()
        .enumerate()
        .map(|(index, identity)| (identity, index))
        .collect();
    let objects: Vec<_> = catalog.into_values().collect();
    let object_hosts: Vec<_> = objects
        .iter()
        .map(|object| host_positions[&object.host])
        .collect();
    let initial: Vec<_> = initial_identities
        .iter()
        .map(|identity| object_positions[identity])
        .collect();
    let mut candidates = Vec::with_capacity(queued.len());
    let mut minimum = Vec::with_capacity(queued.len());
    let mut required = Vec::with_capacity(queued.len());
    let mut possible = Vec::with_capacity(queued.len());
    for routes in &eligible {
        let mut choices = Vec::new();
        let mut least = f64::INFINITY;
        for &route in routes {
            let mut private = alloc::vec![0_u64; hosts.len()];
            for object in &route.objects {
                private[host_positions[&object.host]] += object.bytes;
            }
            let mut shared: Vec<_> = route
                .shared
                .iter()
                .map(|object| {
                    object_positions[&(
                        object.host.clone(),
                        object.domain.clone(),
                        object.key.clone(),
                    )]
                })
                .collect();
            shared.sort_unstable();
            least = least.min(route.seconds);
            choices.push(BatchCandidate {
                route,
                private,
                shared,
            });
        }
        let mut common: BTreeSet<_> =
            choices[0].shared.iter().copied().collect();
        let mut all = BTreeSet::new();
        for choice in &choices {
            common.retain(|object| choice.shared.binary_search(object).is_ok());
            all.extend(choice.shared.iter().copied());
        }
        minimum.push(least);
        required.push(common);
        possible.push(all);
        candidates.push(choices);
    }
    let mut builder = BatchCohorts {
        queued,
        candidates: &candidates,
        limits: &host_limits,
        objects: &objects,
        object_hosts: &object_hosts,
        seen: BTreeSet::new(),
        cohorts: Vec::new(),
    };
    builder.walk(
        0,
        &mut Vec::new(),
        &alloc::vec![0_u64; hosts.len()],
        &BTreeSet::new(),
        &BTreeSet::new(),
        0.0,
    );
    let cohorts = builder.cohorts;
    let mut planner = BatchPlanner {
        hosts,
        limits: host_limits,
        objects,
        object_hosts,
        cohorts,
        minimum,
        required,
        possible,
        memo: BTreeMap::new(),
    };
    let solution = planner.solve(alloc::vec![false; queued.len()], initial)?;
    let seconds = solution
        .steps
        .iter()
        .fold(0.0, |sum, step| sum + step.seconds);
    if !seconds.is_finite() {
        return Err(String::from("batch cost exceeds finite f64 output"));
    }
    let loaded_bytes = u64::try_from(solution.loaded_bytes)
        .map_err(|_| String::from("batch loaded bytes exceed u64 output"))?;
    Ok(BatchPlan {
        steps: solution.steps,
        seconds,
        loaded_bytes,
    })
}

struct BatchCandidate<'a> {
    route: &'a Route,
    private: Vec<u64>,
    shared: Vec<usize>,
}

#[derive(Clone)]
struct BatchCohort {
    chosen: Vec<(u32, Route)>,
    jobs: Vec<usize>,
    shared: Vec<usize>,
    reserved: Vec<u64>,
    seconds: f64,
    cost: BatchCost,
}

/// The identity of one cohort: its jobs, its shared objects, its private
/// reservation per host and the bits of its seconds.
type CohortKey = (Vec<usize>, Vec<usize>, Vec<u64>, u64);

struct BatchCohorts<'a> {
    queued: &'a [Demand],
    candidates: &'a [Vec<BatchCandidate<'a>>],
    limits: &'a [u64],
    objects: &'a [SharedObject],
    object_hosts: &'a [usize],
    seen: BTreeSet<CohortKey>,
    cohorts: Vec<BatchCohort>,
}

impl BatchCohorts<'_> {
    fn walk(
        &mut self,
        position: usize,
        chosen: &mut Vec<(usize, usize)>,
        private: &[u64],
        shared: &BTreeSet<usize>,
        exclusive: &BTreeSet<String>,
        seconds: f64,
    ) {
        if position == self.queued.len() {
            if chosen.is_empty() {
                return;
            }
            let jobs: Vec<_> = chosen.iter().map(|&(job, _)| job).collect();
            let shared: Vec<_> = shared.iter().copied().collect();
            if !self.seen.insert((
                jobs.clone(),
                shared.clone(),
                private.to_vec(),
                seconds.to_bits(),
            )) {
                return;
            }
            let mut reserved = private.to_vec();
            for &object in &shared {
                reserved[self.object_hosts[object]] +=
                    self.objects[object].bytes;
            }
            self.cohorts.push(BatchCohort {
                chosen: chosen
                    .iter()
                    .map(|&(job, route)| {
                        (
                            self.queued[job].id,
                            self.candidates[job][route].route.clone(),
                        )
                    })
                    .collect(),
                jobs,
                shared,
                reserved,
                seconds,
                cost: BatchCost::from_seconds(seconds),
            });
            return;
        }
        for route in 0..self.candidates[position].len() {
            let candidate = &self.candidates[position][route];
            if candidate
                .route
                .exclusive
                .iter()
                .any(|token| exclusive.contains(token))
            {
                continue;
            }
            let mut next_private = private.to_vec();
            let mut fits = true;
            for (host, &bytes) in candidate.private.iter().enumerate() {
                if bytes > self.limits[host] - next_private[host] {
                    fits = false;
                    break;
                }
                next_private[host] += bytes;
            }
            if !fits {
                continue;
            }
            let mut next_shared = shared.clone();
            next_shared.extend(candidate.shared.iter().copied());
            let mut total = next_private.clone();
            for &object in &next_shared {
                let host = self.object_hosts[object];
                if self.objects[object].bytes > self.limits[host] - total[host]
                {
                    fits = false;
                    break;
                }
                total[host] += self.objects[object].bytes;
            }
            if !fits {
                continue;
            }
            let mut next_exclusive = exclusive.clone();
            next_exclusive.extend(candidate.route.exclusive.iter().cloned());
            let cost = seconds.max(candidate.route.seconds);
            chosen.push((position, route));
            self.walk(
                position + 1,
                chosen,
                &next_private,
                &next_shared,
                &next_exclusive,
                cost,
            );
            chosen.pop();
        }
        self.walk(position + 1, chosen, private, shared, exclusive, seconds);
    }
}

// Every finite positive f64 is an integer multiple of 2^-1074. Limbs keep
// objective sums and lower-bound comparisons exact through memoized suffixes.
#[derive(Clone, Default, PartialEq, Eq)]
struct BatchCost(Vec<u64>);

impl BatchCost {
    fn from_seconds(seconds: f64) -> Self {
        let bits = seconds.to_bits();
        let exponent = ((bits >> 52) & 2047).to_usize_or_max();
        let mantissa = (bits & ((1_u64 << 52) - 1))
            | if exponent == 0 { 0 } else { 1_u64 << 52 };
        let shift = exponent.saturating_sub(1);
        let word = shift / 64;
        let bit = shift % 64;
        let mut limbs = alloc::vec![0; word + 2];
        limbs[word] = mantissa << bit;
        if bit != 0 {
            limbs[word + 1] = mantissa >> (64 - bit);
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Self(limbs)
    }

    fn add(&self, other: &Self) -> Self {
        let length = self.0.len().max(other.0.len());
        let mut limbs = Vec::with_capacity(length + 1);
        let mut carry = false;
        for index in 0..length {
            let (sum, first) = self
                .0
                .get(index)
                .copied()
                .unwrap_or(0)
                .overflowing_add(other.0.get(index).copied().unwrap_or(0));
            let (sum, second) = sum.overflowing_add(u64::from(carry));
            limbs.push(sum);
            carry = first || second;
        }
        if carry {
            limbs.push(1);
        }
        Self(limbs)
    }
}

impl Ord for BatchCost {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

impl PartialOrd for BatchCost {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Default)]
struct BatchSolution {
    steps: Vec<BatchStep>,
    cost: BatchCost,
    loaded_bytes: u128,
}

/// One cohort a plan step tries, with what stays fixed while the step decides
/// which resident objects it keeps.
struct BatchChoice<'a> {
    cohort: &'a BatchCohort,
    done: &'a [bool],
    resident: &'a [usize],
    extras: &'a [usize],
    future: &'a BTreeSet<usize>,
    loaded: u128,
    target: &'a (BatchCost, u128),
}

struct BatchPlanner {
    hosts: Vec<String>,
    limits: Vec<u64>,
    objects: Vec<SharedObject>,
    object_hosts: Vec<usize>,
    cohorts: Vec<BatchCohort>,
    minimum: Vec<f64>,
    required: Vec<BTreeSet<usize>>,
    possible: Vec<BTreeSet<usize>>,
    memo: BTreeMap<(Vec<bool>, Vec<usize>), BatchSolution>,
}

impl BatchPlanner {
    fn lower_bound(
        &self,
        done: &[bool],
        resident: &[usize],
    ) -> Result<(BatchCost, u128), String> {
        let remaining = done.iter().filter(|&&done| !done).count();
        if remaining == 0 {
            return Ok((BatchCost::default(), 0));
        }
        let mut largest = 0;
        let mut least = f64::INFINITY;
        for cohort in &self.cohorts {
            if cohort.jobs.iter().all(|&job| !done[job]) {
                largest = largest.max(cohort.jobs.len());
                least = least.min(cohort.seconds);
            }
        }
        if largest == 0 {
            return Err(String::from(
                "remaining requests have no feasible cohort",
            ));
        }
        let waves = remaining / largest + usize::from(remaining % largest != 0);
        let one = BatchCost::from_seconds(least);
        let mut cost = BatchCost::default();
        for _ in 0..waves {
            cost = cost.add(&one);
        }
        let mut mandatory = BTreeSet::new();
        for (job, &done) in done.iter().enumerate() {
            if done {
                continue;
            }
            cost = cost.max(BatchCost::from_seconds(self.minimum[job]));
            mandatory.extend(self.required[job].iter().copied());
        }
        let mut loaded = 0_u128;
        for object in mandatory {
            if resident.binary_search(&object).is_err() {
                loaded = loaded
                    .checked_add(u128::from(self.objects[object].bytes))
                    .ok_or_else(|| {
                        String::from("batch input lower bound overflow")
                    })?;
            }
        }
        Ok((cost, loaded))
    }

    fn solve(
        &mut self,
        done: Vec<bool>,
        resident: Vec<usize>,
    ) -> Result<BatchSolution, String> {
        if done.iter().all(|&done| done) {
            return Ok(BatchSolution::default());
        }
        let key = (done.clone(), resident.clone());
        if let Some(solution) = self.memo.get(&key) {
            return Ok(solution.clone());
        }
        let target = self.lower_bound(&done, &resident)?;
        let mut best = None;
        for index in 0..self.cohorts.len() {
            let cohort = self.cohorts[index].clone();
            if cohort.jobs.iter().any(|&job| done[job]) {
                continue;
            }
            let mut next_done = done.clone();
            for &job in &cohort.jobs {
                next_done[job] = true;
            }
            let mut future = BTreeSet::new();
            for (job, &finished) in next_done.iter().enumerate() {
                if !finished {
                    future.extend(self.possible[job].iter().copied());
                }
            }
            let mut live: BTreeSet<_> = cohort.shared.iter().copied().collect();
            let extras: Vec<_> = resident
                .iter()
                .copied()
                .filter(|object| !live.contains(object))
                .collect();
            let mut loaded = 0_u128;
            for &object in &cohort.shared {
                if resident.binary_search(&object).is_err() {
                    loaded = loaded
                        .checked_add(u128::from(self.objects[object].bytes))
                        .ok_or_else(|| {
                            String::from("batch input load overflow")
                        })?;
                }
            }
            let mut reserved = cohort.reserved.clone();
            let choice = BatchChoice {
                cohort: &cohort,
                done: &next_done,
                resident: &resident,
                extras: &extras,
                future: &future,
                loaded,
                target: &target,
            };
            if self.retain(&choice, 0, &mut live, &mut reserved, &mut best)? {
                break;
            }
        }
        let best = best.ok_or_else(|| {
            String::from("batch has no feasible complete plan")
        })?;
        self.memo.insert(key, best.clone());
        Ok(best)
    }

    fn retain(
        &mut self,
        choice: &BatchChoice<'_>,
        position: usize,
        live: &mut BTreeSet<usize>,
        reserved: &mut Vec<u64>,
        best: &mut Option<BatchSolution>,
    ) -> Result<bool, String> {
        let BatchChoice {
            cohort,
            done,
            resident,
            extras,
            future,
            loaded,
            target,
        } = *choice;
        if position < extras.len() {
            let object = extras[position];
            let host = self.object_hosts[object];
            let bytes = self.objects[object].bytes;
            if bytes <= self.limits[host] - reserved[host] {
                live.insert(object);
                reserved[host] += bytes;
                let attained =
                    self.retain(choice, position + 1, live, reserved, best)?;
                reserved[host] -= bytes;
                live.remove(&object);
                if attained {
                    return Ok(true);
                }
            }
            return self.retain(choice, position + 1, live, reserved, best);
        }
        let keep: Vec<_> = live.intersection(future).copied().collect();
        let bound = self.lower_bound(done, &keep)?;
        let bound_cost = cohort.cost.add(&bound.0);
        let bound_load = loaded
            .checked_add(bound.1)
            .ok_or_else(|| String::from("batch input lower bound overflow"))?;
        if best.as_ref().is_some_and(|best| {
            bound_cost > best.cost
                || (bound_cost == best.cost && bound_load >= best.loaded_bytes)
        }) {
            return Ok(false);
        }
        let tail = self.solve(done.to_vec(), keep.clone())?;
        let cost = cohort.cost.add(&tail.cost);
        let loaded_bytes = loaded
            .checked_add(tail.loaded_bytes)
            .ok_or_else(|| String::from("batch input load overflow"))?;
        let improves = best.as_ref().is_none_or(|best| {
            cost < best.cost
                || (cost == best.cost && loaded_bytes < best.loaded_bytes)
        });
        if improves {
            let step = BatchStep {
                chosen: cohort.chosen.clone(),
                release_before: resident
                    .iter()
                    .filter(|&&object| !live.contains(&object))
                    .map(|&object| self.objects[object].clone())
                    .collect(),
                load: cohort
                    .shared
                    .iter()
                    .filter(|&&object| resident.binary_search(&object).is_err())
                    .map(|&object| self.objects[object].clone())
                    .collect(),
                keep_after: keep
                    .iter()
                    .map(|&object| self.objects[object].clone())
                    .collect(),
                reserved: self
                    .hosts
                    .iter()
                    .cloned()
                    .zip(reserved.iter().copied())
                    .collect(),
                seconds: cohort.seconds,
            };
            let mut steps = Vec::with_capacity(1 + tail.steps.len());
            steps.push(step);
            steps.extend(tail.steps);
            *best = Some(BatchSolution {
                steps,
                cost,
                loaded_bytes,
            });
        }
        Ok(best.as_ref().is_some_and(|best| {
            best.cost == target.0 && best.loaded_bytes == target.1
        }))
    }
}
