use alloc::{format, rc::Rc, string::ToString, vec, vec::Vec};
use core::{cell::Cell, time::Duration};
use wasm_direct_core::{
    builtins, error::ErrorKind, fs, path::PathBuf, result::Result,
};
use wasm_direct_raft::{Leadership, Placement, Voter};

use crate::{
    Config, Discovery, Gateway, Pool, consts,
    plan::{Electors, Generation, Plan},
    topology,
};

// 교시: "공동 저장 공간 자체의 관리와 토폴로지에 따른 다중 저장
// 공간-인스턴스 역할배치 최적화는 제어 평면이므로 대표가 함"
pub(crate) async fn run(
    config: Config,
    local: u64,
    voter: Voter,
    stopped: Rc<Cell<bool>>,
) -> Result<()> {
    let gateway = Gateway::open(config.clone()).await?;
    let pools: Vec<Pool> = if config.pools.is_empty() {
        vec![Pool {
            name: consts::DEFAULT_POOL.to_string(),
            path: config.storage.clone(),
            nodes: Vec::new(),
            zones: Vec::new(),
            accessible: Vec::new(),
        }]
    } else {
        serde_json::from_slice(
            &fs::read(&PathBuf::try_from(config.pools.as_str())?).await?,
        )?
    };
    let mut routed = None;
    let mut ready = None;
    let mut diagnostic = None;
    while !stopped.get() {
        let result = reconcile(
            &config,
            &gateway,
            &pools,
            local,
            voter,
            &mut routed,
            &mut ready,
        )
        .await;
        if stopped.get() {
            break;
        }
        // The next control round uses a fresh elected term and the actual
        // Kubernetes objects. Application requests remain in their own queues.
        if let Err(error) = result {
            let message = format!("{}{}\n", consts::CONTROL_DIAGNOSTIC, error);
            if error.kind() != &ErrorKind::Interrupted
                && diagnostic.as_ref() != Some(&message)
            {
                let mut bytes = message.as_bytes();
                while !bytes.is_empty() {
                    match builtins::pipe::write(
                        bytes,
                        consts::DIAGNOSTIC_FD,
                        bytes.len() as u64,
                        false,
                    )
                    .await
                    {
                        Ok(0) | Err(_) => break,
                        Ok(count) => bytes = &bytes[count as usize..],
                    }
                }
                diagnostic = Some(message);
            }
        } else {
            diagnostic = None;
        }
        builtins::time::sleep(Duration::from_millis(
            consts::RECONCILE_MILLISECONDS,
        ))
        .await?;
    }
    Ok(())
}

async fn reconcile(
    config: &Config,
    gateway: &Gateway,
    pools: &[Pool],
    local: u64,
    voter: Voter,
    routed: &mut Option<Generation>,
    ready: &mut Option<Generation>,
) -> Result<()> {
    let leadership = voter.current().await?;
    if leadership.representative != local {
        return Ok(());
    }
    let (instances, cohort, pod_uids) = gateway.placement_inventory().await?;
    if instances.is_empty() {
        return Err(ErrorKind::Interrupted.into());
    }
    // 교시: "래프트 알고리즘은 ... 컨트롤러 역할을 누가 맡느냐를
    // 선출하고 임기를 부여하는 역할"
    // Publish replacement candidates first. Ordinary joint consensus must
    // establish those exact voters before placement can release readiness.
    let electors = Electors::current(&config.storage).await?;
    // 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
    // A fresh quorum read confirms this term. A record above it belongs to
    // a retired election history and leaves before the next round.
    if electors
        .as_ref()
        .is_some_and(|electors| electors.generation.term > leadership.term)
    {
        if voter.current().await? == leadership {
            Plan::retire(&config.storage, leadership.term).await?;
        }
        return Err(ErrorKind::Interrupted.into());
    }
    let full_cohort = cohort.len() >= config.replicas;
    if full_cohort
        && electors.as_ref().is_none_or(|electors| {
            electors.generation.term != leadership.term
                || electors.members != cohort
        })
    {
        let sequence = match &electors {
            Some(electors) if electors.generation.term == leadership.term => {
                electors
                    .generation
                    .sequence
                    .checked_add(consts::FIRST_ID)
                    .ok_or(ErrorKind::InvalidData)?
            }
            _ => consts::FIRST_ID,
        };
        let generation = Generation {
            term: leadership.term,
            sequence,
        };
        if electors
            .as_ref()
            .is_some_and(|electors| electors.generation >= generation)
            || voter.current().await? != leadership
        {
            return Err(ErrorKind::Interrupted.into());
        }
        Electors {
            generation,
            members: cohort,
        }
        .publish(&config.storage)
        .await?;
    }
    let current = Plan::current(&config.storage).await?;
    if let Some(plan) = &current
        && plan.generation.term <= leadership.term
    {
        let missing = plan
            .assignments
            .iter()
            .any(|slot| !pod_uids.contains(&slot.incarnation));
        let surviving_executor = instances.iter().any(|instance| {
            plan.instances.iter().any(|previous| {
                previous.id == instance.id
                    && previous.incarnation == instance.incarnation
            })
        });
        if (missing && surviving_executor)
            || (!missing && plan.repairing && *ready != Some(plan.generation))
        {
            // The current quorum can repair a deleted executor while the
            // replacement voting cohort is still being established.
            let repaired;
            let plan = if missing || plan.leadership != leadership {
                let generation = next_generation(Some(plan), leadership)?;
                let mut replacement = if missing {
                    topology::repair(plan, &instances, &pod_uids, generation)?
                } else {
                    plan.clone()
                };
                replacement.generation = generation;
                replacement.leadership = leadership;
                confirm(voter, leadership, None).await?;
                replacement.publish(&config.storage).await?;
                repaired = replacement;
                &repaired
            } else {
                plan
            };
            return program(
                config, gateway, voter, leadership, None, plan, routed, ready,
            )
            .await;
        }
    }
    if !full_cohort {
        return Err(ErrorKind::Interrupted.into());
    }
    let partition = Discovery::new(config.clone()).locate().await?;
    let mut voters: Vec<_> = partition
        .replicas
        .iter()
        .map(|replica| replica.id)
        .collect();
    voters.sort_unstable();
    if voters.len() != config.replicas
        || voter.established(&voters).await? != leadership
    {
        return Err(ErrorKind::Interrupted.into());
    }
    if current
        .as_ref()
        .is_some_and(|plan| plan.generation.term > leadership.term)
    {
        if voter.established(&voters).await? == leadership {
            Plan::retire(&config.storage, leadership.term).await?;
        }
        return Err(ErrorKind::Interrupted.into());
    }
    let changed = current.as_ref().is_none_or(|plan| {
        plan.instances != instances
            || plan.pools != pools
            || plan.leadership != leadership
    });
    let plan = if changed {
        let generation = next_generation(current.as_ref(), leadership)?;
        if current
            .as_ref()
            .is_some_and(|plan| plan.generation >= generation)
        {
            return Err(ErrorKind::Interrupted.into());
        }
        let assignments = topology::assign(
            pools,
            &instances,
            current
                .as_ref()
                .map(|plan| plan.assignments.as_slice())
                .unwrap_or_default(),
            generation,
        )?;
        let plan = Plan {
            generation,
            leadership,
            repairing: false,
            assignments,
            instances,
            pools: pools.to_vec(),
        };
        if voter.established(&voters).await? != leadership {
            return Err(ErrorKind::Interrupted.into());
        }
        plan.publish(&config.storage).await?;
        plan
    } else {
        current.ok_or(ErrorKind::InvalidData)?
    };
    program(
        config,
        gateway,
        voter,
        leadership,
        Some(&voters),
        &plan,
        routed,
        ready,
    )
    .await
}

fn next_generation(
    current: Option<&Plan>,
    leadership: Leadership,
) -> Result<Generation> {
    let sequence = match current {
        Some(plan) if plan.generation.term == leadership.term => plan
            .generation
            .sequence
            .checked_add(1)
            .ok_or(ErrorKind::InvalidData)?,
        _ => consts::FIRST_ID,
    };
    Ok(Generation {
        term: leadership.term,
        sequence,
    })
}

async fn confirm(
    voter: Voter,
    leadership: Leadership,
    voters: Option<&[u64]>,
) -> Result<()> {
    let active = match voters {
        Some(voters) => voter.established(voters).await?,
        None => voter.current().await?,
    };
    if active != leadership {
        return Err(ErrorKind::Interrupted.into());
    }
    Ok(())
}

async fn program(
    config: &Config,
    gateway: &Gateway,
    voter: Voter,
    leadership: Leadership,
    voters: Option<&[u64]>,
    plan: &Plan,
    routed: &mut Option<Generation>,
    ready: &mut Option<Generation>,
) -> Result<()> {
    if *routed != Some(plan.generation) {
        confirm(voter, leadership, voters).await?;
        gateway.routes(plan).await?;
        *routed = Some(plan.generation);
    }
    // 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을 최적화하고"
    // Proxy readiness may change while the shard placement stays stable.
    gateway.entry(plan).await?;
    if *ready != Some(plan.generation) && gateway.programmed(plan).await? {
        confirm(voter, leadership, voters).await?;
        if Plan::current(&config.storage)
            .await?
            .map(|current| current.generation)
            != Some(plan.generation)
        {
            return Err(ErrorKind::Interrupted.into());
        }
        plan.mark_ready(&config.storage).await?;
        *ready = Some(plan.generation);
    }
    Ok(())
}
