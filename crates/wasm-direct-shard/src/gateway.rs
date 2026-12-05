use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins, error::ErrorKind, fs, path::PathBuf, result::Result,
};
use wasm_direct_http::wire::HttpRequest;
use wasm_direct_raft::Replica;
use wasm_direct_tls::{pem::Pem, response::Response};

use crate::{
    Config, Instance, consts,
    discovery::replica_at,
    dns,
    plan::{Generation, Plan},
    topology,
};

// 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로,
// 프로세스 생성 없이 한다."
#[derive(Clone)]
pub struct Gateway {
    config: Config,
    namespace: String,
}

// 교시: "서비스 디스커버리는 단일 Service 에 연결된 Endpointslices 들을
// 활용하는 것으로 구현한다."
pub(crate) struct Endpoint {
    pub(crate) replica: Replica,
    pub(crate) incarnation: String,
}

impl Gateway {
    pub async fn open(mut config: Config) -> Result<Self> {
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
        // Preserve the cluster's discovered DNS suffix in both TLS SNI and
        // certificate name matching. The configured API origin remains
        // explicit.
        if config.api == consts::KUBERNETES_ORIGIN {
            let answer = dns::resolve(consts::KUBERNETES_HOST, false).await?;
            config.api = format!("{}{}", consts::HTTPS_PREFIX, answer.name);
        }
        let namespace = fs::read(&PathBuf::try_from(format!(
            "{}/{}",
            config.credentials,
            consts::SERVICE_ACCOUNT_NAMESPACE
        ))?)
        .await?;
        let namespace = core::str::from_utf8(&namespace)?.trim().to_string();
        Ok(Self { config, namespace })
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        value: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let token = fs::read(&PathBuf::try_from(format!(
            "{}/{}",
            self.config.credentials,
            consts::SERVICE_ACCOUNT_TOKEN
        ))?)
        .await?;
        let ca = fs::read(&PathBuf::try_from(format!(
            "{}/{}",
            self.config.credentials,
            consts::SERVICE_ACCOUNT_CA
        ))?)
        .await?;
        let authorization = format!(
            "{}{}",
            consts::BEARER,
            core::str::from_utf8(&token)?.trim()
        );
        let body = value
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let origin = self
            .config
            .api
            .strip_prefix(consts::HTTPS_PREFIX)
            .ok_or(ErrorKind::InvalidInput)?;
        let (authority, base) =
            origin.split_at(origin.find('/').unwrap_or(origin.len()));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                (host, port.parse().map_err(|_| ErrorKind::InvalidInput)?)
            }
            None => (authority, 443),
        };
        let ip = match host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => *dns::resolve(host, false)
                .await?
                .addresses
                .first()
                .ok_or(ErrorKind::NotFound)?,
        };
        let path = format!("{}{path}", base.trim_end_matches('/'));
        let authorities = Pem::decode(&ca)?;
        let response = Response::fetch(
            SocketAddr::new(ip, port),
            &authorities,
            HttpRequest {
                method,
                host,
                path: &path,
                headers: &[
                    (consts::AUTHORIZATION, &authorization),
                    (
                        consts::API_CONTENT_TYPE,
                        if method == consts::API_PATCH {
                            consts::API_MERGE
                        } else {
                            consts::API_JSON
                        },
                    ),
                ],
                body: &body,
            },
        )
        .await?;
        Ok((response.status, serde_json::from_slice(&response.body)?))
    }

    // 교시: "물론 이 역할은 제어 평면이므로 대표가 함"
    // Kubernetes resourceVersion serializes updates. A delayed representative
    // cannot overwrite a resource already reconciled by a later elected term.
    async fn apply(
        &self,
        path: &str,
        mut value: Value,
        generation: Generation,
    ) -> Result<()> {
        let fence =
            format!("{:020}-{:020}", generation.term, generation.sequence);
        value["metadata"]["annotations"][consts::GATEWAY_FENCE] = json!(fence);
        let (status, current) =
            self.request(consts::API_GET, path, None).await?;
        let (method, destination) = if status == consts::HTTP_NOT_FOUND {
            (
                consts::API_POST,
                path.rsplit_once('/').ok_or(ErrorKind::InvalidInput)?.0,
            )
        } else if status == consts::HTTP_OK {
            // 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
            // A later sequence of this term belongs to a delayed write of this
            // term. A fence above this term comes from a retired election
            // history: routes follow a fresh quorum confirmation of this term,
            // inside the election timeout before any later term begins.
            if current["metadata"]["annotations"][consts::GATEWAY_FENCE]
                .as_str()
                .is_some_and(|previous| {
                    previous > fence.as_str()
                        && previous.get(..consts::GENERATION_DIGITS)
                            == fence.get(..consts::GENERATION_DIGITS)
                })
            {
                return Err(ErrorKind::Interrupted.into());
            }
            value["metadata"]["resourceVersion"] =
                current["metadata"]["resourceVersion"].clone();
            (consts::API_PATCH, path)
        } else {
            return Err(ErrorKind::InvalidData.into());
        };
        let (status, _) =
            self.request(method, destination, Some(&value)).await?;
        if (consts::HTTP_OK..=consts::HTTP_LAST_SUCCESS).contains(&status) {
            Ok(())
        } else if status == consts::HTTP_CONFLICT {
            Err(ErrorKind::Interrupted.into())
        } else {
            Err(ErrorKind::InvalidData.into())
        }
    }

    // 교시: "서비스 디스커버리는 단일 Service 에 연결된 Endpointslices
    // 들을 활용하는 것으로 구현한다."
    pub(crate) async fn endpoints(&self) -> Result<Vec<Endpoint>> {
        let service = self.config.discovery.split('.').next().unwrap_or("");
        let path = format!(
            "/apis/{}/namespaces/{}/endpointslices?labelSelector={}%3D{}",
            consts::ENDPOINTS_API,
            self.namespace,
            consts::ENDPOINTS_SERVICE_SELECTOR,
            service,
        );
        let (status, slices) =
            self.request(consts::API_GET, &path, None).await?;
        if status != consts::HTTP_OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let local: IpAddr = self
            .config
            .member
            .parse()
            .map_err(|_| ErrorKind::InvalidData)?;
        let mut endpoints = BTreeMap::<SocketAddr, String>::new();
        for slice in slices["items"].as_array().ok_or(ErrorKind::InvalidData)? {
            let port = slice["ports"]
                .as_array()
                .ok_or(ErrorKind::InvalidData)?
                .iter()
                .find(|port| {
                    port["name"].as_str() == Some(consts::ENDPOINTS_PEER_PORT)
                })
                .and_then(|port| port["port"].as_u64())
                .and_then(|port| u16::try_from(port).ok())
                .ok_or(ErrorKind::InvalidData)?;
            for endpoint in slice["endpoints"]
                .as_array()
                .ok_or(ErrorKind::InvalidData)?
            {
                // The control Service publishes starting and draining peers.
                // Readiness gates data admission; Raft owns voter retirement.
                let identity = endpoint["targetRef"]["uid"]
                    .as_str()
                    .ok_or(ErrorKind::InvalidData)?;
                for address in endpoint["addresses"]
                    .as_array()
                    .ok_or(ErrorKind::InvalidData)?
                {
                    let address: IpAddr = address
                        .as_str()
                        .ok_or(ErrorKind::InvalidData)?
                        .parse()
                        .map_err(|_| ErrorKind::InvalidData)?;
                    if address.is_ipv6() == local.is_ipv6() {
                        let address = SocketAddr::new(address, port);
                        if let Some(previous) =
                            endpoints.insert(address, identity.to_string())
                            && previous != identity
                        {
                            return Err(ErrorKind::Interrupted.into());
                        }
                    }
                }
            }
        }
        Ok(endpoints
            .into_iter()
            .map(|(address, incarnation)| Endpoint {
                replica: replica_at(address),
                incarnation,
            })
            .collect())
    }

    pub async fn instances(&self) -> Result<(Vec<Instance>, Vec<u64>)> {
        let (instances, cohort, _) = self.placement_inventory().await?;
        Ok((instances, cohort))
    }

    pub(crate) async fn placement_inventory(
        &self,
    ) -> Result<(Vec<Instance>, Vec<u64>, BTreeSet<String>)> {
        // 교시: "샤드는 각자의 역할을 분담하고"
        // Data placement uses the same member identities as control discovery.
        let members = self.endpoints().await?;
        let path = format!(
            "/api/v1/namespaces/{}/pods?labelSelector=app.kubernetes.io%2Fname%3D{}",
            self.namespace, self.config.service
        );
        let (status, pods) = self.request(consts::API_GET, &path, None).await?;
        if status != consts::HTTP_OK {
            return Err(ErrorKind::InvalidData.into());
        }
        // 교시: "물론 이 역할은 제어 평면이므로 대표가 함"
        // The Deployment's newest owned ReplicaSet supplies its replacement
        // voter cohort before readiness permits the previous voters to exit.
        let path = format!(
            "/apis/apps/v1/namespaces/{}/replicasets?labelSelector=app.kubernetes.io%2Fname%3D{}",
            self.namespace, self.config.service
        );
        let (status, sets) = self.request(consts::API_GET, &path, None).await?;
        if status != consts::HTTP_OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut revisions = BTreeMap::<String, u64>::new();
        for set in sets["items"].as_array().ok_or(ErrorKind::InvalidData)? {
            let owned = set["metadata"]["ownerReferences"]
                .as_array()
                .is_some_and(|owners| {
                    owners.iter().any(|owner| {
                        owner["kind"].as_str() == Some(consts::DEPLOYMENT_KIND)
                            && owner["name"].as_str()
                                == Some(self.config.service.as_str())
                            && owner["controller"].as_bool() == Some(true)
                    })
                });
            if !owned || !set["metadata"]["deletionTimestamp"].is_null() {
                continue;
            }
            let identity = set["metadata"]["uid"]
                .as_str()
                .ok_or(ErrorKind::InvalidData)?;
            let revision = set["metadata"]["annotations"]
                [consts::DEPLOYMENT_REVISION]
                .as_str()
                .ok_or(ErrorKind::InvalidData)?
                .parse::<u64>()
                .map_err(|_| ErrorKind::InvalidData)?;
            revisions.insert(identity.to_string(), revision);
        }
        let newest = revisions
            .values()
            .copied()
            .max()
            .ok_or(ErrorKind::NotFound)?;
        let mut zones = BTreeMap::<String, String>::new();
        let mut instances = Vec::new();
        let mut cohort = Vec::new();
        let mut pod_uids = BTreeSet::new();
        for pod in pods["items"].as_array().ok_or(ErrorKind::InvalidData)? {
            let incarnation = pod["metadata"]["uid"]
                .as_str()
                .ok_or(ErrorKind::InvalidData)?;
            pod_uids.insert(incarnation.to_string());
            if !pod["metadata"]["deletionTimestamp"].is_null()
                || pod["status"]["phase"].as_str() != Some(consts::POD_RUNNING)
                || pod["metadata"]["labels"][consts::SHARED_STATE_LABEL]
                    .as_str()
                    != Some(consts::SHARED_STATE_ENABLED)
            {
                continue;
            }
            let Some(address) = pod["status"]["podIP"].as_str() else {
                continue;
            };
            let ip: core::net::IpAddr =
                address.parse().map_err(|_| ErrorKind::InvalidData)?;
            let Some(member) = members.iter().find(|member| {
                member.replica.endpoint.ip() == ip
                    && member.incarnation == incarnation
            }) else {
                continue;
            };
            let name = pod["metadata"]["name"]
                .as_str()
                .ok_or(ErrorKind::InvalidData)?;
            let node = pod["spec"]["nodeName"]
                .as_str()
                .ok_or(ErrorKind::InvalidData)?;
            // 교시: "인스턴스가 ... 생성 혹은 삭제되어 업무 공간이
            // 달라지더라도 즉시 새로운 업무를 맡을 수 있도록"
            // Only an instance with its shared-state queue listener open
            // receives an assignment, including before its first placement.
            let endpoint = core::net::SocketAddr::new(
                address.parse().map_err(|_| ErrorKind::InvalidData)?,
                self.config.request_port,
            );
            match builtins::socket::connect_tcp(endpoint).await {
                Ok(socket) => socket.close().await?,
                Err(_) => continue,
            }
            if !zones.contains_key(node) {
                let (status, metadata) = self
                    .request(
                        consts::API_GET,
                        &format!("/api/v1/nodes/{}", node),
                        None,
                    )
                    .await?;
                if status != consts::HTTP_OK {
                    return Err(ErrorKind::InvalidData.into());
                }
                zones.insert(
                    node.to_string(),
                    metadata["metadata"]["labels"][consts::NODE_ZONE]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                );
            }
            instances.push(Instance {
                id: member.replica.id,
                incarnation: incarnation.to_string(),
                pod: name.to_string(),
                node: node.to_string(),
                zone: zones[node].clone(),
                address: address.to_string(),
            });
            if pod["metadata"]["ownerReferences"].as_array().is_some_and(
                |owners| {
                    owners.iter().any(|owner| {
                        owner["kind"].as_str() == Some(consts::REPLICA_SET_KIND)
                            && owner["controller"].as_bool() == Some(true)
                            && owner["uid"].as_str().is_some_and(|identity| {
                                revisions.get(identity).copied() == Some(newest)
                            })
                    })
                },
            ) {
                cohort.push(member.replica.id);
            }
        }
        instances.sort_unstable_by_key(|instance| instance.id);
        cohort.sort_unstable();
        Ok((instances, cohort, pod_uids))
    }

    // 교시: "Gateway API 로 본연의 업무만을 맡을 수 있도록 라우팅을
    // 최적화하고 (물론 이 역할은 제어 평면이므로 대표가 함)"
    // Entry selection preserves proxy identities and established connections.
    // The GatewayClass supplies other data-plane settings.
    async fn locality(&self, generation: Generation) -> Result<()> {
        let name = &self.config.gateway;
        self.apply(
            &format!(
                "/apis/{}/namespaces/{}/nginxproxies/{}",
                consts::PROXY_API,
                self.namespace,
                name
            ),
            json!({
                "apiVersion":consts::PROXY_API,"kind":consts::PROXY_KIND,
                "metadata":{"name":name,"namespace":self.namespace,
                    "labels":{(consts::GATEWAY_LABEL):self.config.service}},
                "spec":{"kubernetes":{"service":{
                    "type":consts::PROXY_SERVICE_TYPE,"patches":[{
                    "type":"Merge","value":{"spec":{
                        "trafficDistribution":consts::PROXY_DISTRIBUTION,
                        "selector":{(consts::PROXY_ENTRY_LABEL):consts::PROXY_ENTRY_SELECTED}
                    }}
                }]}}}
            }),
            generation,
        )
        .await?;
        self.apply(
            &format!(
                "/apis/{}/namespaces/{}/gateways/{}",
                consts::GATEWAY_API,
                self.namespace,
                name
            ),
            json!({
                "apiVersion":consts::GATEWAY_API,"kind":"Gateway",
                "metadata":{"name":name,"namespace":self.namespace},
                "spec":{"infrastructure":{"parametersRef":{
                    "group":consts::PROXY_GROUP,"kind":consts::PROXY_KIND,
                    "name":name
                }}}
            }),
            generation,
        )
        .await
    }

    // 교시: "Gateway API 를 사용해 진입시 자동 분기되도록 샤딩을 연동"
    // A slot keeps one HTTPRoute identity as its executor changes. This avoids
    // overlapping old and new route objects during membership changes.
    pub async fn routes(&self, plan: &Plan) -> Result<()> {
        let generation = plan.generation;
        self.entry(plan).await?;
        self.locality(generation).await?;
        for instance in &plan.instances {
            let name = self.member_name(instance.id);
            let labels = json!({(consts::GATEWAY_LABEL): self.config.service,
                (consts::GATEWAY_MEMBER_LABEL): instance.id.to_string()});
            self.apply(&format!("/api/v1/namespaces/{}/services/{}", self.namespace, name),
                json!({"apiVersion":"v1", "kind":"Service",
                    "metadata":{"name":name,"namespace":self.namespace,"labels":labels},
                    "spec":{"ports":[{"name":"http","port":consts::SERVICE_PORT,
                        "targetPort":consts::DATA_PORT}]}}), generation).await?;
            self.apply(&format!("/apis/discovery.k8s.io/v1/namespaces/{}/endpointslices/{}", self.namespace, name),
                json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice",
                    "metadata":{"name":name,"namespace":self.namespace,"labels":{
                        "kubernetes.io/service-name":name,
                        "endpointslice.kubernetes.io/managed-by":consts::GATEWAY_FIELD_MANAGER,
                        (consts::GATEWAY_LABEL):self.config.service}},
                    "addressType":if instance.address.contains(':') {"IPv6"} else {"IPv4"},
                    "ports":[{"name":"http","protocol":"TCP","port":consts::DATA_PORT}],
                    "endpoints":[{"addresses":[instance.address],"conditions":{"ready":true},
                        "nodeName":instance.node,"targetRef":{"kind":"Pod",
                            "namespace":self.namespace,"name":instance.pod}}]}), generation).await?;
        }
        for assignment in &plan.assignments {
            let name =
                format!("{}-slot-{:02x}", self.config.service, assignment.slot);
            let matches = if self.config.header.is_empty() {
                let mut matches = Vec::new();
                for prefix in core::iter::once(consts::EMPTY).chain(
                    self.config
                        .prefix
                        .split(',')
                        .filter(|prefix| !prefix.is_empty()),
                ) {
                    matches.push(json!({"path":{"type":"RegularExpression",
                        "value":pattern(assignment.slot, prefix, false)}}));
                }
                matches
            } else {
                alloc::vec![json!({"headers":[{"type":"RegularExpression",
                    "name":self.config.header,"value":pattern(assignment.slot,
                        &self.config.prefix, true)}]})]
            };
            self.apply(&format!("/apis/{}/namespaces/{}/httproutes/{}",
                consts::GATEWAY_API, self.namespace, name), json!({
                "apiVersion":consts::GATEWAY_API,"kind":"HTTPRoute",
                "metadata":{"name":name,"namespace":self.namespace,
                    "labels":{(consts::GATEWAY_LABEL):self.config.service}},
                "spec":{"parentRefs":[{"name":self.config.gateway}],
                    "hostnames":[self.config.host],"rules":[{"matches":matches,
                        "backendRefs":[{"name":self.member_name(assignment.instance),
                            "port":consts::SERVICE_PORT}]}]}}), generation).await?;
        }
        let name = format!("{}-default", self.config.service);
        self.apply(
            &format!(
                "/apis/{}/namespaces/{}/httproutes/{}",
                consts::GATEWAY_API,
                self.namespace,
                name
            ),
            json!({
            "apiVersion":consts::GATEWAY_API,"kind":"HTTPRoute",
            "metadata":{"name":name,"namespace":self.namespace,
                "labels":{(consts::GATEWAY_LABEL):self.config.service}},
            "spec":{"parentRefs":[{"name":self.config.gateway}],
                "hostnames":[self.config.host],"rules":[{"matches":[{
                    "path":{"type":"PathPrefix","value":"/"}}],
                    "backendRefs":[{"name":self.config.service,
                        "port":consts::SERVICE_PORT}]}]}}),
            generation,
        )
        .await
    }

    fn member_name(&self, id: u64) -> String {
        format!("{}-{:016x}", self.config.service, id)
    }

    // 교시: "토폴로지에 따른 다중 저장 공간-인스턴스 역할배치 최적화는
    // 제어 평면이므로 대표가 함"
    // Ready entry proxies nearest to the assigned work receive new
    // connections. Existing streams retain their proxy and socket owners.
    pub(crate) async fn entry(&self, plan: &Plan) -> Result<()> {
        let mut work = BTreeMap::<&str, usize>::new();
        for assignment in &plan.assignments {
            let instance = plan
                .instances
                .iter()
                .find(|instance| instance.id == assignment.instance)
                .ok_or(ErrorKind::InvalidData)?;
            *work.entry(instance.node.as_str()).or_default() += 1;
        }
        let path = format!(
            "/api/v1/namespaces/{}/pods?labelSelector={}%3D{}",
            self.namespace,
            consts::PROXY_GATEWAY_LABEL,
            self.config.gateway
        );
        let (status, pods) = self.request(consts::API_GET, &path, None).await?;
        if status != consts::HTTP_OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut candidates = Vec::new();
        for pod in pods["items"].as_array().ok_or(ErrorKind::InvalidData)? {
            let ready = pod["metadata"]["deletionTimestamp"].is_null()
                && pod["status"]["conditions"].as_array().is_some_and(
                    |conditions| {
                        conditions.iter().any(|condition| {
                            condition["type"].as_str()
                                == Some(consts::PROXY_READY)
                                && condition["status"].as_str()
                                    == Some(consts::CONDITION_TRUE)
                        })
                    },
                );
            let node = pod["spec"]["nodeName"].as_str().unwrap_or_default();
            let score = ready.then(|| work.get(node).copied().unwrap_or(0));
            candidates.push((pod, score));
        }
        let best = candidates
            .iter()
            .filter_map(|(_, score)| *score)
            .max()
            .ok_or(ErrorKind::Interrupted)?;
        let fence = format!(
            "{:020}-{:020}",
            plan.generation.term, plan.generation.sequence
        );
        // 교시: "무중단 배포에는 ... 일체 연결이 끊기지 않게 하는 것을
        // 포함한다." Admit replacements before removing an earlier entry
        // selection.
        for selected in [true, false] {
            for (pod, score) in &candidates {
                if (*score == Some(best)) != selected {
                    continue;
                }
                let value = if selected {
                    consts::PROXY_ENTRY_SELECTED
                } else {
                    consts::PROXY_ENTRY_STANDBY
                };
                if pod["metadata"]["labels"][consts::PROXY_ENTRY_LABEL].as_str()
                    == Some(value)
                    && pod["metadata"]["annotations"][consts::GATEWAY_FENCE]
                        .as_str()
                        == Some(fence.as_str())
                {
                    continue;
                }
                let name = pod["metadata"]["name"]
                    .as_str()
                    .ok_or(ErrorKind::InvalidData)?;
                self.apply(
                    &format!(
                        "/api/v1/namespaces/{}/pods/{}",
                        self.namespace, name
                    ),
                    json!({"metadata":{"name":name,"namespace":self.namespace,
                        "uid":pod["metadata"]["uid"],
                        "labels":{(consts::PROXY_ENTRY_LABEL):value}}}),
                    plan.generation,
                )
                .await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn programmed(&self, plan: &Plan) -> Result<bool> {
        let path = format!(
            "/apis/{}/namespaces/{}/gateways/{}",
            consts::GATEWAY_API,
            self.namespace,
            self.config.gateway
        );
        let (status, gateway) =
            self.request(consts::API_GET, &path, None).await?;
        if status != consts::HTTP_OK
            || !condition(
                &gateway["status"]["conditions"],
                consts::CONDITION_PROGRAMMED,
                gateway["metadata"]["generation"].as_u64(),
            )
        {
            return Ok(false);
        }
        let path = format!(
            "/apis/{}/namespaces/{}/httproutes?labelSelector={}%3D{}",
            consts::GATEWAY_API,
            self.namespace,
            consts::GATEWAY_LABEL,
            self.config.service
        );
        let (status, routes) =
            self.request(consts::API_GET, &path, None).await?;
        if status != consts::HTTP_OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let routes =
            routes["items"].as_array().ok_or(ErrorKind::InvalidData)?;
        if routes.len() != plan.assignments.len() + 1 {
            return Ok(false);
        }
        Ok(routes.iter().all(|route| {
            let generation = route["metadata"]["generation"].as_u64();
            route["status"]["parents"]
                .as_array()
                .is_some_and(|parents| {
                    parents.iter().any(|parent| {
                        parent["parentRef"]["name"].as_str()
                            == Some(self.config.gateway.as_str())
                            && condition(
                                &parent["conditions"],
                                consts::CONDITION_ACCEPTED,
                                generation,
                            )
                            && condition(
                                &parent["conditions"],
                                consts::CONDITION_RESOLVED,
                                generation,
                            )
                    })
                })
        }))
    }
}

fn condition(conditions: &Value, kind: &str, generation: Option<u64>) -> bool {
    conditions.as_array().is_some_and(|conditions| {
        conditions.iter().any(|condition| {
            condition["type"].as_str() == Some(kind)
                && condition["status"].as_str() == Some(consts::CONDITION_TRUE)
                && condition["observedGeneration"].as_u64() == generation
        })
    })
}

fn pattern(slot: usize, prefix: &str, header: bool) -> String {
    let mut pairs = Vec::new();
    for first in consts::ROUTE_ALPHABET {
        for second in consts::ROUTE_ALPHABET {
            let pair = [*first, *second];
            if topology::slot(&pair) == slot {
                pairs.push(core::str::from_utf8(&pair).unwrap().to_string());
            }
        }
    }
    if header {
        format!("^{}.*(?:{})$", prefix, pairs.join("|"))
    } else {
        // 교시: "Gateway API 를 사용해 진입시 자동 분기되도록 샤딩을 연동"
        // NGINX Gateway Fabric anchors path expressions at their beginning.
        format!("/{}[A-Za-z0-9_-]*(?:{})$", prefix, pairs.join("|"))
    }
}
