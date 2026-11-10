//! Desktop/modec/src/routing_update.rs verification and explicit learning
//! cycle. Models, tools, source reads and durable reports use the existing eDMA
//! paths.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_core::{builtins, error::ErrorKind};
use wasm_direct_fs::Filesystem;

use crate::{
    Outcome, Request,
    config::{ALL, Pattern, SafeTool, Target},
    journal::Journal,
    model::Budget,
    network::now_ms,
    policy::Policy,
    process::Client,
    response::{self, Model, Trace},
    router::{self, Router},
    schema,
    settings::Settings,
    storage, template,
};

mod fingerprint;

struct CheckTrace<'a> {
    journal: &'a Journal,
    request: &'a Request,
    pattern: &'a str,
    number: usize,
}
impl Trace for CheckTrace<'_> {
    async fn record(&self, event: &Value) -> Result<()> {
        self.journal.event(self.request,json!({"routing_check":{"pattern":self.pattern,"check":self.number,"local_event":event}})).await?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    stage: Level,
    pattern: Pattern,
}
#[derive(Deserialize, Copy, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Judgment,
    Response,
}

impl Level {
    /// The text of the stage.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Judgment => "judgment",
            Self::Response => "response",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExistingPattern {
    stage: Level,
    id: String,
}

pub async fn verify(
    route: &Router<'_, impl Model>,
    level: Level,
    pattern: &Pattern,
) -> Result<Vec<Value>> {
    let config = route.policy.config();
    let journal = route.journal;
    let candidate = pattern.clone();
    let resolved = route.policy.resolve_pattern(pattern).await?;
    let pattern = &resolved;
    let stage = match level {
        Level::Judgment => &config.routing.judgment,
        Level::Response => &config.routing.response,
    };
    ensure!(
        pattern.checks.iter().any(|check| check.selected)
            && pattern.checks.iter().any(|check| !check.selected),
        "Candidate needs actual positive and negative checks"
    );
    if !pattern.examples.is_empty() {
        for selected in [true, false] {
            ensure!(
                pattern.checks.iter().any(|check| check.selected == selected
                    && check.context["request"]["text"].as_str().is_some_and(
                        |text| !pattern
                            .examples
                            .iter()
                            .any(|example| example.request == text)
                    )),
                "Candidate needs unseen positive and negative checks separate from selection examples"
            );
        }
    }
    let mut records = Vec::new();
    for (number, check) in pattern.checks.iter().enumerate() {
        let request: Request =
            serde_json::from_value(check.context["request"].clone())?;
        ensure!(
            !request.text.is_empty(),
            "Candidate check lacks an actual input"
        );
        let mut context =
            router::request_context(route.policy, journal, &request).await?;
        // 교시: "응답체계가 정상 작동하는지, 그렇지 않다면 스스로 개선하도록
        // 해야 한다."
        context["history"] = json!([]);
        context["previous_result"] = Value::Null;
        context["arguments"] = check
            .context
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(reference) = check
            .context
            .get("reference_request_id")
            .and_then(Value::as_str)
        {
            context["previous_result"]=journal.delivered_result(&request,Some(reference)).await?.context("Check reference lacks an actual delivery receipt for this caller")?;
            context["history"] = json!([
                {"role":"user","content":context["previous_result"]["request"]["text"]},
                {"role":"assistant","content":context["previous_result"]["outcome"]["text"]},
            ]);
        }
        let role = config
            .caller_role(&request.transport, &request.sender)
            .unwrap_or("");
        context["caller_role"] = json!(role);
        let eligible = pattern.roles.iter().any(|r| r == role)
            && template::condition(&pattern.condition, &context)?;
        if matches!(level, Level::Response) {
            let started = now_ms().await?;
            let deadline = Budget::for_stage(stage).await?;
            let available = if matches!(
                &pattern.target,
                Target::Process { .. } | Target::Template { .. }
            ) {
                let mut selection = stage.clone();
                let mut candidate = candidate.clone();
                candidate.verified = true;
                if let Some(index) = selection
                    .patterns
                    .iter()
                    .position(|row| row.id == candidate.id)
                {
                    selection.patterns[index] = candidate;
                } else {
                    selection.patterns.push(candidate);
                }
                response::candidates(route.policy, &selection, role, &context)
                    .await?
            } else if eligible {
                vec![response::Candidate {
                    pattern: pattern.clone(),
                    reference: candidate.target.clone(),
                }]
            } else {
                Vec::new()
            };
            let patterns =
                available.iter().map(|row| &row.pattern).collect::<Vec<_>>();
            journal.event(&request,json!({"routing_check":{"pattern":pattern.id,"check":number,"eligible":eligible,"available":patterns.iter().map(|row|&row.id).collect::<Vec<_>>()}})).await?;
            let record = CheckTrace {
                journal,
                request: &request,
                pattern: &pattern.id,
                number,
            };
            let result = response::response_retry_traced(
                route.model,
                stage,
                &request,
                &mut context,
                &patterns,
                deadline,
                &record,
            )
            .await;
            let stage_error =
                result.as_ref().err().map(|error| error.to_string());
            let output = result.unwrap_or_else(|error| Outcome::Unable {
                reason: error.to_string(),
            });
            let output = match output {
                Outcome::Tool { name, arguments } => {
                    ensure!(
                        (name == pattern.id) == check.selected,
                        "Candidate {} selected tool {} at check {} (expected selected={})",
                        pattern.id,
                        name,
                        number,
                        check.selected
                    );
                    let selected =
                        patterns
                            .iter()
                            .find(|row| row.id == name)
                            .context("Selected check target is not eligible")?;
                    context["arguments"] = arguments;
                    let reference = &available
                        .iter()
                        .find(|row| row.pattern.id == name)
                        .context("Selected check reference absent")?
                        .reference;
                    let value = route
                        .processes
                        .execute(
                            route.policy,
                            reference,
                            &selected.roles,
                            &context,
                            request.read_only,
                            deadline,
                        )
                        .await?;
                    if matches!(&selected.target, Target::Template { .. }) {
                        serde_json::to_value(response::template_completion(
                            value, &context, &request,
                        )?)?
                    } else {
                        let id = format!(
                            "validation:{}:{}:{}",
                            selected.id,
                            request.id(),
                            builtins::clock::wall_clock_now()
                                .await?
                                .to_string()
                        );
                        let observation = json!({"id":id,"value":{"request_id":request.id(),"value":value}});
                        context["observations"]
                            .as_array_mut()
                            .context("Check observations absent")?
                            .push(observation.clone());
                        journal.event(&request,json!({"routing_check":{"pattern":pattern.id,"check":number,"actual_tool_observation":observation}})).await?;
                        if let Some(completion) = response::tool_completion(
                            &selected.target,
                            &value,
                            &context,
                            &request,
                            &id,
                        )? {
                            journal.event(&request,json!({"routing_check":{"pattern":pattern.id,"check":number,"actual_tool_observation":observation,"completion":completion}})).await?;
                            serde_json::to_value(completion)?
                        } else if !check.selected {
                            // 교시: "기존 응답체계와의 통합이 잘 되었는지
                            // 검증하여 자기개선할 수 있어야 한다."
                            // The selected existing route completes its reply
                            // from the actual observation, as Router does.
                            serde_json::to_value(
                                response::response_retry_traced(
                                    route.model,
                                    stage,
                                    &request,
                                    &mut context,
                                    &patterns,
                                    deadline,
                                    &record,
                                )
                                .await?,
                            )?
                        } else {
                            value
                        }
                    }
                }
                outcome => {
                    if matches!(
                        &pattern.target,
                        Target::Process { .. } | Target::Template { .. }
                    ) {
                        ensure!(
                            !check.selected,
                            "Candidate did not select the safe target on a positive check"
                        );
                    }
                    serde_json::to_value(outcome)?
                }
            };
            schema::validate_value(&check.output_schema, &output)
                .with_context(|| {
                    format!(
                        "Candidate {} check {} failed; stage_error={:?}",
                        pattern.id, number, stage_error
                    )
                })?;
            records.push(json!({"check":number,"selected":check.selected,"output":output,"stage_error":stage_error,"elapsed_ms":now_ms().await?.saturating_sub(started),"passed":true}));
            continue;
        }
        let fallback = stage
            .parameters
            .get("fallback")
            .and_then(Value::as_str)
            .context("Missing judgment fallback")?;
        let mut choices = serde_json::Map::new();
        choices.insert(
            fallback.into(),
            stage.parameters["fallback_description"].clone(),
        );
        if eligible {
            choices.insert(pattern.id.clone(), json!(pattern.description));
        }
        let started = now_ms().await?;
        let deadline = Budget::for_stage(stage).await?;
        let mut payload = json!({"state":response::judgment_context(&context),"questions":{"route":{"type":"choice","instructions":stage.instructions,"criteria":choices}},"min_confidence":stage.parameters["minimum_confidence"]});
        for key in ["lang", "max_len", "head_max_len"] {
            if let Some(v) = stage.parameters.get(key) {
                payload[key] = v.clone();
            }
        }
        let result = route
            .model
            .http(stage, "POST", "/v1/systemone", Some(payload), deadline)
            .await?;
        journal.event(&request,json!({"routing_check":{"pattern":pattern.id,"check":number,"selection":result}})).await?;
        ensure!(
            result["usage"]["truncated"] != true,
            "Candidate selection input was truncated"
        );
        let choice = result["answers"]["route"]["choice"]
            .as_str()
            .context("Selection choice absent")?;
        let confidence = if choice == pattern.id {
            Some(
                result["answers"]["route"]["answer_confidence"]
                    .as_f64()
                    .context("Selection confidence absent")?,
            )
        } else {
            None
        };
        let threshold = stage.parameters["minimum_confidence"]
            .as_f64()
            .context("Threshold absent")?;
        let selected = confidence.is_some_and(|value| value >= threshold);
        ensure!(
            selected == check.selected,
            "Candidate {} selection mismatch at check {}",
            pattern.id,
            number
        );
        let mut record = json!({"check":number,"selected":check.selected,"selection":result,"elapsed_ms":now_ms().await?.saturating_sub(started),"passed":true});
        if selected {
            let output = route
                .processes
                .execute(
                    route.policy,
                    &candidate.target,
                    &candidate.roles,
                    &context,
                    request.read_only,
                    deadline,
                )
                .await?;
            schema::validator_for(&check.output_schema)?
                .validate(&output)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            ensure!(
                deadline.remaining().await.is_ok(),
                "Candidate exceeded judgment deadline"
            );
            record["output"] = output;
        }
        records.push(record);
    }
    Ok(records)
}

// 교시: "그러면 스스로 응답규칙을 추가하고 기존 응답체계와의 통합이 잘
// 되었는지 검증하여 자기개선할 수 있어야 한다."
pub struct Cycle<'a, M> {
    pub fs: Filesystem,
    pub subject: &'a str,
    pub model: &'a M,
    pub processes: &'a Client,
    pub directory: &'a str,
}

impl<M: Model> Cycle<'_, M> {
    pub async fn apply(
        &self,
        source: &str,
        report_name: &str,
    ) -> Result<Value> {
        self.apply_configuration(source, report_name, None).await
    }

    /// The configured argv entry must operate on the configuration it read.
    /// Its explicit store binding remains the only publication destination.
    pub(crate) async fn apply_configuration(
        &self,
        source: &str,
        report_name: &str,
        expected: Option<&crate::config::Config>,
    ) -> Result<Value> {
        self.apply_inner(Some(source), report_name, expected, None)
            .await
    }

    pub(crate) async fn teach(
        &self,
        request: &Request,
        expected: &crate::config::Config,
    ) -> Result<Value> {
        // 교시: "응답체계가 정상 작동하는지, 그렇지 않다면 스스로
        // 개선하도록 해야 한다."
        let deadline = Budget::for_stage(&expected.routing.execution).await?;
        let name = request.id();
        let mut expected = expected.clone();
        loop {
            let previous = report(self.fs, self.subject, &name).await?;
            let result = self
                .apply_inner(None, &name, Some(&expected), Some(request))
                .await;
            if result.is_ok() || deadline.remaining().await.is_err() {
                return result;
            }
            let current = report(self.fs, self.subject, &name).await?;
            if current == previous {
                return result;
            }
            expected = Settings::read(self.fs, self.subject)
                .await?
                .config
                .context("Saved response configuration required")?;
        }
    }

    async fn apply_inner(
        &self,
        source: Option<&str>,
        report_name: &str,
        expected: Option<&crate::config::Config>,
        teaching: Option<&Request>,
    ) -> Result<Value> {
        let (saved, key) = Settings::snapshot(self.fs, self.subject).await?;
        let config = saved
            .config
            .clone()
            .context("Saved response configuration required")?;
        ensure!(
            expected.is_none_or(|expected| expected == &config),
            "Configured input differs from the saved response configuration"
        );
        let policy = Policy::compile(&config).await?;
        let source_hash = match source {
            Some(source) => Some(fingerprint::read(source).await?),
            None => None,
        };
        let journal = Journal::open(self.fs, self.subject).await?;
        if let Some(teaching) = teaching {
            ensure!(
                config
                    .contact(&teaching.transport, &teaching.sender)
                    .is_some_and(|contact| contact
                        .permissions
                        .iter()
                        .any(|permission| permission == ALL)),
                "Teaching must originate from the authenticated owner"
            );
        }
        let identity = config
            .phonebook
            .iter()
            .find(|row| row.permissions.iter().any(|p| p == ALL))
            .and_then(|row| row.identity.iter().next())
            .context("No authorized automation principal in phonebook")?;
        let sender = identity
            .1
            .first()
            .context("Empty automation transport identity")?;
        let now = builtins::clock::wall_clock_now().await?;
        let schema = json!({"type":"object","additionalProperties":false,"properties":{
        "routing_json":{"type":"string","contentMediaType":"application/json","contentSchema":{"type":"array"}},"existing_patterns":{"type":"array","items":{"type":"object","additionalProperties":false,
        "properties":{"stage":{"type":"string","enum":["judgment","response"]},"id":{"type":"string","minLength":1}},"required":["stage","id"]}},"safe_tools_json":{"type":"string","contentMediaType":"application/json","contentSchema":{"type":"object"}}},"required":["routing_json","existing_patterns","safe_tools_json"]});
        let instructions = config
            .routing
            .execution
            .parameters
            .get("offload_instructions")
            .and_then(Value::as_str)
            .context("Routing offload instructions absent")?;
        let recent_events = journal.recent_events(3600).await?;
        let mut text = template::render(
            instructions,
            &json!({"recent_events":recent_events,"routing":config.routing}),
        )?;
        if let Some(teaching) = teaching {
            text.push_str(&format!("\nApply this authenticated owner's teaching to the shared response system across all of this owner's channels. Resolve the intended command from the actual conversation. Preserve existing rules, add or correct only the taught behavior, and propose positive and negative execution checks including unseen examples. If an existing rule already implements the teaching, include it in existing_patterns so the controller executes its checks and reports the actual result. A teaching response must name at least one rule to execute. Do not substitute a claim that it is already applied. Owner request and conversation: {}", json!({"request":teaching,"conversation":journal.conversation(teaching).await?})));
        }
        let request = Request {
            transport: identity.0.clone(),
            account: sender.clone(),
            sender: sender.clone(),
            conversation: "automation:learning".into(),
            message_id: now.to_string(),
            read_only: true,
            result_schema: Some(schema),
            text,
        };
        let previous_cycle = if let Some(previous) =
            report(self.fs, self.subject, report_name).await?
        {
            json!({"at":previous["at"],"success":previous["success"],"error":previous["error"],"applied":previous["applied"],"rejected":previous["rejected"],"proposals":previous["outcome"]["data"]["routing_json"]})
        } else {
            Value::Null
        };
        journal.observation(&request,"routing_analysis_input",&json!({"recent_events":recent_events,
        "routing":{"judgment":config.routing.judgment.patterns,"response":config.routing.response.patterns},"safe_tools":config.safe_tools,"directories":config.directories,"previous_cycle":previous_cycle})).await?;
        let route = Router {
            policy: &policy,
            journal: &journal,
            model: self.model,
            processes: self.processes,
            directory: self.directory,
        };
        // 교시: "그러면 스스로 응답규칙을 추가하고 기존 응답체계와의 통합이 잘
        // 되었는지 검증하여 자기개선할 수 있어야 한다."
        let outcome = Box::pin(route.route_from(&request, 2)).await;
        if let Some(source) = source {
            ensure!(
                source_hash == Some(fingerprint::read(source).await?),
                "Learning cycle changed source files; candidate rejected"
            );
        }
        let outcome = outcome?;
        let mut report = json!({"at":now.to_string(),"scope":"registry tool and routing proposals, actual selection/target validation and combined routing regressions","outcome":outcome,"validated":[],"applied":[],"safe_tools_validated":[],"safe_tools_applied":[],"rejected":[],"regressions":[]});
        if source.is_some() {
            report["source_unchanged"] = json!(true);
        }
        if let Some(teaching) = teaching {
            report["teaching_request"] = json!(teaching.id());
        }
        let result=async {
        let Outcome::Completed{data:Some(data),..}=outcome else {anyhow::bail!("Learning cascade did not produce a structured completed result")};
        let mut proposals:Vec<Proposal>=serde_json::from_str(data["routing_json"].as_str().context("No typed routing proposal")?)?;
        for reference in serde_json::from_value::<Vec<ExistingPattern>>(data["existing_patterns"].clone())? {
            let stage=match reference.stage {Level::Judgment=>&config.routing.judgment,Level::Response=>&config.routing.response};
            // 교시: "응답체계가 정상 작동하는지, 그렇지 않다면 스스로 개선하도록 해야 한다."
            let mut pattern=stage.patterns.iter().find(|pattern|pattern.id==reference.id).context("Referenced routing candidate is absent")?.clone();
            pattern.verified=false;
            proposals.push(Proposal{stage:reference.stage,pattern});
        }
        let mut next=config.clone();
        let tools:BTreeMap<String,SafeTool>=serde_json::from_str(data["safe_tools_json"].as_str().context("Typed safe tool registry proposal absent")?)?;
        let proposed_tools:Vec<_>=tools.keys().cloned().collect();
        for (name,tool) in tools {
            ensure!(!next.safe_tools.contains_key(&name),"New safe tool proposal cannot replace an existing definition: {name}");
            next.safe_tools.insert(name,tool);
        }
        Policy::compile(&next).await?;
        for mut proposal in proposals {
            ensure!(!proposal.pattern.verified,"Unverified proposal claimed verified status");
            let checked={
                let policy=Policy::compile(&next).await?;
                let route=Router{policy:&policy,journal:&journal,model:self.model,processes:self.processes,directory:self.directory};
                verify(&route,proposal.stage,&proposal.pattern).await
            };
            match checked {
                Ok(checks)=>{
                    proposal.pattern.verified=true;
                    let rows=match proposal.stage{Level::Judgment=>&mut next.routing.judgment.patterns,Level::Response=>&mut next.routing.response.patterns};
                    report["validated"].as_array_mut().context("Report format")?.push(json!({"id":proposal.pattern.id,"checks":checks}));
                    if let Some(row)=rows.iter_mut().find(|row|row.id==proposal.pattern.id) {*row=proposal.pattern;}
                    else {rows.push(proposal.pattern);}
                },
                Err(error)=>report["rejected"].as_array_mut().context("Report format")?.push(json!({"id":proposal.pattern.id,"reason":format!("{error:#}")})),
            }
        }
        for name in proposed_tools {
            let used=[&next.routing.judgment,&next.routing.response].iter().any(|stage|stage.patterns.iter().any(|pattern|pattern.verified && matches!(&pattern.target,Target::SafeTool{name:reference} if reference==&name)));
            if used {report["safe_tools_validated"].as_array_mut().context("Report format")?.push(json!(name));}
            else {next.safe_tools.remove(&name);}
        }
        ensure!(teaching.is_none() || !report["validated"].as_array().context("Report format")?.is_empty(),"Owner teaching has no executed response rule");
        Policy::compile(&next).await?;
        // 교시: "모든 기능이 바로 수행되고"
        if next!=config && !report["validated"].as_array().context("Report format")?.is_empty() {
            for (level,stage) in [(Level::Judgment,&next.routing.judgment),(Level::Response,&next.routing.response)] {
                for pattern in stage.patterns.iter().filter(|pattern|pattern.verified) {
                    let policy=Policy::compile(&next).await?;
                    let route=Router{policy:&policy,journal:&journal,model:self.model,processes:self.processes,directory:self.directory};
                    let checks=verify(&route,level,pattern).await?;
                    report["regressions"].as_array_mut().context("Report format")?.push(json!({"stage":level.name(),"id":pattern.id,"checks":checks}));
                }
            }
        }
        if let Some(source) = source { ensure!(source_hash==Some(fingerprint::read(source).await?),"Source changed during candidate validation; candidate rejected"); }
        let (current,current_key)=Settings::snapshot(self.fs,self.subject).await?;
        ensure!(current_key==key && current==saved,"Configuration changed during the cycle; candidate rejected");
        if !report["validated"].as_array().context("Report format")?.is_empty() {
            if next!=config {
                let mut settings=saved.clone();settings.config=Some(next);
                settings.save_checked(self.fs,self.subject,key.as_deref()).await
                    .context("Configuration changed during the cycle; candidate rejected")?;
            }
            report["applied"]=report["validated"].clone();
            report["safe_tools_applied"]=report["safe_tools_validated"].clone();
        }
        Ok::<(),anyhow::Error>(())
    }.await;
        let rejected = report["rejected"]
            .as_array()
            .context("Report format")?
            .len();
        report["validation_routes"] = json!({"passed":report["validated"].as_array().context("Report format")?.len(),"failed":rejected});
        report["success"] = json!(result.is_ok() && rejected == 0);
        if let Err(error) = result {
            report["error"] = json!(error.to_string());
        } else if rejected > 0 {
            report["error"] = json!(format!(
                "{rejected} routing candidate(s) failed validation"
            ));
        }
        save_report(self.fs, self.subject, report_name, &report).await?;
        journal
            .event(&request, json!({"learning_cycle":report}))
            .await?;
        ensure!(
            report["success"] == true,
            "Learning cycle failed: {}",
            report["error"]
        );
        Ok(report)
    }
}

fn report_path(subject: &str, name: &str) -> Result<String> {
    ensure!(!name.is_empty(), "Routing report name required");
    Ok(format!(
        "{}/routing/{}.json",
        storage::owner_root(subject)?,
        crate::request::digest(name.as_bytes())
    ))
}

pub async fn report(
    fs: Filesystem,
    subject: &str,
    name: &str,
) -> Result<Option<Value>> {
    match fs.read(&report_path(subject, name)?).await {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes)
                .context("Previous actual routing cycle report is invalid")?,
        )),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub async fn save_report(
    fs: Filesystem,
    subject: &str,
    name: &str,
    value: &Value,
) -> Result<()> {
    fs.write(&report_path(subject, name)?, &serde_json::to_vec(value)?)
        .await?;
    fs.flush().await?;
    Ok(())
}
