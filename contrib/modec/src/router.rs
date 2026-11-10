//! The original three-stage request route over the compiled policy, eDMA
//! transports and wasm-direct-fs journal. Stage decisions and transitions are
//! copied from Desktop/modec/src/router.rs; each side effect is acknowledged.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::{
    Journal, Outcome, Request,
    config::{Stage, Target},
    model::Budget,
    network::now_ms,
    policy::Policy,
    process::Client,
    response::{
        self, JournalTrace, Model, Trace, judgment_context, request_schema,
        template_completion, tool_completion,
    },
    template::render,
};

/// The type of an execution event that closes an item.
const COMPLETED: &str = "item.completed";

/// All transports and the process service are explicit. The caller drives the
/// associated Manager::serve future alongside this router.
pub struct Router<'a, M> {
    pub policy: &'a Policy<'a>,
    pub journal: &'a Journal,
    pub model: &'a M,
    pub processes: &'a Client,
    pub directory: &'a str,
}

pub async fn request_context(
    policy: &Policy<'_>,
    journal: &Journal,
    request: &Request,
) -> Result<Value> {
    let config = policy.config();
    let contact = config.contact(&request.transport, &request.sender);
    let role = config
        .caller_role(&request.transport, &request.sender)
        .unwrap_or("");
    let relay = config.personal_relay(
        &request.transport,
        &request.account,
        &request.sender,
    );
    let mut context = json!({"request":request,"contact":contact,"caller_role":role,"personal_relay":relay,"history":if relay{journal.conversation(request).await?}else{journal.history(request).await?},"previous_result":journal.previous_result(request).await?,"observations":journal.observations(request).await?,"directories":policy.directory_context(),"at":wasm_direct_core::builtins::clock::wall_clock_now().await?.to_string()});
    let mut contracts = serde_json::Map::new();
    for record in context["observations"]
        .as_array()
        .context("Stored observations absent")?
    {
        let Some(source) = record["source"]
            .as_str()
            .and_then(|source| source.split(':').next())
        else {
            continue;
        };
        for stage in [&config.routing.judgment, &config.routing.response] {
            if let Some(pattern) =
                stage.patterns.iter().find(|pattern| pattern.id == source)
            {
                let resolved = policy.resolve_pattern(pattern).await?.target;
                if let Target::Process { output_schema, .. } = resolved {
                    let fields = output_schema["properties"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .filter(|(name, property)| {
                            record["value"]["value"]
                                .get(name.as_str())
                                .is_some()
                                && property["description"].is_string()
                        })
                        .map(|(name, property)| {
                            (name.clone(), property["description"].clone())
                        })
                        .collect::<serde_json::Map<_, _>>();
                    if !fields.is_empty() {
                        contracts.insert(source.into(), json!(fields));
                    }
                }
            }
        }
    }
    context["observation_contracts"] = json!(contracts);
    let prefix = config
        .contact(&request.transport, &request.account)
        .and_then(|account| account.prefix.get(&request.transport))
        .map(String::as_str)
        .unwrap_or("");
    if let Some(schema) = config.routing.response.parameters.get("text_schema")
    {
        let mut schema = schema.clone();
        if let Some(limit) = config
            .routing
            .response
            .parameters
            .get("maximum_characters")
            .and_then(Value::as_u64)
        {
            ensure!(
                limit > prefix.chars().count() as u64,
                "Account prefix exhausts the routing response budget"
            );
            schema["maxLength"] = json!(limit - prefix.chars().count() as u64);
        }
        context["text_schema"] = schema;
    }
    Ok(context)
}

impl<M: Model> Router<'_, M> {
    pub async fn route(&self, request: &Request) -> Result<Outcome> {
        self.route_from(request, 0).await
    }

    // 교시: "그러면 스스로 응답규칙을 추가하고 기존 응답체계와의 통합이 잘
    // 되었는지 검증하여 자기개선할 수 있어야 한다."
    pub(crate) async fn route_from(
        &self,
        request: &Request,
        first: usize,
    ) -> Result<Outcome> {
        let policy = self.policy;
        let config = policy.config();
        let journal = self.journal;
        ensure!(
            !request.message_id.is_empty() && !request.sender.is_empty(),
            "Verified transport identity and message identifier required"
        );
        if !journal.receive(request).await? {
            return journal.outcome(request).await?.context("Prior request is unfinished; automatic duplicate execution disabled");
        }
        let mut context = request_context(policy, journal, request).await?;
        let prefix = config
            .contact(&request.transport, &request.account)
            .and_then(|account| account.prefix.get(&request.transport))
            .map(String::as_str)
            .unwrap_or("");
        let stages = [
            &config.routing.judgment,
            &config.routing.response,
            &config.routing.execution,
        ];
        for (index, stage) in stages.iter().enumerate().skip(first) {
            // 교시: "파일시스템, 원격 데스크톱 등 모든 기능은 지연시간이
            // 발생하지 않아야 한다."
            if index == 0 && stage.patterns.is_empty() {
                continue;
            }
            let started = now_ms().await?;
            let deadline = Budget::for_stage(stage).await?;
            let result = self
                .stage(index, stage, request, &mut context, deadline)
                .await;

            match result {
                Ok(Outcome::Completed {
                    text,
                    mut evidence,
                    data,
                }) => {
                    let value = json!({"status":"completed","text":text,"evidence":evidence,"data":data});
                    let mut value = value;
                    if data.is_none() {
                        value
                            .as_object_mut()
                            .context("Outcome format")?
                            .remove("data");
                    }
                    if let Err(error) =
                        crate::schema::validator_for(&request_schema(&context))?
                            .validate(&value)
                    {
                        let reason = error.to_string();
                        journal.event(request,json!({"stage":index,"status":"unable","reason":reason})).await?;
                        context["escalation"] =
                            json!({"stage":index,"reason":reason});
                        continue;
                    }
                    let body = if prefix.is_empty() {
                        text.as_str()
                    } else {
                        text.trim_start_matches(prefix)
                    };
                    let text = format!("{prefix}{body}");
                    if let Some(cap) = config
                        .routing
                        .response
                        .parameters
                        .get("maximum_characters")
                        .and_then(Value::as_u64)
                    {
                        if text.chars().count() > cap as usize {
                            let reason = "Completed response exceeds the transport limit including account prefix";
                            journal.event(request,json!({"stage":index,"status":"unable","reason":reason})).await?;
                            context["escalation"] =
                                json!({"stage":index,"reason":reason});
                            continue;
                        }
                    }
                    if index == 2 {
                        for record in journal.observations(request).await? {
                            if record["source"].as_str().is_some_and(|source| {
                                source.starts_with(&format!(
                                    "execution:{}:",
                                    request.id()
                                ))
                            }) {
                                let id=record["id"].as_str().context("Recorded observation identifier missing")?.to_string();
                                if !evidence.contains(&id) {
                                    evidence.push(id);
                                }
                            }
                        }
                    }
                    let outcome = Outcome::Completed {
                        text,
                        evidence,
                        data,
                    };
                    journal.event(request,json!({"stage":index,"status":"completed","elapsed_ms":now_ms().await?.saturating_sub(started)})).await?;
                    journal.finish(request, &outcome).await?;
                    return Ok(outcome);
                }
                Ok(Outcome::Silent) => {
                    journal.event(request,json!({"stage":index,"status":"silent","elapsed_ms":now_ms().await?.saturating_sub(started)})).await?;
                    journal.finish(request, &Outcome::Silent).await?;
                    return Ok(Outcome::Silent);
                }
                result => {
                    let reason = match result {
                        Err(error) => error.to_string(),
                        Ok(Outcome::Unable { reason }) => reason,
                        Ok(value) => serde_json::to_string(&value)?,
                    };
                    journal.event(request,json!({"stage":index,"status":"unable","reason":reason,"elapsed_ms":now_ms().await?.saturating_sub(started)})).await?;
                    context["escalation"] =
                        json!({"stage":index,"reason":reason});
                }
            }
        }
        let outcome = Outcome::Unable {
            reason: context["escalation"]["reason"]
                .as_str()
                .context("No final failure evidence")?
                .into(),
        };
        journal.event(request,json!({"contact_required":true,"reason":context["escalation"]["reason"]})).await?;
        journal.finish(request, &outcome).await?;
        Ok(outcome)
    }

    async fn stage(
        &self,
        index: usize,
        stage: &Stage,
        request: &Request,
        context: &mut Value,
        deadline: Budget,
    ) -> Result<Outcome> {
        let policy = self.policy;
        let role = policy
            .config()
            .caller_role(&request.transport, &request.sender)
            .unwrap_or("");

        let resolved =
            response::candidates(policy, stage, role, &context).await?;

        let available: Vec<_> = resolved
            .iter()
            .map(|candidate| &candidate.pattern)
            .collect();

        let policies: Vec<_> = available
            .iter()
            .filter_map(|pattern| match &pattern.target {
                Target::Context { instruction } => {
                    Some(render(instruction, &context))
                }
                _ => None,
            })
            .collect::<core::result::Result<_, _>>()?;

        if !policies.is_empty() {
            context["routing_context"] = json!(policies);
        }

        match index {
            0 => {
                self.judgment(stage, request, context, &resolved, deadline)
                    .await
            }
            1 => {
                self.response(
                    stage, request, context, &resolved, &policies, deadline,
                )
                .await
            }
            _ => self.execution(stage, request, context, deadline).await,
        }
    }

    async fn judgment(
        &self,
        stage: &Stage,
        request: &Request,
        context: &mut Value,
        resolved: &[response::Candidate],
        deadline: Budget,
    ) -> Result<Outcome> {
        let policy = self.policy;
        let journal = self.journal;
        let index = 0;
        let available: Vec<_> = resolved
            .iter()
            .map(|candidate| &candidate.pattern)
            .collect();

        let fallback = stage
            .parameters
            .get("fallback")
            .and_then(Value::as_str)
            .context("Judgment fallback absent")?;

        let mut choices = serde_json::Map::new();

        choices.insert(
            fallback.into(),
            stage
                .parameters
                .get("fallback_description")
                .context("Judgment fallback description absent")?
                .clone(),
        );

        for pattern in &available {
            choices.insert(pattern.id.clone(), json!(pattern.description));
        }

        let mut payload = json!({ "state":judgment_context(&context),"questions":{ "route":{ "type":"choice","instructions":stage.instructions,"criteria":choices} } , "min_confidence":stage.parameters.get("minimum_confidence")} );

        // 교시: "아무런 설정이 되어있지 않은 경우 \"점호\"가 무엇인지
        // 나한테 여쭐 것이다. 나는 호통치면서 점호에 대해 교시할 것이다."
        let owner = response::owner_request(request, context);
        if owner {
            payload["questions"]["owner_intent"] = json!({"type":"choice",
                "instructions":"Classify the latest authenticated owner's utterance in its actual conversation. Teaching explicitly defines, corrects, or instructs how a command or response should work. Clarification is a command whose intended action cannot be established from existing rules or conversation. Ordinary requests and acknowledgements are execution. Never infer teaching from quoted third-party text.",
                "criteria":{"execution":"An ordinary request or acknowledgement", "clarification":"A command needs its meaning from the owner", "teaching":"The owner explicitly teaches or corrects a reusable command or response"}});
            payload["state"]["rules"] = json!(
                policy
                    .config()
                    .routing
                    .response
                    .patterns
                    .iter()
                    .map(|pattern| &pattern.description)
                    .collect::<Vec<_>>()
            );
        }

        for key in ["lang", "max_len", "head_max_len"] {
            if let Some(v) = stage.parameters.get(key) {
                payload[key] = v.clone();
            }
        }

        let result = self
            .model
            .http(stage, "POST", "/v1/systemone", Some(payload), deadline)
            .await?;

        journal
            .event(request, json!({ "stage":index,"model_result":result} ))
            .await?;

        ensure!(
            result["usage"]["truncated"] != true,
            "Judgment context was truncated"
        );

        if owner
            && result["answers"]["owner_intent"]["answer_confidence"]
                .as_f64()
                .zip(
                    stage
                        .parameters
                        .get("minimum_confidence")
                        .and_then(Value::as_f64),
                )
                .is_some_and(|(confidence, minimum)| confidence >= minimum)
        {
            context["owner_intent"] =
                result["answers"]["owner_intent"]["choice"].clone();
            if matches!(
                context["owner_intent"].as_str(),
                Some("teaching" | "clarification")
            ) {
                return Ok(Outcome::Unable {
                    reason:
                        "Owner conversation continues in the response stage"
                            .into(),
                });
            }
        }

        let choice = result["answers"]["route"]["choice"]
            .as_str()
            .context("No judgment route")?;

        ensure!(
            choice != fallback,
            "No verified pattern completes this request"
        );

        let confidence = result["answers"]["route"]["answer_confidence"]
            .as_f64()
            .context("Missing judgment confidence")?;

        ensure!(
            confidence
                >= stage
                    .parameters
                    .get("minimum_confidence")
                    .and_then(Value::as_f64)
                    .context("Missing threshold")?,
            "Judgment confidence below threshold"
        );

        let selected = resolved
            .iter()
            .find(|p| p.pattern.id == choice)
            .context("Judgment chose an ineligible route")?;

        let result = self
            .processes
            .execute(
                policy,
                &selected.reference,
                &selected.pattern.roles,
                &context,
                request.read_only,
                deadline,
            )
            .await?;

        let outcome: Outcome = serde_json::from_value(result)?;

        ensure!(
            matches!(outcome, Outcome::Completed { .. } | Outcome::Silent),
            "Judgment route did not complete"
        );

        deadline.remaining().await?;
        Ok(outcome)
    }

    async fn response(
        &self,
        stage: &Stage,
        request: &Request,
        context: &mut Value,
        resolved: &[response::Candidate],
        policies: &[String],
        deadline: Budget,
    ) -> Result<Outcome> {
        let policy = self.policy;
        let journal = self.journal;
        let index = 1;
        let available: Vec<_> = resolved
            .iter()
            .map(|candidate| &candidate.pattern)
            .collect();

        let mut deadline = deadline;
        // 교시: "나는 호통치면서 점호에 대해 교시할 것이다. 그러면 스스로
        // 응답규칙을 추가하고 기존 응답체계와의 통합이 잘 되었는지 검증하여
        // 자기개선할 수 있어야 한다."
        if response::owner_request(request, context)
            && context.get("conversation_reference").is_none()
        {
            let intent = response::owner_intent(
                self.model,
                stage,
                request,
                &policy.config().routing.response.patterns,
                deadline,
            )
            .await?;
            context["owner_intent"] = intent["intent"].clone();
            context["conversation_reference"] = intent["needs_history"].clone();
            if intent["needs_history"] == false {
                context["history"] = json!([]);
                context["previous_result"] = Value::Null;
            }
            journal
                .event(
                    request,
                    json!({"stage":index,"owner_intent":context["owner_intent"],"conversation_reference":context["conversation_reference"]}),
                )
                .await?;
        }
        loop {
            // 교시: "그러면 스스로 응답규칙을 추가하고 기존 응답체계와의
            // 통합이 잘 되었는지 검증하여 자기개선할 수 있어야 한다."
            if context["owner_intent"] == "teaching"
                && context.get("learning").is_none()
            {
                let cycle = crate::routing_update::Cycle {
                    fs: journal.filesystem(),
                    subject: journal.subject(),
                    model: self.model,
                    processes: self.processes,
                    directory: self.directory,
                };
                let report = match cycle.teach(request, policy.config()).await {
                    Ok(report) => report,
                    Err(error) => {
                        json!({"success":false,"error":error.to_string()})
                    }
                };
                journal
                    .observation(
                        request,
                        "owner_teaching",
                        &json!({"request_id":request.id(),"value":report}),
                    )
                    .await?;
                context["learning"] = json!({"success":report["success"],
                    "applied":report["applied"].as_array().into_iter().flatten().map(|row|row["id"].clone()).collect::<Vec<_>>(),
                    "responses":report["applied"].as_array().into_iter().flatten().flat_map(|row|row["checks"].as_array().into_iter().flatten()).filter(|check|check["selected"]==true).filter_map(|check|check["output"]["text"].as_str()).collect::<alloc::collections::BTreeSet<_>>(),
                    "error":report["error"]});
                // 교시: "그러면 스스로 응답규칙을 추가하고 기존 응답체계와의
                // 통합이 잘 되었는지 검증하여 자기개선할 수 있어야 한다."
                let mut observations = journal.observations(request).await?;
                for observation in observations.iter_mut().filter(|row| {
                    row["source"] == "owner_teaching"
                        && row["value"]["request_id"] == request.id()
                }) {
                    observation["value"]["value"] = context["learning"].clone();
                }
                context["observations"] = json!(observations);
                context["evidence_scope"] = json!("current_observation");
                context["dialogue_intent"] = json!("request");
                context["response_goal"] = json!(
                    "Report the actual saved teaching result and executed responses"
                );
                context["validation_error"] = Value::Null;
                deadline = Budget::for_stage(stage).await?;
            }
            let record = JournalTrace {
                journal,
                request,
                stage: index,
            };

            let attempt = response::response_traced(
                self.model, stage, request, context, &available, deadline,
                &record,
            )
            .await;

            let outcome = match attempt {
                Ok(outcome) => outcome,
                Err(error) => {
                    journal.event(request,json!({ "stage":index,"validation_error":error.to_string()} )).await?;

                    context["validation_error"] = json!(error.to_string());
                    deadline.remaining().await?;
                    continue;
                }
            };

            match outcome {
                Outcome::Tool { name, arguments } => {
                    let selected = resolved
                        .iter()
                        .find(|p| p.pattern.id == name)
                        .context("Local model chose unavailable safe route")?;

                    let pattern = &selected.pattern;

                    context["arguments"] = arguments;

                    let value = self
                        .processes
                        .execute(
                            policy,
                            &selected.reference,
                            &pattern.roles,
                            &context,
                            request.read_only,
                            deadline,
                        )
                        .await?;

                    if matches!(pattern.target, Target::Template { .. }) {
                        let outcome =
                            template_completion(value, &context, request)?;

                        let approved = context["approved_template"]
                            == json!({ "target":pattern.id,"outcome":outcome} );

                        context
                            .as_object_mut()
                            .unwrap()
                            .remove("approved_template");

                        if !approved {
                            let review = response::review_completion(
                                self.model,
                                stage,
                                request,
                                &outcome,
                                &context,
                                &context,
                                &policies.join("\n"),
                                deadline,
                                &record,
                            )
                            .await?;

                            ensure!(
                                review["accepted"] == true,
                                "Local template completion review rejected response: {}",
                                review["reason"]
                            );
                        }

                        return Ok(outcome);
                    }

                    let source = format!("{name}:{}", request.id());

                    journal
                        .observation(
                            request,
                            &source,
                            &json!({ "request_id":request.id(),"value":value} ),
                        )
                        .await?;

                    context["observations"] =
                        json!(journal.observations(request).await?);

                    let observation = context["observations"]
                        .as_array()
                        .context("Stored observations absent")?
                        .iter()
                        .find(|record| record["source"] == source)
                        .context("Current tool receipt absent")?;

                    if let Some(outcome) = tool_completion(
                        &pattern.target,
                        &value,
                        &context,
                        request,
                        observation["id"]
                            .as_str()
                            .context("Tool observation identity absent")?,
                    )? {
                        let mut preview = context.clone();
                        preview["tool_result"] = value;
                        preview["assistant_identity"] =
                            json!(stage.parameters.get("assistant_identity"));
                        preview["process_completion_check"] = json!(true);

                        let review = response::review_completion(
                            self.model,
                            stage,
                            request,
                            &outcome,
                            &preview,
                            &context,
                            &policies.join("\n"),
                            deadline,
                            &record,
                        )
                        .await?;

                        if review["accepted"] != true {
                            let reason = format!(
                                "Local process completion review rejected response: {}",
                                review["reason"]
                            );

                            journal
                                .event(
                                    request,
                                    json!({ "stage":index,"validation_error":reason} ),
                                )
                                .await?;

                            context["validation_error"] = json!(reason);
                            deadline.remaining().await?;
                            continue;
                        }

                        return Ok(outcome);
                    }
                }
                Outcome::Unable { reason } => bail!("{reason}"),
                outcome => return Ok(outcome),
            }
        }
    }

    async fn execution(
        &self,
        stage: &Stage,
        request: &Request,
        context: &mut Value,
        deadline: Budget,
    ) -> Result<Outcome> {
        let policy = self.policy;
        let config = policy.config();
        let journal = self.journal;
        let index = 2;
        let contact = config.contact(&request.transport, &request.sender);

        let authorization = stage
            .parameters
            .get("authorization")
            .and_then(Value::as_str)
            .context(
                "Execution authorization policy is missing from config.yaml",
            )?;

        ensure!(
            crate::template::condition(authorization, &context)?,
            "Execution authorization policy did not grant this request"
        );

        context["execution_read_only"] = json!(
            request.read_only
                || !contact.is_some_and(|principal| principal
                    .permissions
                    .iter()
                    .any(|p| p == "*"))
        );

        context["safe_processes"] = json!(
            policy
                .tools(request, context["execution_read_only"] == true)
                .await?
        );

        let previous =
            context["previous_result"]["outcome"]["evidence"].as_array();

        context["observations"] = json!(
            journal
                .observations(request)
                .await?
                .into_iter()
                .filter(|record| record["value"].get("request_id").is_none()
                    || record["value"]["request_id"] == request.id()
                    || previous.is_some_and(|ids| ids.contains(&record["id"])))
                .collect::<Vec<_>>()
        );

        let record = ExecutionTrace {
            journal,
            request,
            stage,
            index,
        };

        let execution = self
            .processes
            .execution(stage, &context, self.directory, deadline, &record)
            .await?;

        Ok(execution.outcome)
    }

    pub async fn notify(&self, request: &Request) -> Result<Value> {
        let policy = self.policy;
        let config = policy.config();
        let journal = self.journal;
        let Some(Outcome::Unable { reason }) = journal.outcome(request).await?
        else {
            bail!("Contact escalation requires a final failed execution result")
        };
        if let Some(receipt) = journal.contact_receipt(request).await? {
            return Ok(receipt);
        }
        let parameters = &config.routing.execution.parameters;
        let roles = parameters
            .get("contact_roles")
            .and_then(Value::as_array)
            .context("Contact escalation roles absent")?;
        let recipients: Vec<_> = config
            .phonebook
            .iter()
            .filter(|contact| roles.contains(&json!(contact.role)))
            .collect();
        ensure!(!recipients.is_empty(), "No registered escalation recipient");
        let reference: Target = serde_json::from_value(
            parameters
                .get("contact_target")
                .context("Contact escalation target absent")?
                .clone(),
        )?;
        let target = policy
            .resolve_target(&reference, &["service".into()])
            .await?;
        ensure!(
            matches!(target, Target::Process { .. }),
            "Contact delivery requires an actual sandboxed transport process"
        );
        let timeout = parameters
            .get("contact_deadline_ms")
            .and_then(Value::as_u64)
            .context("Contact transport deadline absent")?;
        let context = json!({"request":request,"failure":reason,"recipients":recipients,"arguments":{},"directories":policy.directory_context()});
        let receipt = self
            .processes
            .execute(
                policy,
                &reference,
                &["service".into()],
                &context,
                false,
                Budget::after(timeout).await?,
            )
            .await?;
        journal.contacted(request, &receipt).await?;
        journal.event(request,json!({"contact_submitted":true,"remote_delivery_verified":false,"receipt":receipt})).await?;
        Ok(receipt)
    }
}

struct ExecutionTrace<'a> {
    journal: &'a Journal,
    request: &'a Request,
    stage: &'a Stage,
    index: usize,
}

impl Trace for ExecutionTrace<'_> {
    async fn record(&self, event: &Value) -> Result<()> {
        let Self {
            journal,
            request,
            stage,
            index,
        } = *self;

        journal
            .event(request, json!({"stage":index,"execution_event":event}))
            .await?;
        if event["type"] == COMPLETED
            && event["item"]["type"] == "command_execution"
            && event["item"]["exit_code"] == 0
        {
            let text =
                event["item"]["aggregated_output"].as_str().unwrap_or("");
            if let Ok(value) = serde_json::from_str::<Value>(text) {
                if value.is_object() || value.is_array() {
                    journal.observation(request,&format!("execution:{}:{}",request.id(),event["item"]["id"].as_str().unwrap_or("command")),&json!({"request_id":request.id(),"tool":event["item"]["id"],"value":value})).await?;
                }
            }
        }
        if event["type"] == COMPLETED
            && event["item"]["type"] == "mcp_tool_call"
            && event["item"]["server"]
                == stage.parameters["safe_tool_server"]["name"]
            && event["item"]["status"] == "completed"
            && event["item"]["result"]["isError"] != true
        {
            let result = &event["item"]["result"];
            let value =
                result.get("structuredContent").cloned().or_else(|| {
                    result["content"].as_array()?.iter().find_map(|part| {
                        serde_json::from_str::<Value>(part["text"].as_str()?)
                            .ok()
                    })
                });
            if let Some(value) =
                value.filter(|value| value.is_object() || value.is_array())
            {
                journal.observation(request,&format!("execution:{}:{}",request.id(),event["item"]["id"].as_str().context("MCP call identity absent")?),&json!({"request_id":request.id(),"tool":event["item"]["tool"],"value":value})).await?;
            }
        }
        Ok(())
    }
}
