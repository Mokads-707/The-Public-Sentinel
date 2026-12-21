#![allow(dead_code)]

use std::sync::Arc;
use tokio::sync::watch;
use tokio::time::sleep;

use crate::network::client::HttpClient;
use crate::network::models::{HttpRequest, HttpResponse};
use crate::scanner::pipeline::context::PipelineContext;
use crate::scanner::pipeline::errors::PipelineError;
use crate::scanner::pipeline::progress::ProgressTracker;
use crate::scanner::pipeline::retry::RetryPolicy;
use crate::scanner::pipeline::stage::PipelineStage;
use crate::scanner::pipeline::timeout::TimeoutConfig;
use crate::scanner::sdk::result::RuleResult;
use crate::scanner::sdk::rule::ScanRule;

pub struct PipelineExecutor {
    retry: RetryPolicy,
    timeout: TimeoutConfig,

    scope_target: Option<String>,

    confirm_replays: u32,
}

impl Default for PipelineExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl PipelineExecutor {
    pub fn new() -> Self {
        Self {
            retry: RetryPolicy::default(),
            timeout: TimeoutConfig::default(),
            scope_target: None,
            confirm_replays: 2,
        }
    }

    pub fn with_confirmation(mut self, replays: u32) -> Self {
        self.confirm_replays = replays;
        self
    }

    pub fn with_scope(mut self, project_target: &str) -> Self {
        self.scope_target = Some(project_target.to_string());
        self
    }

    fn allowed(&self, req: &HttpRequest) -> bool {
        match &self.scope_target {
            Some(t) => crate::scope::project::url_in_scope(&req.url, t),
            None => true,
        }
    }

    pub fn with_retry(mut self, policy: RetryPolicy) -> Self {
        self.retry = policy;
        self
    }
    pub fn with_timeout(mut self, config: TimeoutConfig) -> Self {
        self.timeout = config;
        self
    }

    pub async fn execute(
        &self,
        rule: &dyn ScanRule,
        client: Arc<HttpClient>,
        target: &str,
        cancel_tx: watch::Sender<bool>,
    ) -> (Vec<RuleResult>, ProgressTracker) {
        let metadata = rule.metadata();
        let cancel_rx = cancel_tx.subscribe();
        let mut progress = ProgressTracker::new(1);
        progress.current_rule = metadata.id.clone();
        progress.current_target = target.to_string();

        progress.current_stage = PipelineStage::Prepare;
        if *cancel_rx.borrow() {
            return (vec![], progress);
        }

        progress.current_stage = PipelineStage::Validate;

        let baseline_ctx =
            crate::scanner::sdk::context::ScanRuleContext::new(client.clone(), target);
        let baseline_request = baseline_ctx.build_get("/");
        let baseline = if *cancel_rx.borrow() {
            None
        } else if !self.allowed(&baseline_request) {
            progress.skipped_out_of_scope += 1;
            None
        } else {
            match self
                .execute_request_with_retry(&client, &baseline_request, &cancel_rx)
                .await
            {
                Ok(resp) => Some(resp),
                Err(_) => {
                    progress.error_count += 1;
                    None
                }
            }
        };

        progress.current_stage = PipelineStage::GenerateRequests;
        let _ctx = PipelineContext::new(client.clone(), target, &metadata.id, cancel_rx.clone());
        let requests: Vec<HttpRequest> = rule.build_requests(&baseline_ctx);

        progress.current_stage = PipelineStage::ExecuteRequests;
        progress.total_targets = requests.len();

        let mut responses: Vec<(HttpRequest, Option<HttpResponse>)> = Vec::new();
        for req in requests {
            if *cancel_rx.borrow() {
                break;
            }
            if !self.allowed(&req) {
                progress.skipped_out_of_scope += 1;
                progress.targets_completed += 1;
                continue;
            }
            progress.request_sent();

            let result = self
                .execute_request_with_retry(&client, &req, &cancel_rx)
                .await;
            match result {
                Ok(resp) => {
                    progress.response_received();
                    responses.push((req, Some(resp)));
                }
                Err(_) => {
                    progress.error_count += 1;
                    responses.push((req, None));
                }
            }
            progress.targets_completed += 1;
        }

        progress.current_stage = PipelineStage::CollectResponses;

        progress.current_stage = PipelineStage::AnalyzeResponses;
        let mut sdk_ctx =
            crate::scanner::sdk::context::ScanRuleContext::new(client.clone(), target);
        if let Some(resp) = baseline {
            sdk_ctx = sdk_ctx.with_baseline(resp);
        }
        let mut produced: Vec<(RuleResult, HttpRequest)> = Vec::new();
        for (req, resp_opt) in &responses {
            if let Some(resp) = resp_opt {
                for r in rule.execute(&sdk_ctx, req, resp) {
                    produced.push((r, req.clone()));
                }
            }
        }

        if self.confirm_replays > 0 {
            for (result, trigger) in produced.iter_mut() {
                if *cancel_rx.borrow() {
                    break;
                }
                if !self.allowed(trigger) {
                    continue;
                }
                let payload = result
                    .record
                    .as_ref()
                    .map(|r| r.payload.clone())
                    .unwrap_or_default();
                let c = crate::scanner::confirm::confirm(
                    &client,
                    rule,
                    &sdk_ctx,
                    trigger,
                    &payload,
                    self.confirm_replays,
                    &cancel_rx,
                )
                .await;
                if let Some(rec) = result.record.as_mut() {
                    rec.reproduction_runs = c.reproduced;
                    rec.benign_ruled_out = c.benign_ruled_out;
                }
            }
        }

        let mut results: Vec<RuleResult> = produced.into_iter().map(|(r, _)| r).collect();

        results = rule.analyze(&results);

        progress.current_stage = PipelineStage::ProduceResults;

        progress.current_stage = PipelineStage::Cleanup;

        progress.current_stage = PipelineStage::Complete;
        progress.complete_rule();

        (results, progress)
    }

    async fn execute_request_with_retry(
        &self,
        client: &HttpClient,
        request: &HttpRequest,
        cancel: &watch::Receiver<bool>,
    ) -> Result<HttpResponse, PipelineError> {
        let mut attempt: u32 = 0;
        loop {
            if *cancel.borrow() {
                return Err(PipelineError::Cancelled);
            }
            match tokio::time::timeout(
                self.timeout.request_timeout,
                client.execute(request.clone()),
            )
            .await
            {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(e)) => {
                    let err = PipelineError::Network(e.to_string());
                    if !self.retry.should_retry(attempt, &err) {
                        return Err(err);
                    }
                }
                Err(_) => {
                    let err = PipelineError::Timeout("Request timed out".into());
                    if !self.retry.should_retry(attempt, &err) {
                        return Err(err);
                    }
                }
            }
            attempt += 1;
            sleep(self.retry.delay_for(attempt)).await;
        }
    }
}
