

use std::sync::Arc;

use tauri::State;
use uuid::Uuid;

use sentinel::desktop_api::{self, CompareView, IntruderReport, IntruderSpec};
use sentinel::intruder::IntruderEngine;
use sentinel::network::client::HttpClient;
use sentinel::sequencer::TokenAnalysis;

use super::{http_client_config, ProxyState};

#[tauri::command]
pub fn compare_messages(left: String, right: String) -> CompareView {
    desktop_api::compare(&left, &right)
}

#[tauri::command]
pub fn sequencer_analyze(samples: Vec<String>, class: String) -> Result<TokenAnalysis, String> {
    desktop_api::sequencer(&samples, &class)
}

#[derive(Default)]
pub struct IntruderControl(pub std::sync::Mutex<Option<Arc<IntruderEngine>>>);

#[tauri::command]
pub async fn intruder_run(
    proxy: State<'_, ProxyState>,
    control: State<'_, IntruderControl>,
    assessment_id: String,
    spec: IntruderSpec,
) -> Result<IntruderReport, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;

    let project_target = {
        let db = proxy.db.lock().unwrap();
        db.list_assessments()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == aid)
            .map(|a| a.target)
            .ok_or_else(|| "Project not found.".to_string())?
    };
    let client = Arc::new(HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?);
    let engine = Arc::new(desktop_api::scoped_intruder(client, &project_target));
    {
        let mut slot = control.0.lock().unwrap();
        if slot.is_some() {
            return Err("An Intruder run is already in progress. Cancel it first.".into());
        }
        *slot = Some(engine.clone());
    }
    let result = desktop_api::run_intruder(&engine, &spec, &project_target).await;
    *control.0.lock().unwrap() = None;
    result
}

#[tauri::command]
pub fn intruder_cancel(control: State<'_, IntruderControl>) -> Result<(), String> {
    match control.0.lock().unwrap().as_ref() {
        Some(e) => {
            e.cancel();
            Ok(())
        }
        None => Err("No Intruder run is in progress.".into()),
    }
}
