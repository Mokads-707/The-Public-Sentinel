use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tauri::{Emitter, Manager, State};
use tokio::sync::watch;
use uuid::Uuid;

use sentinel::db::repository::Repository;
use sentinel::history::models::HistoryEntry;
use sentinel::models::assessment::{
    Assessment, AssessmentStatus, Environment, Methodology, Scope,
};
use sentinel::models::finding::{Finding, FindingStatus};
use sentinel::proxy::config::ProxyConfig;
use sentinel::proxy::events::{EventBus, ProxyEvent};
use sentinel::proxy::server::ProxyServer;
use sentinel::proxy::socks::Upstream;

type DbRef = Arc<Mutex<Repository>>;

struct Db(DbRef);

#[derive(Debug, Clone)]
struct ProxySettings {
    port: u16,
    tor_enabled: bool,
    tor_addr: String,

    upstream_url: String,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            port: 8080,
            tor_enabled: false,
            tor_addr: "127.0.0.1:9050".to_string(),
            upstream_url: String::new(),
        }
    }
}

pub(crate) struct ProxyState {
    event_bus: Mutex<EventBus>,
    shutdown: Mutex<Option<watch::Sender<bool>>>,
    settings: Mutex<ProxySettings>,

    listening: Mutex<bool>,
    db: DbRef,

    gate: Arc<sentinel::proxy::intercept_gate::InterceptGate>,

    match_replace: sentinel::proxy::match_replace::MatchReplaceRules,
}

fn resolve_db_path() -> PathBuf {
    for p in ["sentinel.db", "../sentinel.db", "../../sentinel.db"] {
        let path = PathBuf::from(p);
        if path.exists() {
            return path;
        }
    }
    PathBuf::from("sentinel.db")
}


fn ca_paths() -> (PathBuf, PathBuf) {
    let db = resolve_db_path();
    let dir = db.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let dir = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
    let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
    (dir.join("sentinel-ca.pem"), dir.join("sentinel-ca.key"))
}

fn build_proxy_config(
    settings: &ProxySettings,
    gate: Arc<sentinel::proxy::intercept_gate::InterceptGate>,
    mr: sentinel::proxy::match_replace::MatchReplaceRules,
) -> ProxyConfig {
    ProxyConfig {
        intercept: Some(gate),
        match_replace: Some(mr),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], settings.port)),
        ca_cert_path: Some(ca_paths().0.to_string_lossy().into_owned()),
        ca_key_path: Some(ca_paths().1.to_string_lossy().into_owned()),
        upstream: if settings.tor_enabled {
            Upstream::Socks5 {
                addr: settings.tor_addr.clone(),
                target_dns: true,
            }
        } else {
            Upstream::Direct
        },
        ..Default::default()
    }
}

fn start_proxy(state: &ProxyState, settings: &ProxySettings) -> Result<(), String> {

    let had_previous = match state.shutdown.lock().unwrap().take() {
        Some(tx) => {
            let _ = tx.send(true);
            true
        }
        None => false,
    };

    let mut server =
        ProxyServer::new(build_proxy_config(settings, state.gate.clone(), state.match_replace.clone())).map_err(|e| format!("proxy init: {e}"))?;
    let bus = server.event_bus();







    type Ready = Result<Option<tokio::sync::watch::Sender<bool>>, String>;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Ready>();
    tauri::async_runtime::spawn(async move {


        let attempts = if had_previous { 20 } else { 1 };
        let mut last = String::new();
        for i in 0..attempts {
            match server.start().await {
                Ok(()) => {
                    let _ = ready_tx.send(Ok(server.shutdown_tx_clone()));
                    std::future::pending::<()>().await;
                    return;
                }
                Err(e) => {
                    last = format!("proxy start: {e}");
                    if i + 1 < attempts {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }
        let _ = ready_tx.send(Err(last));
    });

    match tauri::async_runtime::block_on(async { ready_rx.await }) {
        Ok(Ok(tx)) => *state.shutdown.lock().unwrap() = tx,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err("proxy task died before binding".into()),
    }

    *state.event_bus.lock().unwrap() = bus;
    eprintln!("[proxy] started OK");
    Ok(())
}

#[tauri::command]
fn list_assessments(db: State<Db>) -> Result<Vec<Assessment>, String> {
    db.0.lock().unwrap().list_assessments().map_err(|e| e.to_string())
}

#[tauri::command]
fn create_assessment(
    db: State<Db>,
    name: String,
    target: String,
    environment: String,
    scope: String,
    methodology: String,
) -> Result<Assessment, String> {
    let environment = Environment::from_label(&environment)
        .ok_or_else(|| format!("unknown environment: {environment}"))?;
    let scope = Scope::from_label(&scope).ok_or_else(|| format!("unknown scope: {scope}"))?;
    let methodology = Methodology::from_label(&methodology)
        .ok_or_else(|| format!("unknown methodology: {methodology}"))?;

    let now = Utc::now();
    let assessment = Assessment {
        id: Uuid::new_v4(),
        name,
        target,
        environment,
        scope,
        methodology,
        status: AssessmentStatus::Draft,
        created_at: now,
        updated_at: now,
    };

    db.0.lock().unwrap().create_assessment(&assessment).map_err(|e| e.to_string())?;
    Ok(assessment)
}


#[derive(serde::Serialize)]
struct FindingView {
    #[serde(flatten)]
    finding: Finding,
    record: Option<serde_json::Value>,
}

#[tauri::command]
fn list_findings(db: State<Db>, assessment_id: String) -> Result<Vec<FindingView>, String> {
    let id = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let repo = db.0.lock().unwrap();
    let findings = repo.list_findings_by_assessment(&id).map_err(|e| e.to_string())?;
    let mut records = repo.load_finding_records(&id).map_err(|e| e.to_string())?;
    Ok(findings
        .into_iter()
        .map(|f| {

            let record = records.remove(&f.id).and_then(|j| serde_json::from_str(&j).ok());
            FindingView { finding: f, record }
        })
        .collect())
}


#[tauri::command]
fn correlate_findings(
    db: State<Db>,
    assessment_id: String,
) -> Result<Vec<sentinel::scanner::chains::Link>, String> {
    let id = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let repo = db.0.lock().unwrap();
    let facts = sentinel::scanner::chains::facts_for_assessment(&repo, &id)
        .map_err(|e| e.to_string())?;
    Ok(sentinel::scanner::chains::correlate(&facts))
}

#[tauri::command]
fn update_finding_status(
    db: State<Db>,
    assessment_id: String,
    finding_id: String,
    status: String,
) -> Result<Finding, String> {
    let aid = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let fid = Uuid::parse_str(&finding_id).map_err(|e| e.to_string())?;
    let status =
        FindingStatus::from_label_for_db(&status).ok_or_else(|| format!("unknown finding status: {status}"))?;
    let repo = db.0.lock().unwrap();
    let mut finding = repo
        .list_findings_by_assessment(&aid)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|f| f.id == fid)
        .ok_or_else(|| "finding not found in this project".to_string())?;
    finding.status = status;
    finding.updated_at = Utc::now();
    repo.update_finding(&finding).map_err(|e| e.to_string())?;
    if let Some(verdict) = sentinel::learning::Verdict::from_status_label(&finding.status.to_string()) {
        let rule_id = finding.title.clone();
        let category = finding.title.clone();
        let endpoint = finding
            .description
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let _ = repo.insert_learning_feedback(&sentinel::learning::FeedbackEvent {
            id: Uuid::new_v4().to_string(),
            rule_id: rule_id,
            category: category,
            endpoint: endpoint,
            parameter: "".to_string(),
            verdict: verdict,
            source: "manual".to_string(),
            rule_version: sentinel::learning::DATASET_VERSION.to_string(),
            recorded_at: Utc::now().to_rfc3339(),
        });
    }
    Ok(finding)
}

#[tauri::command]
fn delete_assessment(db: State<Db>, assessment_id: String) -> Result<(), String> {
    let id = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    db.0.lock().unwrap().delete_assessment(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_traffic(proxy: State<ProxyState>, limit: usize) -> Result<Vec<HistoryEntry>, String> {
    let limit = limit.clamp(1, 1000);
    proxy.db.lock().unwrap().list_history(limit).map_err(|e| e.to_string())
}

#[tauri::command]
fn proxy_status(proxy: State<ProxyState>) -> Result<serde_json::Value, String> {
    proxy_status_inner(&proxy)
}

pub(crate) fn http_client_config(proxy: &ProxyState) -> sentinel::network::config::HttpClientConfig {
    let settings = proxy.settings.lock().unwrap();
    let mut cfg = sentinel::network::config::HttpClientConfig::default();
    if settings.tor_enabled {
        cfg.proxy_url = Some(format!("socks5h://{}", settings.tor_addr));
        cfg.tls_verify = false;
    } else if !settings.upstream_url.is_empty() {
        cfg.proxy_url = Some(settings.upstream_url.clone());
    }
    cfg
}

#[derive(serde::Serialize)]
struct RepeaterResponse {
    status_code: u16,
    status_text: String,
    protocol: String,
    url: String,
    headers_text: String,
    body: String,
    duration_ms: u64,
}

#[tauri::command]
async fn repeater_send(
    app: tauri::AppHandle,
    proxy: State<'_, ProxyState>,
    raw_request: String,
    scheme: Option<String>,
) -> Result<RepeaterResponse, String> {
    let request =
        sentinel::repeater::parser::parse_raw_request_with_scheme(&raw_request, scheme.as_deref())?;
    let client = sentinel::network::client::HttpClient::new(http_client_config(&proxy))
        .map_err(|e| e.to_string())?;

    let started = std::time::Instant::now();
    let resp = client.execute(request).await.map_err(|e| format!("send failed: {e}"))?;
    let duration_ms = started.elapsed().as_millis() as u64;

    let headers_text = resp
        .headers
        .iter()
        .map(|h| format!("{}: {}", h.name, h.value))
        .collect::<Vec<_>>()
        .join("\r\n");
    let body_text = match &resp.body {
        sentinel::network::models::HttpBody::Text(s) => s.clone(),
        sentinel::network::models::HttpBody::Bytes(b) => String::from_utf8_lossy(b).to_string(),
        sentinel::network::models::HttpBody::Json(v) => v.to_string(),
        _ => String::new(),
    };


    let entry = HistoryEntry {
        id: Uuid::new_v4(),
        transaction_id: None,
        timestamp: Utc::now(),
        method: request_method_of(&raw_request),
        scheme: resp.url.split("://").next().unwrap_or("http").to_string(),
        host: url_host_of(&resp.url),
        port: url_port_of(&resp.url),
        path: url_path_of(&resp.url),
        query: url_query_of(&resp.url),
        url: resp.url.clone(),
        protocol: resp.protocol.clone(),
        status_code: resp.status_code,
        request_size: raw_request.len() as u64,
        response_size: body_text.len() as u64,
        duration_ms,
        tls_enabled: resp.url.starts_with("https://"),
        source: "repeater".into(),
        tags: String::new(),
        request_body: raw_request.clone(),
        response_body: String::new(),
        request_headers: String::new(),
        response_headers: headers_text.clone(),
        connection_id: None,
        stream_id: None,
        frame_metadata_json: None,
        negotiated_alpn: None,
        protocol_version: resp.protocol.clone(),
    };
    proxy.db.lock().unwrap().insert_history(&entry).map_err(|e| e.to_string())?;


    let _ = app.emit("traffic-captured", &entry);

    Ok(RepeaterResponse {
        status_code: resp.status_code,
        status_text: resp.status_text,
        protocol: resp.protocol,
        url: resp.url,
        headers_text,
        body: body_text.chars().take(256 * 1024).collect(),
        duration_ms,
    })
}

fn request_method_of(raw: &str) -> String {
    raw.lines().next().unwrap_or("GET").split_whitespace().next().unwrap_or("GET").to_string()
}

fn url_port_of(url: &str) -> u16 {
    url::Url::parse(url).ok().and_then(|u| u.port_or_known_default()).unwrap_or(0)
}

fn url_path_of(url: &str) -> String {
    url::Url::parse(url).map(|u| u.path().to_string()).unwrap_or_default()
}

fn url_query_of(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.query().map(str::to_string)).unwrap_or_default()
}

fn url_host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_default()
}

#[tauri::command]
fn set_proxy_mode(
    proxy: State<ProxyState>,
    tor_enabled: bool,
    tor_addr: String,
) -> Result<serde_json::Value, String> {
    let mut s = proxy.settings.lock().unwrap();
    if tor_addr.trim().is_empty() {
        return Err("tor address cannot be empty".into());
    }
    s.tor_enabled = tor_enabled;
    s.tor_addr = tor_addr.trim().to_string();


    if let Some(tx) = proxy.shutdown.lock().unwrap().take() {
        let _ = tx.send(true);
    }
    let snapshot = s.clone();
    drop(s);
    let started = start_proxy(&proxy, &snapshot);
    *proxy.listening.lock().unwrap() = started.is_ok();
    started?;
    proxy_status_inner(&proxy)
}


#[tauri::command]
fn ca_info() -> Result<serde_json::Value, String> {
    let (cert, _) = ca_paths();
    let pem = std::fs::read_to_string(&cert).map_err(|_| "The certificate is created when the proxy starts. Start the proxy first.".to_string())?;

    let crt = cert.with_extension("crt");
    let _ = std::fs::write(&crt, &pem);
    Ok(serde_json::json!({ "path": crt.to_string_lossy(), "pem_path": cert.to_string_lossy() }))
}


#[tauri::command]
fn set_upstream_proxy(proxy: State<ProxyState>, url: String) -> Result<serde_json::Value, String> {
    let url = url.trim().to_string();
    if !url.is_empty() {
        let parsed = url::Url::parse(&url).map_err(|e| format!("Not a valid proxy URL: {e}. Example: http://127.0.0.1:8081"))?;
        if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h") {
            return Err("Use http://, https://, socks5:// or socks5h:// followed by host:port.".into());
        }
        if parsed.host_str().is_none() {
            return Err("The proxy URL has no host. Example: http://127.0.0.1:8081".into());
        }
    }
    proxy.settings.lock().unwrap().upstream_url = url;
    proxy_status_inner(&proxy)
}

fn proxy_status_inner(proxy: &ProxyState) -> Result<serde_json::Value, String> {
    let s = proxy.settings.lock().unwrap();
    let listening = *proxy.listening.lock().unwrap();
    Ok(serde_json::json!({
        "listening": listening,
        "port": s.port,
        "tor_enabled": s.tor_enabled,
        "tor_addr": s.tor_addr,
        "upstream_url": s.upstream_url,
    }))
}



type WsSessions = std::sync::Mutex<std::collections::HashMap<Uuid, WsLive>>;

#[derive(Clone)]
struct WsLive {
    inbound: Arc<tokio::sync::Mutex<Vec<sentinel::websocket::models::WsFrame>>>,
    outbound: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(serde::Serialize)]
struct WsInfo {
    connection_id: String,
    url: String,
    status: u16,
    subprotocol: Option<String>,
}

#[derive(serde::Serialize)]
struct WsFrameView {
    id: String,

    direction: &'static str,
    opcode: String,

    text: Option<String>,

    preview: String,
    length: u64,
    timestamp: String,
}

fn frame_view(frame: &sentinel::websocket::models::WsFrame, direction: &'static str) -> WsFrameView {
    let text = frame.payload_as_text().map(|t| t.to_string());
    let preview = text
        .clone()
        .unwrap_or_else(|| {
            let bytes: Vec<String> = frame.payload.iter().take(16).map(|b| format!("{b:02x}")).collect();
            if frame.payload.len() > 16 {
                format!("{}… ({} bytes)", bytes.join(" "), frame.payload.len())
            } else {
                bytes.join(" ")
            }
        })
        .chars()
        .take(400)
        .collect();
    WsFrameView {
        id: frame.id.to_string(),
        direction,
        opcode: frame.opcode.label().to_string(),
        text,
        preview,
        length: frame.payload_length,
        timestamp: frame.timestamp.to_rfc3339(),
    }
}


#[tauri::command]
async fn ws_connect(
    app: tauri::AppHandle,
    sessions: State<'_, WsSessions>,
    url: String,
    headers: Option<Vec<(String, String)>>,
) -> Result<WsInfo, String> {
    let session = sentinel::websocket::client::connect(&url, headers.as_deref().unwrap_or(&[])).await?;
    let info = WsInfo {
        connection_id: session.connection_id.to_string(),
        url: url.clone(),
        status: session.handshake.response_status.unwrap_or(0),
        subprotocol: session.handshake.subprotocol.clone(),
    };
    sessions.lock().unwrap().insert(
        session.connection_id,
        WsLive {
            inbound: session.inbound.clone(),
            outbound: session.outbound.clone(),
            closed: session.closed.clone(),
        },
    );
    let _ = app;
    Ok(info)
}


#[tauri::command]
fn ws_frames(sessions: State<'_, WsSessions>, connection_id: String) -> Result<Vec<WsFrameView>, String> {
    let id = Uuid::parse_str(&connection_id).map_err(|e| e.to_string())?;
    let live = sessions.lock().unwrap().get(&id).cloned().ok_or("no such connection")?;
    let frames = live.inbound.blocking_lock();
    Ok(frames.iter().map(|f| frame_view(f, "in")).collect())
}


#[tauri::command]
fn ws_send(sessions: State<'_, WsSessions>, connection_id: String, payload: String, opcode: Option<String>) -> Result<(), String> {
    let id = Uuid::parse_str(&connection_id).map_err(|e| e.to_string())?;
    let live = sessions.lock().unwrap().get(&id).cloned().ok_or("no such connection")?;
    use base64::Engine as _;
    let bytes = match opcode.as_deref() {
        Some("binary") => sentinel::websocket::client::binary_bytes(
            &base64::engine::general_purpose::STANDARD
                .decode(payload.as_bytes())
                .map_err(|e| format!("bad base64: {e}"))?,
        ),
        Some("ping") => sentinel::websocket::client::ping_bytes(),
        _ => sentinel::websocket::client::text_bytes(&payload),
    };
    live.outbound.send(bytes).map_err(|e| format!("connection closed: {e}"))
}


#[tauri::command]
fn ws_close(sessions: State<'_, WsSessions>, connection_id: String) -> Result<(), String> {
    let id = Uuid::parse_str(&connection_id).map_err(|e| e.to_string())?;
    let live = sessions.lock().unwrap().remove(&id).ok_or("no such connection")?;
    let _ = live.outbound.send(sentinel::websocket::client::close_bytes(1000));
    Ok(())
}


#[tauri::command]
fn ws_status(sessions: State<'_, WsSessions>, connection_id: String) -> Result<bool, String> {
    let id = Uuid::parse_str(&connection_id).map_err(|e| e.to_string())?;
    match sessions.lock().unwrap().get(&id) {
        Some(live) => Ok(!live.closed.load(std::sync::atomic::Ordering::SeqCst)),
        None => Ok(false),
    }
}




fn graphql_body(query: &str, variables: Option<&serde_json::Value>, operation: Option<&str>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("query".into(), serde_json::Value::String(query.to_string()));
    if let Some(v) = variables {
        if !v.is_null() {
            map.insert("variables".into(), v.clone());
        }
    }
    if let Some(op) = operation {
        if !op.trim().is_empty() {
            map.insert("operationName".into(), serde_json::Value::String(op.trim().to_string()));
        }
    }
    serde_json::Value::Object(map)
}

#[derive(serde::Serialize)]
struct GraphqlSchemaFieldView {
    name: String,
    #[serde(rename = "returnType")]
    return_type: String,
}

#[derive(serde::Serialize)]
struct GraphqlSchemaView {
    queries: Vec<GraphqlSchemaFieldView>,
    mutations: Vec<GraphqlSchemaFieldView>,
}

#[derive(serde::Serialize)]
struct GraphqlResponseView {
    status: u16,
    body: String,
    duration_ms: u64,

    is_graphql: bool,

    schema: Option<GraphqlSchemaView>,
}

fn graphql_schema_view(schema: &sentinel::graphql::models::GraphQlSchema) -> GraphqlSchemaView {
    let fields = |fs: &Vec<sentinel::graphql::models::GraphQlField>| {
        fs.iter()
            .map(|f| GraphqlSchemaFieldView { name: f.name.clone(), return_type: f.field_type.clone() })
            .collect()
    };
    GraphqlSchemaView { queries: fields(&schema.queries), mutations: fields(&schema.mutations) }
}

fn graphql_view(resp: &sentinel::network::models::HttpResponse, schema: Option<GraphqlSchemaView>) -> GraphqlResponseView {
    GraphqlResponseView {
        status: resp.status_code,
        body: resp.body.as_text().unwrap_or("").to_string(),
        duration_ms: resp.timing.total_duration.as_millis() as u64,
        is_graphql: sentinel::graphql::detector::GraphQlDetector::is_graphql_response(
            resp.body.as_text().unwrap_or(""),
            resp.content_type.as_deref().unwrap_or(""),
        ),
        schema,
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphqlSendInput {
    url: String,
    query: String,
    variables: Option<serde_json::Value>,
    operation: Option<String>,
    cookie: Option<String>,
}


#[tauri::command]
fn graphql_check(url: String) -> bool {
    sentinel::graphql::detector::GraphQlDetector::common_endpoints().iter().any(|e| url.contains(e))
}


#[tauri::command]
async fn graphql_send(
    proxy: State<'_, ProxyState>,
    input: GraphqlSendInput,
) -> Result<GraphqlResponseView, String> {
    sentinel::graphql::validator::GraphQlValidator::validate_query(&input.query)
        .map_err(|e| format!("invalid GraphQL document: {e}"))?;
    let envelope = graphql_body(
        &input.query,
        input.variables.as_ref(),
        input.operation.as_deref(),
    );
    let mut request = sentinel::network::request_builder::RequestBuilder::post(&input.url)
        .header("content-type", "application/json")
        .json_body(&envelope)
        .map_err(|e| e.to_string())?
        .build();
    if let Some(cookie) = input.cookie.as_deref().filter(|c| !c.trim().is_empty()) {
        request.headers.push(sentinel::network::models::HttpHeader {
            name: "Cookie".into(),
            value: cookie.trim().to_string(),
        });
    }
    let client = sentinel::network::client::HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?;
    let resp = client.execute(request).await.map_err(|e| e.to_string())?;
    Ok(graphql_view(&resp, None))
}


#[tauri::command]
async fn graphql_introspect(
    proxy: State<'_, ProxyState>,
    url: String,
    cookie: Option<String>,
) -> Result<GraphqlResponseView, String> {
    let body = graphql_body(sentinel::graphql::schema::INTROSPECTION_QUERY, None, None);
    let mut request = sentinel::network::request_builder::RequestBuilder::post(&url)
        .header("content-type", "application/json")
        .json_body(&body)
        .map_err(|e| e.to_string())?
        .build();
    if let Some(cookie) = cookie.as_deref().filter(|c| !c.trim().is_empty()) {
        request.headers.push(sentinel::network::models::HttpHeader {
            name: "Cookie".into(),
            value: cookie.trim().to_string(),
        });
    }
    let client = sentinel::network::client::HttpClient::new(http_client_config(&proxy)).map_err(|e| e.to_string())?;
    let resp = client.execute(request).await.map_err(|e| e.to_string())?;
    let text = resp.body.as_text().unwrap_or("").to_string();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    let result = sentinel::graphql::schema::parse_introspection_response(&json);
    let schema = if result.success { result.schema.as_ref().map(graphql_schema_view) } else { None };
    Ok(graphql_view(&resp, schema))
}



#[derive(serde::Serialize)]
struct CodeFindingView {
    rule_id: String,
    title: String,
    severity: String,
    confidence: String,
    file: String,
    line: u64,

    evidence: String,
    description: String,
    recommendation: String,
}

#[derive(serde::Serialize)]
struct CodeReviewView {
    findings: Vec<CodeFindingView>,

    skipped: u64,
}


#[tauri::command]
async fn code_review(path: String) -> Result<CodeReviewView, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = PathBuf::from(path.trim());
        if !root.exists() {
            return Err("The path does not exist on this machine.".into());
        }
        let (findings, skipped) =
            sentinel::codereview::scan_path(&root, 1024 * 1024);
        Ok(CodeReviewView {
            findings: findings
                .into_iter()
                .map(|f| CodeFindingView {
                    rule_id: f.rule_id.to_string(),
                    title: f.title.to_string(),
                    severity: f.severity.label().to_string(),
                    confidence: f.confidence.to_string(),
                    file: f.file,
                    line: f.line as u64,
                    evidence: f.evidence,
                    description: f.description.to_string(),
                    recommendation: f.recommendation.to_string(),
                })
                .collect(),
            skipped: skipped as u64,
        })
    })
    .await
    .map_err(|e| format!("code review task: {e}"))?
}


#[tauri::command]
fn task_state(registry: State<'_, crate::execution::TaskRegistry>) -> Vec<crate::execution::TaskRecord> {
    registry.snapshot()
}

#[derive(serde::Serialize)]
struct LiveFindingNote {    title: String,
    severity: String,
    url: String,
}


#[derive(Default)]
struct LivePassive(sentinel::proxy::passive_scan::LiveDedup);


fn live_passive(handle: &tauri::AppHandle, db: &DbRef, ev: &ProxyEvent) {
    let ProxyEvent::TransactionCaptured { url, request_body, response_body, .. } = ev else {
        return;
    };


    let (aid, target) = {
        let repo = db.lock().unwrap();
        match repo.list_assessments() {
            Ok(list) => match list.first() {
                Some(a) => (a.id, a.target.clone()),
                None => return,
            },
            Err(_) => return,
        }
    };
    if !sentinel::scope::project::url_in_scope(url, &target) {
        return;
    }
    let Some((request, response)) =
        sentinel::proxy::passive_scan::parse_transaction(request_body, url, response_body)
    else {
        return;
    };
    let dedup = handle.state::<LivePassive>();
    for r in sentinel::proxy::passive_scan::analyze_transaction(&request, &response) {
        let key = sentinel::proxy::passive_scan::dedup_key(&r.rule_id, &r.title, url);
        if !dedup.0.first_time(&key) {
            continue;
        }
        let row = Finding {
            id: Uuid::new_v4(),
            assessment_id: aid,
            task_id: {
                let repo = db.lock().unwrap();
                match repo.ensure_scan_task(&aid) {
                    Ok(t) => t,
                    Err(_) => continue,
                }
            },
            title: r.title.clone(),
            description: r.description.clone(),
            severity: sentinel::models::finding::Severity::from_label(r.severity.label())
                .unwrap_or(sentinel::models::finding::Severity::Informational),
            confidence: sentinel::models::finding::Confidence::from_label(r.confidence.label())
                .unwrap_or(sentinel::models::finding::Confidence::Medium),
            status: FindingStatus::Draft,
            impact: String::new(),
            recommendation: String::new(),
            references: r.references.clone(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        {
            let repo = db.lock().unwrap();
            if repo.insert_finding(&row).is_err() {
                continue;
            }


            let rec = sentinel::scanner::sdk::record::VerificationRecord::capture(
                &format!("Live passive: {}", r.rule_id),
                "",
                "",
                &request,
                None,
                &response,
                &r.evidence,
            );
            if let Ok(json) = serde_json::to_string(&rec) {
                let _ = repo.save_finding_record(&row.id, &json);
            }
        }
        let _ = handle.emit(
            "proxy-finding",
            &LiveFindingNote { title: r.title.clone(), severity: r.severity.label().to_string(), url: url.clone() },
        );
    }
}

fn event_to_history(e: &ProxyEvent) -> Option<HistoryEntry> {
    if let ProxyEvent::TransactionCaptured {
        method,
        url,
        host,
        port,
        status,
        protocol,
        tls_enabled,
        request_size,
        response_size,
        duration_ms,
        request_body,
        response_body,
        ..
    } = e
    {
        let parsed = url::Url::parse(url).ok();
        let path = parsed.as_ref().map(|u| u.path().to_string()).unwrap_or_default();
        let query = parsed.as_ref().map(|u| u.query().unwrap_or("").to_string()).unwrap_or_default();
        let scheme = parsed.as_ref().map(|u| u.scheme().to_string()).unwrap_or_default();

        Some(HistoryEntry {
            id: Uuid::new_v4(),
            transaction_id: None,
            timestamp: Utc::now(),
            method: method.clone(),
            scheme: if scheme.is_empty() { "https".into() } else { scheme },
            host: host.clone(),
            port: *port,
            path,
            query,
            url: url.clone(),
            protocol: protocol.clone(),
            status_code: *status,
            request_size: *request_size,
            response_size: *response_size,
            duration_ms: *duration_ms,
            tls_enabled: *tls_enabled,
            source: "proxy".into(),
            tags: String::new(),
            request_body: String::new(),
            response_body: String::new(),
            request_headers: request_body.clone(),
            response_headers: response_body.clone(),
            connection_id: None,
            stream_id: None,
            frame_metadata_json: None,
            negotiated_alpn: None,
            protocol_version: protocol.clone(),
        })
    } else {
        None
    }
}


#[tauri::command]
fn intercept_set(proxy: State<ProxyState>, enabled: bool) -> bool {
    proxy.gate.set_enabled(enabled);
    proxy.gate.enabled()
}

#[derive(serde::Serialize)]
struct InterceptQueue {
    enabled: bool,
    held: Vec<sentinel::proxy::intercept_gate::HeldRequest>,
}

#[tauri::command]
fn intercept_queue(proxy: State<ProxyState>) -> InterceptQueue {
    InterceptQueue { enabled: proxy.gate.enabled(), held: proxy.gate.queue() }
}


#[tauri::command]
fn intercept_decide(
    proxy: State<ProxyState>,
    id: String,
    action: String,
    raw_head: Option<String>,
    raw_body: Option<String>,
) -> Result<(), String> {
    use sentinel::proxy::intercept_gate::{Decision, Edit};
    let id = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let decision = match action.as_str() {
        "forward" => {
            if raw_head.is_none() && raw_body.is_none() {
                Decision::Forward(None)
            } else {
                Decision::Forward(Some(Edit { head: raw_head, body: raw_body }))
            }
        }
        "drop" => Decision::Drop,
        other => return Err(format!("unknown action: {other}")),
    };
    proxy.gate.decide(id, decision)
}


#[tauri::command]
fn match_replace_get(proxy: State<ProxyState>) -> Vec<sentinel::proxy::match_replace::MatchReplaceRule> {
    proxy.match_replace.get()
}


#[tauri::command]
fn match_replace_set(proxy: State<ProxyState>, rules: Vec<sentinel::proxy::match_replace::MatchReplaceRule>) {
    proxy.match_replace.set(rules);
}


#[derive(serde::Serialize)]
struct OrganizerView {
    tags: std::collections::HashMap<String, Vec<String>>,
    notes: std::collections::HashMap<String, String>,
}

#[tauri::command]
fn list_organizer(db: State<Db>, assessment_id: String) -> Result<OrganizerView, String> {
    let id = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
    let repo = db.0.lock().unwrap();
    let tags = repo
        .list_finding_tags(&id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    let notes = repo
        .list_finding_notes(&id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    Ok(OrganizerView { tags, notes })
}

#[tauri::command]
fn add_finding_tag(db: State<Db>, finding_id: String, tag: String) -> Result<(), String> {
    let id = Uuid::parse_str(&finding_id).map_err(|e| e.to_string())?;
    let tag = tag.trim();
    if tag.is_empty() || tag.chars().count() > 40 {
        return Err("A tag must be 1-40 characters.".into());
    }
    db.0.lock().unwrap().add_finding_tag(&id, tag).map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_finding_tag(db: State<Db>, finding_id: String, tag: String) -> Result<(), String> {
    let id = Uuid::parse_str(&finding_id).map_err(|e| e.to_string())?;
    db.0.lock().unwrap().remove_finding_tag(&id, tag.trim()).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_finding_note(db: State<Db>, finding_id: String, note: String) -> Result<(), String> {
    let id = Uuid::parse_str(&finding_id).map_err(|e| e.to_string())?;
    if note.chars().count() > 4000 {
        return Err("A note may be at most 4000 characters.".into());
    }
    db.0.lock().unwrap().set_finding_note(&id, &note).map_err(|e| e.to_string())
}


#[derive(Default)]
pub struct OastState {
    running: tokio::sync::Mutex<Option<RunningOast>>,
}

struct RunningOast {
    server: sentinel::oast::server::OastServer,
    registry: sentinel::oast::registry::OastRegistry,
    base: String,
    port: u16,
}

impl OastState {


    pub async fn registry(&self) -> Option<sentinel::oast::registry::OastRegistry> {
        self.running.lock().await.as_ref().map(|r| r.registry.clone())
    }
}

#[derive(serde::Serialize)]
struct OastStatus {
    running: bool,
    base: String,
    port: u16,
}

#[derive(serde::Serialize)]
struct OastProbe {
    token: String,
    url: String,
    host: String,
}

#[derive(serde::Serialize)]
struct OastInteractionView {
    token: String,
    protocol: String,
    source: String,
    detail: String,
    at: String,
}

#[tauri::command]
async fn oast_start(state: State<'_, OastState>) -> Result<OastStatus, String> {
    let mut slot = state.running.lock().await;
    if let Some(r) = slot.as_ref() {
        return Ok(OastStatus { running: true, base: r.base.clone(), port: r.port });
    }
    let registry = sentinel::oast::registry::OastRegistry::default();
    let mut server = sentinel::oast::server::OastServer::new(registry.clone());
    let addr = server
        .start("127.0.0.1:0")
        .await
        .map_err(|e| format!("could not bind the interaction server: {e}"))?;
    let base = format!("http://{addr}");
    *slot = Some(RunningOast { server, registry, base: base.clone(), port: addr.port() });
    Ok(OastStatus { running: true, base, port: addr.port() })
}

#[tauri::command]
async fn oast_stop(state: State<'_, OastState>) -> Result<OastStatus, String> {
    let mut slot = state.running.lock().await;
    if let Some(r) = slot.take() {
        r.server.stop();
    }
    Ok(OastStatus { running: false, base: String::new(), port: 0 })
}

#[tauri::command]
async fn oast_status(state: State<'_, OastState>) -> Result<OastStatus, String> {
    let slot = state.running.lock().await;
    Ok(match slot.as_ref() {
        Some(r) => OastStatus { running: true, base: r.base.clone(), port: r.port },
        None => OastStatus { running: false, base: String::new(), port: 0 },
    })
}

#[tauri::command]
async fn oast_mint(state: State<'_, OastState>) -> Result<OastProbe, String> {
    let slot = state.running.lock().await;
    let Some(r) = slot.as_ref() else {
        return Err("Start the Collaborator before minting a probe.".into());
    };
    let handle = r.registry.mint();
    Ok(OastProbe { token: handle.token, url: handle.url, host: handle.host })
}


#[tauri::command]
async fn oast_interactions(state: State<'_, OastState>) -> Result<Vec<OastInteractionView>, String> {
    let slot = state.running.lock().await;
    let Some(r) = slot.as_ref() else {
        return Ok(Vec::new());
    };
    Ok(r.registry
        .all()
        .into_iter()
        .map(|(token, i)| OastInteractionView {
            token,
            protocol: i.protocol,
            source: i.source,
            detail: i.detail,
            at: i.at,
        })
        .collect())
}


#[derive(serde::Serialize)]
struct PluginCapabilityView {
    id: String,
    label: String,
    privileged: bool,
}

#[derive(serde::Serialize)]
struct PluginView {
    id: String,
    name: String,
    version: String,
    author: String,
    description: String,
    supported_api_version: String,
    capabilities: Vec<PluginCapabilityView>,
    valid: bool,
    error: Option<String>,
}

#[derive(serde::Serialize)]
struct PluginsView {
    dir: String,
    api_version: String,
    plugins: Vec<PluginView>,
}

fn resolve_plugins_dir() -> PathBuf {
    for p in ["plugins", "../plugins", "../../plugins"] {
        let path = PathBuf::from(p);
        if path.exists() {
            return path;
        }
    }
    PathBuf::from("plugins")
}

#[tauri::command]
fn list_plugins() -> Result<PluginsView, String> {
    use sentinel::plugins::api::{PluginCapability, API_VERSION};
    let dir = resolve_plugins_dir();
    let mut manager = sentinel::plugins::manager::PluginManager::new();
    manager.discover(&dir).map_err(|e| e.to_string())?;

    let plugins = manager
        .validate_manifests()
        .into_iter()
        .map(|(m, err)| {
            let mut error = err;
            let capabilities: Vec<PluginCapabilityView> = m
                .capabilities
                .iter()
                .map(|raw| match PluginCapability::from_label(raw) {
                    Some(cap) => PluginCapabilityView {
                        id: raw.clone(),
                        label: cap.label().to_string(),
                        privileged: sentinel::plugins::sandbox::is_privileged(cap),
                    },
                    None => {
                        if error.is_none() {
                            error = Some(format!("Unknown capability '{raw}'"));
                        }
                        PluginCapabilityView { id: raw.clone(), label: raw.clone(), privileged: false }
                    }
                })
                .collect();
            PluginView {
                id: m.metadata.id.clone(),
                name: m.metadata.name.clone(),
                version: m.metadata.version.clone(),
                author: m.metadata.author.clone(),
                description: m.metadata.description.clone(),
                supported_api_version: m.metadata.supported_api_version.clone(),
                capabilities,
                valid: error.is_none(),
                error,
            }
        })
        .collect();

    Ok(PluginsView {
        dir: dir.canonicalize().unwrap_or(dir).display().to_string(),
        api_version: API_VERSION.to_string(),
        plugins,
    })
}

#[derive(serde::Serialize)]
struct OpenApiParameterView {
    name: String,
    location: String,
    required: bool,
    param_type: String,
}

#[derive(serde::Serialize)]
struct OpenApiEndpointView {
    method: String,
    path: String,
    summary: Option<String>,
    parameters: Vec<OpenApiParameterView>,
    request_body: Option<String>,
    responses: Vec<String>,
}

#[derive(serde::Serialize)]
struct OpenApiImportView {
    title: String,
    version: String,
    servers: Vec<String>,
    endpoints: Vec<OpenApiEndpointView>,
    urls: Vec<String>,
}

#[tauri::command]
fn import_openapi(content: String, base_url: String) -> Result<OpenApiImportView, String> {
    let mut engine = sentinel::openapi::engine::OpenApiEngine::new(&base_url);
    engine.import(&content, false).map_err(|e| e.to_string())?;

    let endpoints = engine
        .endpoints()
        .iter()
        .map(|e| OpenApiEndpointView {
            method: e.method.clone(),
            path: e.path.clone(),
            summary: e.summary.clone(),
            parameters: e
                .parameters
                .iter()
                .map(|p| OpenApiParameterView {
                    name: p.name.clone(),
                    location: p.location.clone(),
                    required: p.required,
                    param_type: p.param_type.clone(),
                })
                .collect(),
            request_body: e.request_body.as_ref().map(|b| b.content_type.clone()),
            responses: e
                .responses
                .iter()
                .map(|r| format!("{} {}", r.status_code, r.description))
                .collect(),
        })
        .collect();

    let mut urls: Vec<String> = Vec::new();
    for r in engine.generate_requests() {
        if !urls.contains(&r.url) {
            urls.push(r.url);
        }
    }

    let info = engine.spec().and_then(|s| s.info.as_ref());
    Ok(OpenApiImportView {
        title: info.and_then(|i| i.title.clone()).unwrap_or_default(),
        version: info.and_then(|i| i.version.clone()).unwrap_or_default(),
        servers: engine
            .spec()
            .and_then(|s| s.servers.as_ref())
            .map(|list| list.iter().filter_map(|s| s.url.clone()).collect())
            .unwrap_or_default(),
        endpoints,
        urls,
    })
}

#[derive(serde::Serialize)]
struct HarEntryView {
    method: String,
    url: String,
    status: u16,
    mime_type: String,
    size: u64,
    at: String,
}

#[derive(serde::Serialize)]
struct HarImportView {
    entries: Vec<HarEntryView>,
    urls: Vec<String>,
}


#[tauri::command]
fn import_har(db: State<Db>, content: String) -> Result<HarImportView, String> {
    let importer = sentinel::har::importer::HarImporter::new();
    let log = importer.import_str(&content).map_err(|e| e.to_string())?;
    let pairs = sentinel::har::importer::HarImporter::entries_to_requests(&log);

    let mut entries = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    for (i, raw) in log.entries.iter().enumerate() {
        let Some((req, resp)) = pairs.get(i) else { continue };
        let mut h = HistoryEntry::from_network_transaction(req, resp, "har", None);
        h.timestamp = chrono::DateTime::parse_from_rfc3339(&raw.started_date_time)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        h.duration_ms = raw.time.max(0.0) as u64;
        h.request_size = raw.request.body_size.max(0) as u64 + raw.request.headers_size.max(0) as u64;
        h.response_size = raw.response.body_size.max(0) as u64 + raw.response.headers_size.max(0) as u64;
        h.tags = "imported".into();
        db.0.lock().unwrap().insert_history(&h).map_err(|e| e.to_string())?;
        if !urls.contains(&raw.request.url) {
            urls.push(raw.request.url.clone());
        }
        entries.push(HarEntryView {
            method: raw.request.method.clone(),
            url: raw.request.url.clone(),
            status: raw.response.status,
            mime_type: raw.response.content.mime_type.clone(),
            size: raw.response.body_size.max(0) as u64,
            at: raw.started_date_time.clone(),
        });
    }

    Ok(HarImportView { entries, urls })
}

#[derive(serde::Serialize)]
struct DomInspectorView {
    url: String,
    chrome: String,
    dom: String,
    byte_count: usize,
    candidate_sinks: Vec<String>,
}


#[tauri::command]
async fn render_dom(db: State<'_, Db>, assessment_id: String, url: String) -> Result<DomInspectorView, String> {
    let target = {
        let repo = db.0.lock().unwrap();
        let aid = Uuid::parse_str(&assessment_id).map_err(|e| e.to_string())?;
        repo.list_assessments()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == aid)
            .map(|a| a.target)
            .ok_or_else(|| "Project not found.".to_string())?
    };
    if !sentinel::scope::project::url_in_scope(&url, &target) {
        return Err("That URL is outside this project's scope.".into());
    }
    let chrome = sentinel::crawler::browser::find_chrome()
        .ok_or_else(|| "No Chrome/Chromium was found. Install one or set SENTINEL_CHROME to its path.".to_string())?;
    let dom = sentinel::crawler::browser::render_dom(&chrome, &url, std::time::Duration::from_secs(15))
        .await
        .ok_or_else(|| "Chrome could not render that page (or it timed out).".to_string())?;
    let low = dom.to_ascii_lowercase();
    let sinks = ["innerhtml", "document.write", "eval(", "settimeout", "setinterval", "outerhtml", "insertadjacenthtml"]
        .iter()
        .filter(|s| low.contains(**s))
        .map(|s| s.to_string())
        .collect();
    Ok(DomInspectorView {
        url,
        chrome,
        byte_count: dom.len(),
        candidate_sinks: sinks,
        dom,
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AwsCredentialsInput {
    access_key: String,
    secret_key: String,
    #[serde(default)]
    session_token: Option<String>,
}

#[derive(serde::Serialize)]
struct AwsSignView {
    raw_request: String,
    authorization: String,
    amz_date: String,
    signed_headers: Vec<String>,
}


#[tauri::command]
fn sign_aws_request(
    raw_request: String,
    scheme: Option<String>,
    region: String,
    service: String,
    credentials: AwsCredentialsInput,
) -> Result<AwsSignView, String> {
    if region.trim().is_empty() || service.trim().is_empty() {
        return Err("Region and service are required (for example us-east-1 and execute-api).".into());
    }
    if credentials.access_key.trim().is_empty() || credentials.secret_key.is_empty() {
        return Err("Access key and secret key are required.".into());
    }
    let request =
        sentinel::repeater::parser::parse_raw_request_with_scheme(&raw_request, scheme.as_deref())?;
    let body: Vec<u8> = match &request.body {
        sentinel::network::models::HttpBody::Text(text) => text.as_bytes().to_vec(),
        sentinel::network::models::HttpBody::Json(value) => serde_json::to_vec(value).unwrap_or_default(),
        _ => Vec::new(),
    };
    let amz_date = sentinel::aws::sigv4::amz_date_now();
    let creds = sentinel::aws::sigv4::Credentials {
        access_key: credentials.access_key.trim().to_string(),
        secret_key: credentials.secret_key,
        session_token: credentials.session_token.filter(|t| !t.trim().is_empty()),
    };
    let headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    let signed = sentinel::aws::sigv4::sign_headers(
        &request.method,
        &request.url,
        headers,
        &body,
        &creds,
        region.trim(),
        service.trim(),
        &amz_date,
    )?;



    let first = raw_request.lines().next().unwrap_or("GET / HTTP/1.1");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let mut target = parts.next().unwrap_or("/").to_string();
    if let Some(rest) = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
    {
        let path = rest
            .split_once('/')
            .map(|(_, path)| format!("/{path}"))
            .unwrap_or_else(|| "/".to_string());
        target = path;
    }
    let mut out = format!("{method} {target} HTTP/1.1\r\n");
    for (name, value) in &signed {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    if let sentinel::network::models::HttpBody::Text(text) = &request.body {
        out.push_str(text);
    }

    let authorization = signed
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let signed_headers = authorization
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .map(|list| list.split(';').map(|s| s.to_string()).collect())
        .unwrap_or_default();
    Ok(AwsSignView { raw_request: out, authorization, amz_date, signed_headers })
}

mod execution;
mod offensive;
mod scan;
mod tools;
fn main() {
    let repo = Arc::new(Mutex::new(
        Repository::open(&resolve_db_path()).expect("failed to open sentinel.db"),
    ));

    tauri::Builder::default()
        .manage(Db(repo.clone()))
        .manage(scan::ScanControl::default())
        .manage(tools::IntruderControl::default())
        .manage(OastState::default())
        .setup(move |app| {
            let state = ProxyState {
                event_bus: Mutex::new(EventBus::new(1024)),
                shutdown: Mutex::new(None),
                settings: Mutex::new(ProxySettings::default()),
                listening: Mutex::new(false),
                db: repo.clone(),
                gate: Arc::new(sentinel::proxy::intercept_gate::InterceptGate::default()),
                match_replace: sentinel::proxy::match_replace::MatchReplaceRules::default(),
            };

            {
                let mut held_rx = state.gate.subscribe();
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        match held_rx.recv().await {
                            Ok(h) => {
                                let _ = handle.emit("intercept-held", &h);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => break,
                        }
                    }
                });
            }

            let settings = state.settings.lock().unwrap().clone();
            match start_proxy(&state, &settings) {
                Ok(()) => *state.listening.lock().unwrap() = true,
                Err(e) => eprintln!("[proxy] FAILED: {e}"),
            }
            eprintln!("[app] setup continuing");

            app.manage(state);
            app.manage(LivePassive::default());
            app.manage(WsSessions::default());
            app.manage(crate::execution::TaskRegistry::default());


            let db = repo.clone();
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let mut rx = handle
                        .state::<ProxyState>()
                        .event_bus
                        .lock()
                        .unwrap()
                        .subscribe();
                    loop {
                        match rx.recv().await {
                            Ok(ev) => {
                                if let Some(entry) = event_to_history(&ev) {
                                    if let Err(e) = db.lock().unwrap().insert_history(&entry) {
                                        eprintln!("history insert failed: {e}");
                                    }
                                    let _ = handle.emit("traffic-captured", &entry);
                                }


                                live_passive(&handle, &db, &ev);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                eprintln!("proxy event bus lagged, dropped {n}");
                            }
                            Err(_) => break,
                        }
                    }

                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_assessments,
            create_assessment,
            list_findings,
            correlate_findings,
            delete_assessment,
            update_finding_status,
            list_traffic,
            proxy_status,
            set_proxy_mode,
            set_upstream_proxy,
            ca_info,
            repeater_send,
            scan::start_scan,
            scan::cancel_scan,
            scan::list_attack_links,
            scan::crawl_site,
            offensive::validate_idor,
            offensive::validate_jwt,
            offensive::validate_graphql,
            tools::compare_messages,
            tools::sequencer_analyze,
            tools::intruder_run,
            tools::intruder_cancel,
            intercept_set,
            intercept_queue,
            intercept_decide,
            match_replace_get,
            match_replace_set,
            list_organizer,
            add_finding_tag,
            remove_finding_tag,
            set_finding_note,
            oast_start,
            oast_stop,
            oast_status,
            oast_mint,
            oast_interactions,
            list_plugins,
            import_openapi,
            import_har,
            sign_aws_request,
            graphql_check,
            graphql_send,
            graphql_introspect,
            code_review,
            task_state,
            ws_connect,
            ws_frames,
            ws_send,
            ws_status,
            ws_close,
            render_dom
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
