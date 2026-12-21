//! End-to-end run of the offensive engine against a live OWASP Juice Shop.
//!
//! Ignored by default so the normal suite never needs a network target. Run it
//! against a local instance with:
//!
//! ```text
//! SENTINEL_JUICE_SHOP=http://127.0.0.1:3000 cargo test --test juice_shop_e2e -- --ignored --nocapture
//! ```
//!
//! It exercises three real capabilities and asserts only on observed behaviour:
//!   1. the attack surface graph over live Juice Shop responses,
//!   2. hypothesis generation from that graph,
//!   3. the autonomous IDOR loop against `/rest/basket/{id}` with two real
//!      accounts, which Juice Shop is intentionally vulnerable to.

use sentinel::intelligence::profiler::{self, Observation};
use sentinel::network::client::HttpClient;
use sentinel::network::config::HttpClientConfig;
use sentinel::network::models::HttpBody;
use sentinel::network::request_builder::RequestBuilder;
use sentinel::offensive::hypothesis::{self, HypothesisKind};
use sentinel::offensive::idor::{self, IdorPlan};
use sentinel::offensive::safety::SafetyPolicy;
use sentinel::offensive::surface;

fn base() -> String {
    std::env::var("SENTINEL_JUICE_SHOP").unwrap_or_else(|_| "http://127.0.0.1:3000".into())
}

fn body_text(body: &HttpBody) -> String {
    match body {
        HttpBody::Text(s) => s.clone(),
        HttpBody::Bytes(v) => String::from_utf8_lossy(v).to_string(),
        HttpBody::Json(v) => v.to_string(),
        HttpBody::Empty => String::new(),
    }
}

async fn login(client: &HttpClient, email: &str, password: &str) -> String {
    let req = RequestBuilder::post(&format!("{}/rest/user/login", base()))
        .json_body(&serde_json::json!({ "email": email, "password": password }))
        .expect("json body")
        .build();
    let resp = client.execute(req).await.expect("login request");
    assert_eq!(resp.status_code, 200, "login for {email} must succeed");
    let text = body_text(&resp.body);
    let v: serde_json::Value = serde_json::from_str(&text).expect("login json");
    v["authentication"]["token"]
        .as_str()
        .expect("token in login response")
        .to_string()
}

async fn observe(client: &HttpClient, path: &str) -> Observation {
    let url = format!("{}{}", base(), path);
    let resp = client
        .execute(RequestBuilder::get(&url).build())
        .await
        .expect("observation request");
    Observation {
        url,
        status: resp.status_code,
        headers: resp
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        body: body_text(&resp.body),
    }
}

#[tokio::test]
#[ignore = "requires a live OWASP Juice Shop; set SENTINEL_JUICE_SHOP"]
async fn engine_runs_against_juice_shop() {
    let client = HttpClient::new(HttpClientConfig::default()).expect("client");

    // 1. Attack surface from live responses.
    let paths = [
        "/rest/products/search?q=apple",
        "/api/Products?id=1",
        "/rest/basket/1",
        "/api/Users/1",
        "/rest/user/whoami",
        "/graphql",
    ];
    let mut observations = Vec::new();
    for p in paths {
        observations.push(observe(&client, p).await);
    }
    let profile = profiler::profile(&observations);
    let graph = surface::build(&profile, &observations);
    println!("surface nodes: {}", graph.nodes.len());
    for n in &graph.nodes {
        println!(
            "  {} status={} auth={} jwt={} graphql={} params={}",
            n.id,
            n.response_status,
            n.requires_auth,
            n.jwt_observed,
            n.graphql,
            n.parameters.len()
        );
    }
    assert!(!graph.nodes.is_empty(), "graph must contain observed nodes");

    // 2. Hypotheses from that graph.
    let hypotheses = hypothesis::generate(&graph, &SafetyPolicy::default());
    println!("hypotheses: {}", hypotheses.len());
    for h in &hypotheses {
        println!(
            "  [{}] {} {} -> {} ({})",
            h.priority,
            h.kind.label(),
            h.endpoint,
            h.proposed_operation,
            h.safety.class.label()
        );
    }
    assert!(
        hypotheses.iter().all(|h| h.safety.allowed),
        "every generated hypothesis must be Class A"
    );
    assert!(
        hypotheses
            .iter()
            .any(|h| h.kind == HypothesisKind::CrossSiteScripting),
        "the string search parameter should raise a cross-site scripting hypothesis"
    );
    assert!(
        hypotheses
            .iter()
            .any(|h| h.kind == HypothesisKind::SqlInjection),
        "the numeric search parameter should raise a SQL injection hypothesis"
    );
    assert!(
        hypotheses
            .iter()
            .any(|h| h.kind == HypothesisKind::GraphqlAuthorization),
        "the GraphQL endpoint should raise an authorization hypothesis"
    );

    // 3. Autonomous IDOR validation with two real accounts.
    let admin = login(&client, "admin@juice-sh.op", "admin123").await;
    let jim = login(&client, "jim@juice-sh.op", "ncc-1701").await;
    println!("logged in as admin and jim");

    let plan = IdorPlan {
        hypothesis_id: "juice-shop-basket-idor".into(),
        url: format!("{}/rest/basket/1", base()),
        method: "GET".into(),
        owner_headers: vec![("Authorization".into(), format!("Bearer {admin}"))],
        other_headers: vec![("Authorization".into(), format!("Bearer {jim}"))],
    };
    let scope = base();
    let outcome = idor::run(
        &client,
        &SafetyPolicy::default(),
        |u| u.starts_with(&scope),
        &plan,
    )
    .await;

    println!(
        "idor executed={} requests={}",
        outcome.executed, outcome.requests_sent
    );
    println!("  baseline={:?}", outcome.baseline);
    println!("  other={:?}", outcome.other);
    println!("  confidence={}", outcome.confidence.label());
    for n in &outcome.notes {
        println!("  note: {n}");
    }

    assert!(outcome.executed, "the loop must have run");
    assert_eq!(
        outcome.requests_sent, 3,
        "baseline + second account + reproduction"
    );
    assert!(
        outcome.confidence.is_confirmed(),
        "Juice Shop basket IDOR must be confirmed; got {}",
        outcome.confidence.label()
    );
}

#[tokio::test]
#[ignore = "requires a live OWASP Juice Shop; set SENTINEL_JUICE_SHOP"]
async fn idor_loop_refuses_out_of_scope_target() {
    let client = HttpClient::new(HttpClientConfig::default()).expect("client");
    let plan = IdorPlan {
        hypothesis_id: "scope-check".into(),
        url: "http://127.0.0.1:3000/rest/basket/1".into(),
        method: "GET".into(),
        owner_headers: vec![],
        other_headers: vec![],
    };
    let outcome = idor::run(&client, &SafetyPolicy::default(), |_| false, &plan).await;
    assert!(!outcome.executed);
    assert_eq!(outcome.requests_sent, 0);
}
