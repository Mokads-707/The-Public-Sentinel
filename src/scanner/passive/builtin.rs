use std::sync::Arc;

use crate::scanner::passive::rule::ScanRule;
use crate::scanner::rules::passive::aws::{AwsEdgeFingerprint, S3BucketReference};
use crate::scanner::rules::passive::content::{
    CacheableSensitive, CsrfTokenMissing, DangerousJsSink, DirectoryListing, FileUploadSurface,
    MissingContentType, MixedContent, PanDisclosure, PrivateIpDisclosure, SensitiveComment,
    ServerErrorLeak, WeakCsp,
};
use crate::scanner::rules::passive::cookies::CookieFlags;
use crate::scanner::rules::passive::grpc::GrpcAnalysisRule;
use crate::scanner::rules::passive::jwt::JwtAnalysisRule;
use crate::scanner::rules::passive::oauth::OAuthAnalysisRule;
use crate::scanner::rules::passive::security_headers::{
    coep::MissingCoep, coop::MissingCoop, corp::MissingCorp, csp::MissingCsp, hsts::MissingHsts,
    permissions::MissingPermissionsPolicy, referrer::MissingReferrerPolicy, xcto::MissingXcto,
    xfo::MissingXfo,
};
use crate::scanner::rules::passive::websocket::WebSocketAnalysisRule;

pub fn builtin_rules() -> Vec<Arc<dyn ScanRule>> {
    vec![
        Arc::new(CookieFlags),
        Arc::new(MissingCsp),
        Arc::new(MissingHsts),
        Arc::new(MissingXfo),
        Arc::new(MissingXcto),
        Arc::new(MissingReferrerPolicy),
        Arc::new(MissingPermissionsPolicy),
        Arc::new(MissingCoop),
        Arc::new(MissingCoep),
        Arc::new(MissingCorp),
        Arc::new(PrivateIpDisclosure),
        Arc::new(MixedContent),
        Arc::new(DirectoryListing),
        Arc::new(WeakCsp),
        Arc::new(CacheableSensitive),
        Arc::new(PanDisclosure),
        Arc::new(SensitiveComment),
        Arc::new(ServerErrorLeak),
        Arc::new(MissingContentType),
        Arc::new(CsrfTokenMissing),
        Arc::new(FileUploadSurface),
        Arc::new(DangerousJsSink),
        Arc::new(AwsEdgeFingerprint),
        Arc::new(S3BucketReference),
        Arc::new(JwtAnalysisRule),
        Arc::new(OAuthAnalysisRule),
        Arc::new(GrpcAnalysisRule),
        Arc::new(WebSocketAnalysisRule),
    ]
}

pub fn analyze(
    request: &crate::network::models::HttpRequest,
    response: &crate::network::models::HttpResponse,
) -> Vec<crate::scanner::passive::models::ScanResult> {
    let tx = uuid::Uuid::new_v4();
    builtin_rules()
        .iter()
        .filter(|r| r.applies_to(request, response))
        .flat_map(|r| r.analyze(tx, request, response))
        .collect()
}
