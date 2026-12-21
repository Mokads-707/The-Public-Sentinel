pub mod classify;
pub mod edge;
pub mod sigv4;

pub use classify::{classify, AwsHost, AwsService, BucketStyle};
pub use edge::{fingerprint, EdgeFingerprint};
pub use sigv4::Credentials;
