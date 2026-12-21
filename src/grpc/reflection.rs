use serde::{Deserialize, Serialize};

use super::models::{GrpcMethod, GrpcService, ProtobufValue};

const REFLECTION_SERVICE: &str = "grpc.reflection.v1alpha.ServerReflection";
const LIST_SERVICES_METHOD: &str = "ServerReflectionInfo";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReflectionRequest {
    file_containing_symbol: Option<String>,
    file_by_filename: Option<String>,
    list_services: Option<String>,
    file_containing_extension: Option<ReflectionExtensionRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReflectionExtensionRequest {
    containing_type: String,
    extension_number: i32,
}

pub fn build_list_services_request() -> Vec<u8> {
    encode_protobuf_list_services()
}

pub fn parse_list_services_response(data: &[u8]) -> Vec<GrpcService> {
    let mut services = Vec::new();

    let fields = super::parser::parse_protobuf_wire(data);
    for field in fields {
        if field.field_number == 1 {
            if let ProtobufValue::LengthDelimited(ref name_data) = field.value {
                if let Some(name) = extract_string_field(name_data, 1) {
                    let service = GrpcService {
                        name: name.clone(),
                        package: None,
                        methods: Vec::new(),
                        source: "reflection".to_string(),
                    };
                    services.push(service);
                }
            }
        }
    }

    services
}

fn extract_string_field(data: &[u8], field_num: u32) -> Option<String> {
    let fields = super::parser::parse_protobuf_wire(data);
    for field in fields {
        if field.field_number == field_num {
            if let ProtobufValue::LengthDelimited(bytes) = field.value {
                return String::from_utf8(bytes).ok();
            }
        }
    }
    None
}

fn encode_protobuf_list_services() -> Vec<u8> {
    let mut buf = Vec::new();

    let tag: u8 = (3 << 3) | 2;
    buf.push(tag);
    buf.push(0);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_list_services_request() {
        let req = build_list_services_request();

        assert_eq!(req, vec![0x1a, 0x00]);
    }

    #[test]
    fn test_parse_list_services_empty() {
        let services = parse_list_services_response(&[]);
        assert!(services.is_empty());
    }
}
