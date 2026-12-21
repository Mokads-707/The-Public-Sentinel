use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::plugins::api::{PluginCapability, PluginMetadata, API_VERSION};
use crate::plugins::sandbox::{contained, CapabilityGuard};

#[derive(Debug, Clone, Deserialize)]
pub struct Announcement {
    pub api_version: String,
    pub metadata: PluginMetadata,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Serialize)]
struct RpcRequest<'a> {
    id: u64,
    method: &'a str,
    params: serde_json::Value,
}

#[derive(Deserialize)]
struct RpcResponse {
    id: u64,
    #[serde(default)]
    result: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

pub struct ProcessPlugin {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    guard: CapabilityGuard,
    metadata: PluginMetadata,
    capabilities: Vec<PluginCapability>,
    next_id: u64,
}

impl ProcessPlugin {
    pub fn spawn(command: &str, args: &[&str], allow_privileged: bool) -> Result<Self, String> {
        let mut child = Command::new(command)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not start plugin process: {e}"))?;

        let stdin = child.stdin.take().ok_or("no stdin on plugin process")?;
        let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout on plugin process")?);

        let mut line = String::new();
        stdout
            .read_line(&mut line)
            .map_err(|e| format!("plugin sent no announcement: {e}"))?;
        let ann: Announcement = serde_json::from_str(line.trim())
            .map_err(|e| format!("plugin announcement was not valid: {e}"))?;

        if ann.api_version != API_VERSION {
            let _ = child.kill();
            return Err(format!(
                "plugin targets API {}, core is {API_VERSION}",
                ann.api_version
            ));
        }

        let declared: Vec<PluginCapability> = ann
            .capabilities
            .iter()
            .filter_map(|s| PluginCapability::from_label(s))
            .collect();

        let guard = CapabilityGuard::new(&declared, allow_privileged);

        for cap in &declared {
            if crate::plugins::sandbox::is_privileged(*cap) && !allow_privileged {
                let _ = child.kill();
                return Err(format!(
                    "plugin '{}' requests the privileged capability '{}' but was not approved for it",
                    ann.metadata.name,
                    cap.label()
                ));
            }
        }

        Ok(Self {
            child,
            stdin,
            stdout,
            guard,
            metadata: ann.metadata,
            capabilities: declared,
            next_id: 1,
        })
    }

    pub fn metadata(&self) -> &PluginMetadata {
        &self.metadata
    }

    pub fn capabilities(&self) -> &[PluginCapability] {
        &self.capabilities
    }

    pub fn check_contained(&self, manifest_declared: &[PluginCapability]) -> Vec<PluginCapability> {
        contained(manifest_declared, &self.capabilities)
    }

    pub fn request(
        &mut self,
        cap: PluginCapability,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.guard.require(cap)?;
        let id = self.next_id;
        self.next_id += 1;
        let req = RpcRequest { id, method, params };
        let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("could not send to plugin: {e}"))?;
        self.stdin.flush().map_err(|e| e.to_string())?;

        let mut resp_line = String::new();
        self.stdout
            .read_line(&mut resp_line)
            .map_err(|e| format!("no reply from plugin: {e}"))?;
        let resp: RpcResponse = serde_json::from_str(resp_line.trim())
            .map_err(|e| format!("bad reply from plugin: {e}"))?;
        if resp.id != id {
            return Err("plugin reply id did not match the request".into());
        }
        if let Some(err) = resp.error {
            return Err(format!("plugin error: {err}"));
        }
        Ok(resp.result)
    }

    pub fn shutdown(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn which_python() -> Option<String> {
        for c in ["python3", "python"] {
            if let Ok(path) = std::env::var("PATH") {
                if path
                    .split(':')
                    .any(|d| std::path::Path::new(d).join(c).exists())
                {
                    return Some(c.to_string());
                }
            }
        }
        None
    }

    fn write_plugin(caps: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sentinel-plugin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("plugin.py");
        let src = format!(
            r#"import sys, json
print(json.dumps({{
  "api_version": "1.0",
  "metadata": {{"id":"demo","name":"Demo","version":"0.1","author":"t","description":"d","supported_api_version":"1.0"}},
  "capabilities": {caps}
}}), flush=True)
for line in sys.stdin:
    try:
        req = json.loads(line)
    except Exception:
        continue
    print(json.dumps({{"id": req["id"], "result": {{"echo": req.get("params")}}}}), flush=True)
"#
        );
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(src.as_bytes()).unwrap();
        p
    }

    #[test]
    fn handshake_reads_metadata_and_round_trips_a_request() {
        let Some(py) = which_python() else { return };
        let plugin = write_plugin(r#"["Importer"]"#);
        let mut p = ProcessPlugin::spawn(&py, &[plugin.to_str().unwrap()], false).unwrap();
        assert_eq!(p.metadata().id, "demo");
        assert_eq!(p.capabilities(), &[PluginCapability::Importer]);
        let out = p
            .request(PluginCapability::Importer, "do", serde_json::json!({"x":1}))
            .unwrap();
        assert_eq!(out["echo"]["x"], 1);
        p.shutdown();
        let _ = std::fs::remove_dir_all(plugin.parent().unwrap());
    }

    #[test]
    fn an_undeclared_capability_is_denied_before_sending() {
        let Some(py) = which_python() else { return };
        let plugin = write_plugin(r#"["Importer"]"#);
        let mut p = ProcessPlugin::spawn(&py, &[plugin.to_str().unwrap()], false).unwrap();

        assert!(p
            .request(PluginCapability::Exporter, "do", serde_json::json!({}))
            .is_err());
        p.shutdown();
        let _ = std::fs::remove_dir_all(plugin.parent().unwrap());
    }

    #[test]
    fn a_privileged_capability_without_approval_is_rejected_at_spawn() {
        let Some(py) = which_python() else { return };
        let plugin = write_plugin(r#"["OAuthSessionAccess"]"#);
        let err = ProcessPlugin::spawn(&py, &[plugin.to_str().unwrap()], false);
        assert!(
            err.is_err(),
            "a privileged, unapproved plugin must be refused"
        );
        let _ = std::fs::remove_dir_all(plugin.parent().unwrap());
    }

    #[test]
    fn a_missing_binary_is_handled() {
        assert!(ProcessPlugin::spawn("/nonexistent/sentinel-plugin-xyz", &[], false).is_err());
    }
}
