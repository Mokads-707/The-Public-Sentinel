use std::collections::HashSet;

use crate::plugins::api::PluginCapability;

pub const PRIVILEGED: &[PluginCapability] = &[
    PluginCapability::OAuthSessionAccess,
    PluginCapability::OAuthTokenInspection,
    PluginCapability::JwtManipulation,
    PluginCapability::WebSocketFrameInjection,
    PluginCapability::WebSocketConversationReplay,
    PluginCapability::GrpcServiceEnumeration,
];

pub fn is_privileged(cap: PluginCapability) -> bool {
    PRIVILEGED.contains(&cap)
}

pub fn contained(
    declared: &[PluginCapability],
    exercised: &[PluginCapability],
) -> Vec<PluginCapability> {
    let declared: HashSet<_> = declared.iter().copied().collect();
    exercised
        .iter()
        .copied()
        .filter(|c| !declared.contains(c))
        .collect()
}

#[derive(Debug, Clone)]
pub struct CapabilityGuard {
    granted: HashSet<PluginCapability>,

    allow_privileged: bool,
}

impl CapabilityGuard {
    pub fn new(declared: &[PluginCapability], allow_privileged: bool) -> Self {
        Self {
            granted: declared.iter().copied().collect(),
            allow_privileged,
        }
    }

    pub fn is_granted(&self, cap: PluginCapability) -> bool {
        if !self.granted.contains(&cap) {
            return false;
        }
        if is_privileged(cap) && !self.allow_privileged {
            return false;
        }
        true
    }

    pub fn require(&self, cap: PluginCapability) -> Result<(), String> {
        if !self.granted.contains(&cap) {
            return Err(format!(
                "plugin did not declare the '{}' capability",
                cap.label()
            ));
        }
        if is_privileged(cap) && !self.allow_privileged {
            return Err(format!(
                "the '{}' capability is privileged and this plugin was not approved for it",
                cap.label()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PluginCapability as C;

    #[test]
    fn a_declared_ordinary_capability_is_allowed() {
        let g = CapabilityGuard::new(&[C::Importer], false);
        assert!(g.require(C::Importer).is_ok());
    }

    #[test]
    fn an_undeclared_capability_is_denied() {
        let g = CapabilityGuard::new(&[C::Importer], true);
        assert!(g.require(C::Exporter).is_err());
        assert!(!g.is_granted(C::Exporter));
    }

    #[test]
    fn a_privileged_capability_needs_approval_even_if_declared() {
        let declared = [C::OAuthSessionAccess];
        let unapproved = CapabilityGuard::new(&declared, false);
        assert!(unapproved.require(C::OAuthSessionAccess).is_err());
        let approved = CapabilityGuard::new(&declared, true);
        assert!(approved.require(C::OAuthSessionAccess).is_ok());
    }

    #[test]
    fn containment_flags_undeclared_use() {
        let declared = [C::Importer, C::Exporter];
        let exercised = [C::Importer, C::JwtManipulation];
        let leaked = contained(&declared, &exercised);
        assert_eq!(leaked, vec![C::JwtManipulation]);
    }

    #[test]
    fn a_fully_declared_plugin_is_contained() {
        let declared = [C::Importer, C::Exporter];
        assert!(contained(&declared, &[C::Importer]).is_empty());
    }
}
