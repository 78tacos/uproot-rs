//! Windows Firewall rules: reading them to find a program's, removing them by name, and adding
//! them back from a backup.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION, NET_FW_RULE_DIRECTION, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface};
use winreg::enums::RegType;

use crate::cancel::Cancel;
use crate::com;
use crate::registry_location::RegistryLocation;
use crate::text::fold;

/// One Windows Firewall rule, with everything needed to put it back. Programs add these the first
/// time they listen on the network, and uninstallers almost never remove them.
///
/// Serialised as the C# version wrote it into a backup: camelCase, nulls included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallRuleInfo {
    pub name: String,
    pub description: Option<String>,
    pub application_name: Option<String>,
    pub service_name: Option<String>,
    pub protocol: i32,
    pub local_ports: Option<String>,
    pub remote_ports: Option<String>,
    pub local_addresses: Option<String>,
    pub remote_addresses: Option<String>,
    pub icmp_types_and_codes: Option<String>,
    /// 1 inbound, 2 outbound.
    pub direction: i32,
    /// 0 block, 1 allow.
    pub action: i32,
    pub enabled: bool,
    pub grouping: Option<String>,
    pub profiles: i32,
    pub edge_traversal: bool,
    pub interface_types: Option<String>,
}

impl Default for FirewallRuleInfo {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: None,
            application_name: None,
            service_name: None,
            protocol: 256,
            local_ports: None,
            remote_ports: None,
            local_addresses: None,
            remote_addresses: None,
            icmp_types_and_codes: None,
            direction: 1,
            action: 1,
            enabled: true,
            grouping: None,
            profiles: 0x7FFF_FFFF,
            edge_traversal: false,
            interface_types: None,
        }
    }
}

/// The firewall as the scanner and remover see it, so tests can stand in for it.
pub trait Firewall: Send + Sync {
    /// Every rule, with everything needed to recreate it. An error when the rules cannot all be
    /// read: a rule that was not read is a rule that was not judged, and removal by name would
    /// take it too.
    fn read_all(&self, cancel: &Cancel) -> Result<Vec<FirewallRuleInfo>, String>;

    /// Every rule's name, program and group: enough to scan with, and much quicker to read.
    fn read_summaries(&self, cancel: &Cancel) -> Vec<FirewallRuleInfo> {
        self.read_all(cancel).unwrap_or_default()
    }

    /// Removes every rule with this name. True when none is left.
    fn remove_all(&self, name: &str) -> Result<bool, String>;

    fn add(&self, rule: &FirewallRuleInfo) -> Result<(), String>;
}

/// Windows Firewall through its COM interface. Reading works from a standard account; changing
/// rules needs administrator rights.
pub struct WindowsFirewall;

impl WindowsFirewall {
    pub fn instance() -> &'static WindowsFirewall {
        static INSTANCE: WindowsFirewall = WindowsFirewall;
        &INSTANCE
    }
}

const PROTOCOL_TCP: i32 = 6;
const PROTOCOL_UDP: i32 = 17;
const PROTOCOL_ICMP4: i32 = 1;
const PROTOCOL_ICMP6: i32 = 58;

/// Where the firewall keeps its local rules, one value per rule, readable without administrator rights.
const RULES_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

/// A stored rule, "v2.33|Action=Allow|Dir=In|App=C:\…\x.exe|Name=X|EmbedCtxt=Y|", as fields keyed
/// case-insensitively (by their folded name). Where a field repeats, as ports can, the first is kept.
pub fn parse_stored_rule(data: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();

    for part in data.split('|').skip(1) {
        let Some(equals) = part.find('=') else { continue };
        if equals == 0 {
            continue;
        }
        fields.entry(fold(&part[..equals])).or_insert_with(|| part[equals + 1..].to_string());
    }

    fields
}

/// A field of a parsed stored rule by its name, ignoring case.
pub fn stored_field<'a>(fields: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    fields.get(&fold(name)).map(String::as_str)
}

fn policy() -> Result<INetFwPolicy2, String> {
    unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| format!("Windows Firewall is unavailable: {}", e.message()))
}

fn text(value: windows::core::Result<BSTR>) -> Option<String> {
    value.ok().map(|b| b.to_string())
}

fn bstr_opt(value: &Option<String>) -> Option<BSTR> {
    value.as_deref().map(BSTR::from)
}

/// Every rule through COM, the slow way, as full rules or as summaries.
fn read_com(cancel: &Cancel, details: bool, fail_closed: bool) -> Result<Vec<FirewallRuleInfo>, String> {
    let _com = com::initialize();
    let mut rules = Vec::new();

    let result: Result<(), String> = (|| {
        let rules_collection: INetFwRules = unsafe { policy()?.Rules() }.map_err(|e| e.message())?;
        let unknown = unsafe { rules_collection._NewEnum() }.map_err(|e| e.message())?;
        let enumerator: IEnumVARIANT = unknown.cast().map_err(|e| e.message())?;

        loop {
            if cancel.is_cancelled() {
                return Err("stopped".into());
            }

            let mut items = [VARIANT::default()];
            let mut fetched = 0u32;
            let hr = unsafe { enumerator.Next(&mut items, &mut fetched) };
            if hr.is_err() || fetched == 0 {
                break;
            }

            // A rule whose name cannot be read cannot be removed by name either, so skipping it
            // hides nothing removal could reach.
            let Ok(dispatch) = IDispatch::try_from(&items[0]) else { continue };
            let Ok(rule) = dispatch.cast::<INetFwRule>() else { continue };
            if let Some(info) = if details { read_rule(&rule) } else { summarize(&rule) } {
                rules.push(info);
            }
        }

        Ok(())
    })();

    match result {
        Err(message) if fail_closed => Err(format!("Windows Firewall's rules could not all be read: {message}")),
        _ => Ok(rules),
    }
}

fn summarize(rule: &INetFwRule) -> Option<FirewallRuleInfo> {
    unsafe {
        let name = rule.Name().ok()?.to_string();
        Some(FirewallRuleInfo {
            name,
            application_name: text(rule.ApplicationName()),
            grouping: text(rule.Grouping()),
            ..Default::default()
        })
    }
}

fn read_rule(rule: &INetFwRule) -> Option<FirewallRuleInfo> {
    unsafe {
        let name = rule.Name().ok()?.to_string();
        Some(FirewallRuleInfo {
            name,
            description: text(rule.Description()),
            application_name: text(rule.ApplicationName()),
            service_name: text(rule.ServiceName()),
            protocol: rule.Protocol().unwrap_or(256),
            local_ports: text(rule.LocalPorts()),
            remote_ports: text(rule.RemotePorts()),
            local_addresses: text(rule.LocalAddresses()),
            remote_addresses: text(rule.RemoteAddresses()),
            icmp_types_and_codes: text(rule.IcmpTypesAndCodes()),
            direction: rule.Direction().map(|d| d.0).unwrap_or(1),
            action: rule.Action().map(|a| a.0).unwrap_or(1),
            enabled: rule.Enabled().map(|e| e.as_bool()).unwrap_or(false),
            grouping: text(rule.Grouping()),
            profiles: rule.Profiles().unwrap_or(0x7FFF_FFFF),
            edge_traversal: rule.EdgeTraversal().map(|e| e.as_bool()).unwrap_or(false),
            interface_types: text(rule.InterfaceTypes()),
        })
    }
}

fn exists(rules: &INetFwRules, name: &BSTR) -> bool {
    unsafe { rules.Item(name).is_ok() }
}

impl Firewall for WindowsFirewall {
    fn read_all(&self, cancel: &Cancel) -> Result<Vec<FirewallRuleInfo>, String> {
        read_com(cancel, true, true)
    }

    /// Read from the firewall's own registry store, which takes milliseconds where walking the
    /// rules through COM takes a second. Removal still goes through COM, and reads each rule afresh
    /// there before judging it.
    fn read_summaries(&self, cancel: &Cancel) -> Vec<FirewallRuleInfo> {
        let Some(key) = RegistryLocation::machine(RULES_KEY).open() else {
            return read_com(cancel, false, false).unwrap_or_default();
        };

        let mut rules = Vec::new();
        for (_, value) in key.enum_values().filter_map(Result::ok) {
            if cancel.is_cancelled() {
                break;
            }
            if value.vtype != RegType::REG_SZ {
                continue;
            }
            let data = crate::reg_value::string(&value.bytes);
            let fields = parse_stored_rule(&data);
            let Some(name) = stored_field(&fields, "Name").filter(|n| !n.is_empty()) else { continue };

            rules.push(FirewallRuleInfo {
                name: name.to_string(),
                application_name: stored_field(&fields, "App").map(str::to_string),
                grouping: stored_field(&fields, "EmbedCtxt").map(str::to_string),
                ..Default::default()
            });
        }

        rules
    }

    /// Removes by name until none is left. The COM interface takes a name, not a rule, and may
    /// remove only the first match each time; the scan has already judged every rule of that name.
    fn remove_all(&self, name: &str) -> Result<bool, String> {
        let _com = com::initialize();
        let rules = unsafe { policy()?.Rules() }.map_err(|e| e.message())?;
        let name = BSTR::from(name);

        for _ in 0..100 {
            if !exists(&rules, &name) {
                return Ok(true);
            }
            unsafe { rules.Remove(&name) }.map_err(|e| e.message())?;
        }

        Ok(!exists(&rules, &name))
    }

    fn add(&self, info: &FirewallRuleInfo) -> Result<(), String> {
        let _com = com::initialize();
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("Windows Firewall is unavailable: {}", e.message()))?;

        let set = |result: windows::core::Result<()>| result.map_err(|e| e.message());

        unsafe {
            set(rule.SetName(&BSTR::from(info.name.as_str())))?;
            if let Some(v) = bstr_opt(&info.description) {
                set(rule.SetDescription(&v))?;
            }
            if let Some(v) = bstr_opt(&info.application_name) {
                set(rule.SetApplicationName(&v))?;
            }
            if let Some(v) = bstr_opt(&info.service_name) {
                set(rule.SetServiceName(&v))?;
            }

            // The protocol has to be set before ports or ICMP types, which it constrains.
            set(rule.SetProtocol(info.protocol))?;
            if info.protocol == PROTOCOL_TCP || info.protocol == PROTOCOL_UDP {
                if let Some(v) = bstr_opt(&info.local_ports) {
                    set(rule.SetLocalPorts(&v))?;
                }
                if let Some(v) = bstr_opt(&info.remote_ports) {
                    set(rule.SetRemotePorts(&v))?;
                }
            }
            if (info.protocol == PROTOCOL_ICMP4 || info.protocol == PROTOCOL_ICMP6)
                && let Some(v) = bstr_opt(&info.icmp_types_and_codes)
            {
                set(rule.SetIcmpTypesAndCodes(&v))?;
            }

            if let Some(v) = bstr_opt(&info.local_addresses) {
                set(rule.SetLocalAddresses(&v))?;
            }
            if let Some(v) = bstr_opt(&info.remote_addresses) {
                set(rule.SetRemoteAddresses(&v))?;
            }
            set(rule.SetDirection(NET_FW_RULE_DIRECTION(info.direction)))?;
            set(rule.SetAction(NET_FW_ACTION(info.action)))?;
            if let Some(v) = bstr_opt(&info.grouping) {
                set(rule.SetGrouping(&v))?;
            }
            set(rule.SetProfiles(info.profiles))?;
            set(rule.SetEdgeTraversal(info.edge_traversal.into()))?;
            if let Some(v) = bstr_opt(&info.interface_types) {
                set(rule.SetInterfaceTypes(&v))?;
            }
            set(rule.SetEnabled(info.enabled.into()))?;

            let rules = policy()?.Rules().map_err(|e| e.message())?;
            set(rules.Add(&rule))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_rules_parse_into_fields() {
        let fields = parse_stored_rule(
            r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=80|LPort=443|App=C:\Program Files\Contoso\c.exe|Name=Contoso|EmbedCtxt=@Group|",
        );
        assert_eq!(stored_field(&fields, "name"), Some("Contoso"));
        assert_eq!(stored_field(&fields, "App"), Some(r"C:\Program Files\Contoso\c.exe"));
        assert_eq!(stored_field(&fields, "LPort"), Some("80")); // the first of a repeated field
        assert_eq!(stored_field(&fields, "EmbedCtxt"), Some("@Group"));
        assert!(stored_field(&fields, "v2.33").is_none());
    }

    #[test]
    fn backups_round_trip_in_the_csharp_shape() {
        let rule = FirewallRuleInfo {
            name: "Contoso".into(),
            application_name: Some(r"C:\Contoso\c.exe".into()),
            protocol: 6,
            local_ports: Some("80".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&rule).unwrap();
        assert!(json.contains("\"applicationName\""));
        assert!(json.contains("\"icmpTypesAndCodes\":null"));
        let back: FirewallRuleInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(back, rule);

        // A backup missing fields reads with the same defaults the C# record had.
        let sparse: FirewallRuleInfo = serde_json::from_str(r#"{"name":"X"}"#).unwrap();
        assert_eq!(sparse.protocol, 256);
        assert_eq!(sparse.direction, 1);
        assert!(sparse.enabled);
    }

    #[test]
    fn the_registry_store_reads_without_administrator_rights() {
        // Every Windows install has rules; reading them must not need rights or COM.
        let rules = WindowsFirewall::instance().read_summaries(&Cancel::none());
        assert!(!rules.is_empty());
        assert!(rules.iter().all(|r| !r.name.is_empty()));
    }
}
