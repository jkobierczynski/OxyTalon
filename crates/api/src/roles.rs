//! What each role of a project may call.
//!
//! People of a team reach a daemon through an entrance of their own
//! ([`crate::doors`]), and every call that comes in there is looked up here
//! before it runs. The list is complete on purpose: a call it does not name
//! is refused, and a test fails until somebody decides who may make it.
//!
//! It gives the lowest role for a call as a whole. Where it depends on what
//! is asked (a stored login of a session profile, an agent's approval), the
//! engine asks for more (`oxytalon_core::agent::person_only`).

use std::collections::HashMap;
use std::sync::OnceLock;

use oxytalon_model::Role;

/// Reads, and work on what the caller sends along that changes nothing.
pub(crate) const VIEWER: &[&str] = &[
    "Status",
    "LockStatus",
    "GetModules",
    "GetModuleLoadable",
    "ListExtensions",
    "ListExtensionPublishers",
    "ListExtensionRegistries",
    "SearchMarketplace",
    "GetMarketplaceExtension",
    "GetExtensionUpdates",
    "GetExtensionSettings",
    "ExtensionLog",
    "ListPayloadGroups",
    "GetPayloadGroup",
    "RenderExtensionView",
    "ExtensionViewsForFlow",
    "ExtensionViewsForFinding",
    "FillExtensionCell",
    "CheckScope",
    "Audit",
    "ProxyStatus",
    "GetProxyListeners",
    "GetResourcePools",
    "GetProxyLogging",
    "GetResponseMods",
    "GetProxyConnection",
    "GetPwnFox",
    "GetCollabEverywhere",
    "GetProjectDefaults",
    "GetNetworkSettings",
    "CaCertificate",
    "GetCaInfo",
    "Subscribe",
    "QueryFlows",
    "GetFlow",
    "SearchFlowBodies",
    "FlowReflections",
    "GetHighlightRules",
    "TestHighlightRules",
    "ListExtracts",
    "ListWsConnections",
    "ListWsMessages",
    "SiteMap",
    "GetIntercept",
    "ListIntercepted",
    "GetIntercepted",
    "GetInterceptRules",
    "ListMatchReplaceRules",
    "ListMatchReplacePresets",
    "TestMatchReplaceRule",
    "ListWsMatchReplaceRules",
    "ListReplaySessions",
    "GetReplaySession",
    "ListClosedReplaySessions",
    "GetReplayDefaults",
    "DiffFlows",
    "GetAgentPolicy",
    "ListAccounts",
    "ListApprovals",
    "GetApproval",
    "GetBrowserCrawlSettings",
    "DomShapes",
    "DomSnapshots",
    "DomSnapshot",
    "ListDomLeads",
    "GetPageState",
    "ListPagePauses",
    "GetMessagePanes",
    "RunMessagePanes",
    "ListSecrets",
    "GetPipes",
    "GlobalSearch",
    "ExportSearch",
    "SearchHistory",
    "ListSavedSearches",
    "ListSearchAlerts",
    "AnalyzeTokens",
    "CompareFlows",
    "ListActiveRules",
    "GetActivePolicy",
    "ListJobs",
    "GetJob",
    "ListJobResults",
    "ClusterJobResults",
    "ListFindings",
    "FindingsDiff",
    "GetFinding",
    "GetSuppressRules",
    "TestSuppressRules",
    "SuggestSuppressRule",
    "GetFindingProof",
    "ListFindingAttachments",
    "GetFindingAttachment",
    "ListChecks",
    "PassiveScanStatus",
    "GenerateReport",
    "ListSessionProfiles",
    "GetSessionProfile",
    "ListSessionFlows",
    "CheckTemplates",
    "ListTemplates",
    "GetTemplateSettings",
    "GetWordlistSettings",
    "ListPlaybooks",
    "ListMinerInputs",
    "ListMinerWords",
    "GetMinerAuto",
    "ListMinerQueue",
    "OastStatus",
    "OastGetPayload",
    "OastListPayloads",
    "OastListInteractions",
    "ListImports",
    "GetImport",
    "OrganizerGet",
    "OrganizerList",
    "OrganizerOverview",
    "OrganizerCompare",
    "OrganizerExport",
    "ListNotes",
    "SetOpen",
    "ReportAgentCall",
    "ListOpen",
    "GetNote",
    "GetNotePicture",
    "ExportNotes",
    "LoggerTimeline",
    "LoggerTrace",
    "LoggerTable",
    "LoggerExport",
    "GetLoggerViews",
    "ListSends",
    "WorkflowList",
    "WorkflowGet",
    "WorkflowBuiltins",
    "WorkflowMenu",
    "WorkflowCheck",
    "WorkflowFromFlows",
    "WorkflowReading",
    "WorkflowPorts",
    "WorkflowHooksGet",
    "WorkflowTriggersGet",
    "WorkflowShellGet",
    "WorkflowDebugState",
    "AuthInspectToken",
    "AuthAnalyzeOAuth",
    "AuthCheckPkce",
    "AuthInspectSaml",
    "AuthVerifySaml",
    "AuthSamlReplay",
    "AuthMintToken",
    "AuthRedirectMutations",
    "ListSmuggleTechniques",
    "ListUploadTechniques",
    "ListTransformTags",
    "ExpandTransform",
    "ListComponents",
    "GetComponent",
    "LookupVulnerabilities",
    "GetVulnFeed",
    "ListJsAssets",
    "GetJsAsset",
    "ListJsItems",
    "AnalyzeJs",
    "BeautifyJs",
    "UnpackJs",
    "GetRequestCode",
    "ListApis",
    "GetApi",
    "ApiCoverage",
    "ApiUnmatched",
    "ApiFlow",
    "GrpcDecode",
    "GrpcSchemas",
    "GetApiAuthzPolicy",
    "ApiAuthzMatrix",
];

/// Sends to targets, or changes findings, notes and the like.
pub(crate) const TESTER: &[&str] = &[
    // For their own agents only, which `Engine::approve` looks at.
    "Approve",
    "Reject",
    "ExtensionGenerate",
    "RunExtensionCommand",
    "RecordBrowserLaunch",
    "ReportRequestSources",
    "ReportDomLeads",
    "AttachBrowser",
    "AnswerBrowser",
    "MarkFlows",
    "SetHighlightRules",
    "ReplayWebSocket",
    "ReindexFlows",
    "StartProxy",
    "StopProxy",
    "StartProxyListener",
    "StopProxyListener",
    "SetIntercept",
    "ForwardIntercepted",
    "DropIntercepted",
    "ReleaseIntercepted",
    "SetInterceptRules",
    "SkipIntercept",
    "AddMatchReplaceRule",
    "UpdateMatchReplaceRule",
    "MoveMatchReplaceRule",
    "DeleteMatchReplaceRule",
    "AddWsMatchReplaceRule",
    "UpdateWsMatchReplaceRule",
    "MoveWsMatchReplaceRule",
    "DeleteWsMatchReplaceRule",
    "CreateReplaySession",
    "UpdateReplaySession",
    "DeleteReplaySession",
    "ReopenReplaySession",
    "ForgetClosedReplaySessions",
    "SendReplay",
    "SetReplayDefaults",
    "StopAgents",
    "StartFuzz",
    "StartRace",
    "StartScriptAttack",
    "StartActiveScan",
    "StartCrawl",
    "StartBrowserCrawl",
    "StartDomScan",
    "ClearDomLeads",
    "OpenInBrowser",
    "GetPageValue",
    "SetPagePause",
    "GetPausedValues",
    "ClearSearchHistory",
    "SaveSearch",
    "DeleteSavedSearch",
    "ResolveSearchAlerts",
    "StartDiscovery",
    "StartSequencerCapture",
    "CompareIdentities",
    "RunAccessScan",
    "RunHorizontalScan",
    "RunVerticalScan",
    "ControlJob",
    "ContinueFuzz",
    "DeleteJobs",
    "SetFindingStatus",
    "SetSuppressRules",
    "RecordFinding",
    "EditFinding",
    "StartRetest",
    "SetCheckEnabled",
    "RescanPassive",
    "CreateSessionProfile",
    "DeleteSessionProfile",
    "UpdateSessionProfile",
    "RunSessionMacro",
    "FetchSessionToken",
    "RunSessionCheck",
    "StartTemplateScan",
    "StartMine",
    "StartPlaybook",
    "OastRegister",
    "OastPoll",
    "OastNewPayload",
    "ImportApi",
    "OrganizerSave",
    "OrganizerUpdate",
    "OrganizerDelete",
    "OrganizerCollection",
    "SaveNote",
    "DeleteNote",
    "AddNotePicture",
    "MoveReplaySessions",
    "SetLoggerView",
    "WorkflowSave",
    "WorkflowDelete",
    "WorkflowCopyBuiltin",
    "WorkflowRun",
    "WorkflowDebugStart",
    "WorkflowDebugControl",
    "StartOAuthRedirect",
    "StartSmuggleScan",
    "StartUploadScan",
    "StartVulnConfirm",
    "StartVersionProbe",
    "StartJsMapFetch",
    "StartJsChunkFetch",
    "DeleteApi",
    "ApiRematch",
    "InferApi",
    "StartGrpcReflect",
    "StartApiUndocumented",
    "StartGraphqlScan",
    "SetApiAuthzPolicy",
    "StartApiAuthz",
];

/// Decides for the whole project, or has the daemon's computer do something.
pub(crate) const LEAD: &[&str] = &[
    "SetModuleEnabled",
    "SetModuleLoadable",
    "InstallExtension",
    "ReviewExtension",
    "TrustExtensionPublisher",
    "RemoveExtensionPublisher",
    "AddExtensionRegistry",
    "RemoveExtensionRegistry",
    "RefreshExtensionRegistries",
    "ReviewMarketInstall",
    "MarketInstall",
    "SetExtensionUpdateCheck",
    "AllowWithdrawnExtension",
    "SetExtensionSettings",
    "PinExtension",
    "RollBackExtension",
    "GrantExtension",
    "SetExtensionEnabled",
    "UninstallExtension",
    "NewEngagement",
    "SetWorkingScope",
    "SetProxyListeners",
    "SetResourcePools",
    "SetProxyLogging",
    "SetResponseMods",
    "SetProxyConnection",
    "SetPwnFox",
    "SetCollabEverywhere",
    "SaveProjectDefaults",
    "ClearProjectDefaults",
    "SetHostOverrides",
    "SetUpstreamProxies",
    "SetTlsPassthrough",
    "AddClientCertificate",
    "RemoveClientCertificate",
    "ExportCaKey",
    "ImportCa",
    "RegenerateCa",
    "SetAgentPolicy",
    "ResumeAgents",
    "AllowAccount",
    "RemoveAccount",
    "ChangeAccountHosts",
    "SetBrowserCrawlSettings",
    "SetMessagePanes",
    "ForgetSecrets",
    "OpenSecretKey",
    "MoveSecretKey",
    "RotateSecretKey",
    "NewRecoveryKey",
    "Backup",
    "SetPipes",
    "RunPipe",
    "ConsoleList",
    "ConsoleGet",
    "ConsoleStart",
    "ConsoleStop",
    "ConsoleShellSet",
    "SetActivePolicy",
    "SetTemplateSettings",
    "SetWordlistSettings",
    "SetMinerAuto",
    "ClearMinerQueue",
    "ConfigureOast",
    "WorkflowHooksSet",
    "WorkflowTriggersSet",
    "WorkflowShellSet",
    "AddVulnFeed",
    "RefreshVulnFeed",
    "SetVulnFeedUpdates",
    "RemoveVulnFeed",
];

/// What stays with the account the daemon runs as.
pub(crate) const OWNER: &[&str] = &[
    "Unlock",
    "SetLock",
    "RemoveLock",
    "LockAgain",
    "DismissLockNotice",
    "Shutdown",
];

/// The lowest role that may make the call `rpc`, or `None` where nobody
/// decided.
pub fn needed(rpc: &str) -> Option<Role> {
    static NEEDED: OnceLock<HashMap<&'static str, Role>> = OnceLock::new();
    let needed = NEEDED.get_or_init(|| {
        let lists = [
            (VIEWER, Role::Viewer),
            (TESTER, Role::Tester),
            (LEAD, Role::Lead),
            (OWNER, Role::Owner),
        ];
        lists
            .iter()
            .flat_map(|(calls, role)| calls.iter().map(|c| (*c, *role)))
            .collect()
    });
    needed.get(rpc).copied()
}

/// Every call of the API, for tests that go through all of them.
#[cfg(test)]
pub(crate) fn calls() -> Vec<&'static str> {
    let calls: Vec<&str> = include_str!("../proto/oxytalon/v1/oxytalon.proto")
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("rpc "))
        .filter_map(|l| l.split(['(', ' ']).next())
        .collect();
    assert!(calls.len() > 300, "{} calls read", calls.len());
    calls
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every call of the API is on one list, and nothing else is.
    #[test]
    fn every_call_has_a_role() {
        let calls = calls();
        for c in &calls {
            assert!(
                needed(c).is_some(),
                "who may call {c}? Add it to a list in roles.rs"
            );
        }
        let mut listed: Vec<&str> = [VIEWER, TESTER, LEAD, OWNER].concat();
        listed.sort_unstable();
        for w in listed.windows(2) {
            assert_ne!(w[0], w[1], "on two lists");
        }
        for c in &listed {
            assert!(calls.contains(c), "{c} is no call of the API");
        }
    }

    /// Names that only read: whatever else a viewer may call needs a look.
    #[test]
    fn viewers_change_nothing_by_name() {
        for c in VIEWER {
            for verb in [
                "Set", "Start", "Add", "Remove", "Delete", "Save", "Send", "Update", "Create",
                "Clear", "Run", "Forget", "Approve", "Install",
            ] {
                assert!(
                    !c.starts_with(verb) || ["RunMessagePanes", "SetOpen"].contains(c),
                    "{c} for viewers?"
                );
            }
        }
    }
}
