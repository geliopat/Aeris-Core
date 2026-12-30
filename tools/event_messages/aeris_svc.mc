%% AerisSvc event message resources - GENERATED ARTIFACT.
%% Source of truth: crates/aeris-service/src/eventlog.rs (render arms).
%% Regenerate: python tools/gen_event_messages.py (BUILDING.md - build).
%%
%% Format strings are '%1' PASS-THROUGH: the runtime renders complete
%% sentences as insertion strings (redaction discipline); the message
%% resource only fixes the EventLog UI rendering (12-6a-3/12-6a-4).
SeverityNames=(Success=0x0:STATUS_SEVERITY_SUCCESS
               Informational=0x1:STATUS_SEVERITY_INFORMATIONAL
               Warning=0x2:STATUS_SEVERITY_WARNING
               Error=0x3:STATUS_SEVERITY_ERROR
               )

Language=English
.

MessageId=1000
SymbolicName=AERIS_SVC_SERVICE_STARTED
Language=English
%1
.

MessageId=1001
SymbolicName=AERIS_SVC_SERVICE_STOPPED
Language=English
%1
.

MessageId=1002
SymbolicName=AERIS_SVC_CORE_STARTED
Language=English
%1
.

MessageId=1003
SymbolicName=AERIS_SVC_CORE_EXITED
Language=English
%1
.

MessageId=1004
SymbolicName=AERIS_SVC_RESTART_SCHEDULED
Language=English
%1
.

MessageId=1005
SymbolicName=AERIS_SVC_SAFE_MODE
Language=English
%1
.

MessageId=1006
SymbolicName=AERIS_SVC_CORE_UNAVAILABLE
Language=English
%1
.

MessageId=1007
SymbolicName=AERIS_SVC_VERSION_MISMATCH
Language=English
%1
.

MessageId=1008
SymbolicName=AERIS_SVC_DACL_REDERIVED
Language=English
%1
.

MessageId=1009
SymbolicName=AERIS_SVC_CONFIG_SYNCED
Language=English
%1
.

MessageId=1010
SymbolicName=AERIS_SVC_CONFIG_SYNC_FAILED
Language=English
%1
.
