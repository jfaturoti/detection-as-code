# Log schemas

The rules expect these fields. Each matches what the source system writes, so in most
SIEMs no reshaping is needed; where a source nests data in arrays, the note says what to
flatten.

| Source | Sigma logsource | Fields used | Notes |
|---|---|---|---|
| Okta System Log | `product: okta` | `published`, `eventType`, `outcome.result`, `outcome.reason`, `actor.alternateId`, `client.ipAddress` | As delivered by the Okta System Log API |
| Entra ID sign-ins | `product: azure`, `service: signinlogs` | `TimeGenerated`, `UserPrincipalName`, `ResultType`, `ClientAppUsed`, `IPAddress` | Column names from the Log Analytics `SigninLogs` table |
| Entra ID audit | `product: azure`, `service: auditlogs` | `TimeGenerated`, `OperationName`, `Result`, `ConsentType`, `Permissions`, `RoleName`, `InitiatedBy` | `ConsentType`, `Permissions` and `RoleName` come from `TargetResources[].modifiedProperties`; flatten them at ingest |
| PostgreSQL | `product: postgresql`, `service: jsonlog` | `timestamp`, `user`, `dbname`, `remote_host`, `error_severity`, `state_code`, `message` | `log_destination = 'jsonlog'` (PostgreSQL 15+), with pgAudit lines in `message` |
| governed-agent-platform | `product: governed-agent-platform`, `service: traces` | `startTimeUnixNano`, `name`, `status.code`, `status.message`, `attributes.span.kind`, `attributes.agent.name`, `attributes.agp.eval` | The output of `python -m agp export-traces` |

pgAudit needs at least `pgaudit.log = 'role, ddl, misc'` for the role, COPY and audit-setting
rules, and object auditing (`pgaudit.role`) on the `phi` schema for the patient-data rule.
