# PostgreSQL audit logging turned down or off

Rule: `pg_audit_tampering`, level high.

## Triage

1. Find who changed the setting and whether a change ticket covers it.
2. Look at what that session, and others from the same role, did right after.

## Contain

1. Restore the audit settings (ALTER SYSTEM SET pgaudit.log ... and reload), and alert on the gap in coverage.
2. Revoke ALTER SYSTEM and superuser from the role if it isn't a DBA role.

## Evidence to keep

- The statement that changed the setting
- Logs around the gap

## False positives

- A reviewed change to audit settings made through change control.

## Escalate

- Escalate if the change wasn't approved; turning off auditing usually comes right before something the attacker wants hidden.
