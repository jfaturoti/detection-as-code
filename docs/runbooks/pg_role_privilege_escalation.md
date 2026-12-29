# PostgreSQL role given superuser or broad grants

Rule: `pg_role_privilege_escalation`, level critical.

## Triage

1. Find who ran the statement, from which host, and whether a change ticket covers it.
2. Check what the changed role did after the grant.

## Contain

1. If unapproved: revoke the privilege (ALTER ROLE ... NOSUPERUSER, REVOKE ... FROM PUBLIC), disable the role that made the change, and rotate credentials for both.
2. Review pgAudit for every statement both roles ran since.

## Evidence to keep

- The pgAudit line and the session's other statements
- The change ticket, or its absence

## False positives

- A planned change by the DBA team under an approved ticket.

## Escalate

- Always escalate to the security lead; superuser on a database with patient data is a reportable risk until proven approved.
