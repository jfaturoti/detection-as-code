# Patient data read by a role that shouldn't read it

Rule: `pg_phi_read_unexpected_role`, level high.

## Triage

1. Identify the role, who owns it, and what was read (the statement and row counts if logged).
2. Check whether a ticket or break-glass request covers the access.

## Contain

1. If unapproved: revoke the role's grants on the phi schema, and preserve the logs for a privacy review.
2. If approved but routine, add the role to the phi_approved_roles lookup through a reviewed change.

## Evidence to keep

- pgAudit object lines
- The approval, or its absence
- Grant history for the role

## False positives

- A DBA investigating a data issue. Require a ticket and break-glass access for it.

## Escalate

- Escalate to the privacy officer for any unapproved read; it may be a reportable disclosure.
