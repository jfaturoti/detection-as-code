# Global or privileged role added to an account

Rule: `entra_admin_role_added`, level high.

## Triage

1. Find who made the assignment, from where, and whether there's a change ticket.
2. Check whether the receiving account is new, a guest, or recently had its password reset.

## Contain

1. If unapproved: remove the role, revoke the account's sessions, and review what both accounts did since.
2. Move standing assignments into Privileged Identity Management with approval and time limits.

## Evidence to keep

- Audit log entry for the role change
- Sign-ins for both the actor and the target account

## False positives

- A planned permanent assignment made by hand. Match it to the change ticket and prefer PIM next time.

## Escalate

- Escalate at once if the actor's account shows signs of compromise.
