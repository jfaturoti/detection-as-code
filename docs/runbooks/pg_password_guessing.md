# Password guessing against a PostgreSQL account

Rule: `pg_password_guessing`, level high.

## Triage

1. Identify the source host and whether it's an application server or somewhere new.
2. Check for a successful login for the same user from the same host after the failures.

## Contain

1. If the host isn't an approved client: block it in pg_hba.conf or the network security group, and rotate the account's password through the vault.
2. If an application is retrying with an old password, fix its secret rather than raising the threshold.

## Evidence to keep

- PostgreSQL log lines for the user and host
- pg_hba.conf and network rules in effect

## False positives

- An application deployed with an old password, retrying in a loop.

## Escalate

- Escalate if a login succeeded after the failures, or if the account is privileged.
