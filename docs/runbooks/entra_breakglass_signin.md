# Break-glass account signed in

Rule: `entra_breakglass_signin`, level high.

## Triage

1. Find out who used it and why. There should be an open incident or a scheduled test that explains it.
2. Check what the session did: role changes, policy changes, new app registrations.

## Contain

1. If there's no explanation: reset the account's credentials (and re-register its security keys), and review every change made in the session.
2. Keep the break-glass list current in the breakglass_accounts lookup.

## Evidence to keep

- Sign-in record and the audit log of the session
- The incident or test record that authorized the use

## False positives

- The quarterly test of the break-glass accounts. Record the test window ahead of time.

## Escalate

- Escalate immediately to the security lead if the use isn't explained within an hour.
