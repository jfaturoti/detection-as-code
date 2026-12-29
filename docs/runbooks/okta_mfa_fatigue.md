# MFA fatigue against one Okta user

Rule: `okta_mfa_fatigue`, level high.

## Triage

1. Contact the user out of band (phone or chat, not email) and ask whether they were trying to sign in.
2. Check whether the password was used successfully just before the pushes started, and from where.
3. Check whether any push was **approved** in the same window.

## Contain

1. If the user didn't start the prompts: clear sessions, reset the password, and suspend push for the user until they move to a phishing-resistant factor.
2. If a push was approved: treat the account as compromised and open an incident.

## Evidence to keep

- Okta push events and the preceding password events
- The user's confirmation, with time and channel

## False positives

- A phone repeatedly retrying an old session. Confirm with the user before resetting anything.

## Escalate

- Escalate if a push was approved or the user can't be reached within 30 minutes.
