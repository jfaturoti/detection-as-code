# User consented to an app with mail or file access

Rule: `entra_risky_oauth_consent`, level high.

## Triage

1. Identify the app: publisher, verified or not, and when it was registered.
2. Ask the user whether they meant to grant it, and how they were led to the consent page (a link in an email is a red flag).

## Contain

1. If unwanted: remove the app's grant for the user, revoke its tokens, and disable the app tenant-wide if it's malicious.
2. Search for other users who consented to the same app.
3. Require admin consent for these permissions going forward.

## Evidence to keep

- Audit log entry with the permissions
- List of all users who granted the app
- The email or page that led to consent

## False positives

- Approved tools installed before admin consent was required. Add them to the approved app list.

## Escalate

- Escalate if the app read or sent mail, or if more than one user consented.
