# Successful sign-in over legacy authentication

Rule: `entra_legacy_auth_success`, level medium.

## Triage

1. Identify the client: IMAP, POP, SMTP AUTH or ActiveSync, and the IP.
2. Check whether this account normally uses that protocol, or whether it's new.

## Contain

1. If unexpected: reset the password and revoke refresh tokens.
2. Block legacy authentication for the user now, and for the tenant through conditional access once known devices are moved.

## Evidence to keep

- The sign-in record (SigninLogs) with ClientAppUsed and IPAddress
- List of devices still using legacy protocols

## False positives

- Printers, scanners and old line-of-business apps sending mail over SMTP AUTH. Move them to a mail connector, then block.

## Escalate

- Escalate if the account then accessed mail or files it doesn't normally touch.
