# Password spraying against Okta from one IP address

Rule: `okta_password_spray`, level high.

## Triage

1. Pull every Okta event from the source IP for the last 24 hours: which users, and did any sign-in **succeed** after the failures?
2. Check the IP's reputation and whether it belongs to a VPN, proxy or cloud provider your company uses.
3. List the targeted users and look for a pattern: a department, a leaked list, recently created accounts.

## Contain

1. Block the IP in Okta's network zone (or the edge firewall) for 24 hours.
2. For any targeted user with a successful sign-in from that IP: clear sessions, reset the password, and require MFA re-enrollment.
3. If the spray succeeded anywhere, open an incident and treat those accounts as compromised.

## Evidence to keep

- Okta System Log export for the IP and targeted users
- The successful sign-ins, with device and location
- Network zone change ticket

## False positives

- A shared kiosk, call center or proxy sending many users' failed sign-ins from one address. Add it as a known zone with a higher threshold rather than ignoring it.

## Escalate

- Escalate to incident response at once if any targeted account signed in successfully from the source.
