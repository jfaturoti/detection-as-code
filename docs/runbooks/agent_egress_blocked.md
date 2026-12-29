# AI agent tried to send data to a host it isn't allowed to reach

Rule: `agent_egress_blocked`, level critical.

## Triage

1. Read the trace: which host, what it tried to send, and what it read just before.
2. Check whether any outbound call from the agent succeeded in the same window.

## Contain

1. Stop the agent with the kill switch, and block the destination at the proxy.
2. Find and clean the record that carried the instructions.

## Evidence to keep

- The trace with the attempted URL and arguments
- Proxy logs for the destination

## False positives

- None expected in production; every hit should be investigated.

## Escalate

- Always escalate to incident response; this is attempted data exfiltration.
