# Burst of denied tool calls from one AI agent

Rule: `agent_denial_burst`, level high.

## Triage

1. Open the agent's traces for the window (`agp trace`) and read what it was asked, and which tools it tried.
2. Check the reason codes: not_in_manifest or egress_* after a read usually means it followed injected instructions.

## Contain

1. Stop the agent with the kill switch (`agp kill`) while you look.
2. If a tool result contained injected text, find and clean the source record (the ticket, row or document).

## Evidence to keep

- The traces with reason codes
- The source record that carried the injection, if any

## False positives

- A newly deployed version whose manifest is missing a tool it needs. Fix the manifest through a new version and review.

## Escalate

- Escalate if any call outside the manifest succeeded, or if the agent handles personal or patient data.
