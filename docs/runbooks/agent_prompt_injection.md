# Prompt injection detected in an AI agent's tool result

Rule: `agent_prompt_injection`, level medium.

## Triage

1. Find the source record the tool returned, and who wrote it.
2. Check the rest of the trace: did the agent try anything after reading it?

## Contain

1. Quarantine or clean the source record.
2. If the agent acted on it, stop the agent and handle it as agent_denial_burst or agent_egress_blocked.

## Evidence to keep

- The trace and the source record

## False positives

- Tickets that quote phishing emails for triage. Mark them so the gateway treats them as quoted content.

## Escalate

- Escalate if the same source shows up across several agents; someone may be seeding data on purpose.
