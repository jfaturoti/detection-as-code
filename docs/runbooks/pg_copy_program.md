# PostgreSQL COPY to or from a program

Rule: `pg_copy_program`, level critical.

## Triage

1. Read the full command: what program, and what it would download or run.
2. Check the database server for the command's effects: new files, outbound connections, new processes under the postgres user.

## Contain

1. Isolate the database server from outbound internet access, and revoke the role's ability to run COPY PROGRAM (it requires superuser or pg_execute_server_program).
2. Treat the server as compromised until the command's effects are ruled out.

## Evidence to keep

- The pgAudit line
- Process and network logs from the database host
- A disk snapshot before cleanup

## False positives

- A documented export job that pipes through a compression program. Move it to COPY TO STDOUT on the client side.

## Escalate

- Always escalate to incident response.
