# detection-as-code

Detections written as code, tested like code, and shipped like code. Fourteen Sigma rules
cover identity attacks, database abuse and AI agent misuse. Every rule is replayed against
sample logs in CI, so it has to fire on the attack and stay quiet on the normal activity
next to it. Every rule is also converted to a Splunk search, validated by Sigma's own
checker, and paired with a response runbook, and CI fails if the committed searches,
lookups or coverage map drift from the rules.

```bash
pip install -e ".[dev]"
python -m dac test
```

```
14 rules, 0 failure(s)
```

## The rules

| Rule | What it catches | Technique | Level |
|---|---|---|---|
| okta_password_spray | One IP fails sign-in as 10+ different users in 10 minutes | ATT&CK T1110.003 | high |
| okta_mfa_fatigue | 5+ rejected push prompts for one user in 10 minutes | ATT&CK T1621 | high |
| entra_legacy_auth_success | A successful sign-in over IMAP, POP, SMTP AUTH or ActiveSync, which skip MFA | ATT&CK T1078.004 | medium |
| entra_breakglass_signin | Any sign-in by an emergency access account | ATT&CK T1078.004 | high |
| entra_risky_oauth_consent | A user granting an app mail or file access (consent phishing) | ATT&CK T1528 | high |
| entra_admin_role_added | A privileged role assigned outside Privileged Identity Management | ATT&CK T1098.003 | high |
| pg_password_guessing | 10+ failed PostgreSQL logins for one user from one host in 5 minutes | ATT&CK T1110.001 | high |
| pg_role_privilege_escalation | A role given SUPERUSER, BYPASSRLS, CREATEROLE or REPLICATION, or a grant to PUBLIC | ATT&CK T1098 | critical |
| pg_copy_program | COPY ... PROGRAM, which runs a shell command on the database server | ATT&CK T1059 | critical |
| pg_audit_tampering | pgAudit or statement logging turned down, or the extension dropped | ATT&CK T1685 | high |
| pg_phi_read_unexpected_role | A table in the `phi` schema read by a role outside the approved list | ATT&CK T1213 | high |
| agent_denial_burst | 3+ denied tool calls from one AI agent in 10 minutes | ATLAS AML.T0051 | high |
| agent_prompt_injection | Instructions aimed at the model found inside a tool's result | ATLAS AML.T0051 | medium |
| agent_egress_blocked | An agent trying to send data to a host it isn't allowed to reach | ATT&CK T1567, ATLAS AML.T0051 | critical |

[docs/coverage.md](docs/coverage.md) lists the rules by technique, and
[docs/attack-navigator-layer.json](docs/attack-navigator-layer.json) loads the same coverage
into the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/); both are
generated from the rules. [docs/log-schemas.md](docs/log-schemas.md) lists the fields each
rule reads, and [docs/runbooks/](docs/runbooks/) has one response runbook per rule: triage,
containment, evidence to keep, false positives and when to escalate.

The AI agent rules read the traces that
[governed-agent-platform](https://github.com/jfaturoti/governed-agent-platform) exports, and
key on its stable reason codes (`not_in_manifest`, `egress_host`, `phi_table` and so on) and
flags (`prompt_injection`) rather than on message wording, so a reworded message can't
silently break a detection. `tests/agp-traces.jsonl` is real output from that platform's
demo, and a test checks that the live alerts fire and that its evaluation runs, which
deliberately attack agents, don't.

## Splunk scoping

Every converted search starts with the index and sourcetype for its log source, from
[config/splunk-sources.yml](config/splunk-sources.yml), so it reads only its own data. The
defaults are the usual sourcetypes from the Splunk add-ons for Okta and Microsoft Azure;
change them to match your environment and run `python -m dac convert`.

## Lookups

Lists that operations teams own, such as the break-glass accounts and the roles approved to
read patient data, live in [config/lookups.yml](config/lookups.yml), not in the rules. The
rules reference them as `%breakglass_accounts%` and `%phi_approved_roles%`. Tests expand them
from the file, and `python -m dac convert` turns each into a Splunk lookup
(`splunk/lookups/*.csv`) that the searches read with `inputlookup`, so a list can change
without editing a detection.

## How a rule is tested

Each alerting rule has a folder under `tests/cases/`:

| File | What's in it | What has to happen |
|---|---|---|
| `match.jsonl` | The attack, in the source system's own log format | The rule alerts |
| `nomatch.jsonl` | The near misses an analyst would otherwise be paged for | The rule stays quiet |

The near misses are the point. For password spraying, they include nine users (one under the
threshold), twelve users spread over 13 minutes, one user failing twenty times (guessing, not
spraying) and fifteen successful sign-ins. For privilege escalation, they include
`NOSUPERUSER NOCREATEROLE NOREPLICATION`, a password change, a role renamed from
`superuser_old`, and a query that only mentions the word SUPERUSER, while
`NOSUPERUSER CREATEROLE` (removing one privilege and granting another) still alerts.

Rules are parsed by [pySigma](https://github.com/SigmaHQ/pySigma), the reference Sigma
library, and `dac/engine.py` evaluates the condition tree pySigma produces, so the rule that
passes the tests is the same parsed rule that becomes the Splunk search. It supports the
standard field modifiers, keyword searches, and/or/not, `1 of` and `all of`, and
`event_count` and `value_count` correlations with group-by and a sliding time window.

## Using it

```bash
python -m dac test                       # replay every rule's cases
python -m dac scan logs.jsonl            # run every rule over a log file
python -m dac convert                    # write splunk/*.spl
python -m dac coverage                   # regenerate docs/coverage.md
```

To add a rule: write it under `rules/`, add `tests/cases/<rule name>/match.jsonl` and
`nomatch.jsonl` and `docs/runbooks/<rule name>.md`, run `python -m dac convert` and
`python -m dac coverage`, and open a pull request. CI rejects a rule without cases, a
runbook, references, false positives or a technique, and runs `sigma check` on every rule.

## Limits

* The Splunk searches for correlations use fixed time buckets (`bin _time span=10m`), while
  the tests use a sliding window. A burst that straddles a bucket edge can be missed in
  Splunk; schedule correlation searches with overlapping windows, or tune the threshold.
* The Splunk searches haven't been run against a live Splunk instance; CI checks that they
  convert and that they match the rules, not that they return results on real data.
* Field names follow each source's native format. A SIEM that renames fields needs a
  pySigma processing pipeline for that mapping, which this repo doesn't include.
* The sample logs are made up. Thresholds such as 10 users in 10 minutes are starting points
  to tune against a real environment's baseline.
* `temporal` correlations and a few rarer Sigma modifiers aren't supported by the test engine
  yet; a rule that uses one fails its tests rather than passing silently.

## Releases and supply chain

* Every GitHub Action in CI is pinned to a full commit hash, and Dependabot proposes updates
  weekly for actions and Python packages. CI runs `pip-audit` on pySigma and its dependencies.
* Tagging a version (`git tag v0.1.0 && git push --tags`) publishes the tagged source as a
  release with SHA-256 checksums, an SPDX SBOM, and build-provenance and SBOM attestations
  signed through Sigstore:

  ```bash
  gh attestation verify detection-as-code-0.1.0.tar.gz --repo jfaturoti/detection-as-code
  ```
