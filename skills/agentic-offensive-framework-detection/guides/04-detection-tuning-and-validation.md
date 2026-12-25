# Detection Tuning and Validation

> Companion to `agentic-offensive-framework-detection/SKILL.md`. Use only authorized test data.

## 1. Build a baseline

For each identity, runner, repository, and environment, collect at least one representative week:

- Model API calls per 5 and 60 minutes
- Tool calls per 5 and 60 minutes
- Tool-category distribution
- Cloud API call volume
- Denied call rate
- Working and deployment windows
- Egress endpoints
- Average and peak token use
- CI/CD concurrency

Calculate a threshold such as the 99th percentile plus a safety margin, then validate it against known-good and known-bad samples. Do not copy a generic threshold without validation.

## 2. Measure rule quality

Track:

- True positives
- False positives
- False negatives
- Mean time to detect
- Mean time to triage
- Alert action rate
- Top false-positive cause
- Coverage by ATT&CK technique

A rule that cannot be tested should remain experimental, not production.

## 3. Test corpus

Create three classes of data:

1. **Known good** — normal CI/CD, developer automation, batch summarization, and scheduled reports
2. **Known suspicious** — authorized agentic-framework captures in an isolated lab
3. **Boundary** — high-volume legitimate jobs and low-volume suspicious behavior

Never replay unauthorized captures against production. Redact secrets before storage.

## 4. False-positive controls

| False-positive source | Control |
|---|---|
| Batch summarization | Recognize scheduled job identity and repository |
| Load tests | Tag test environments and runners |
| CI/CD bursts | Correlate run ID and change ticket |
| Developer automation | Compare runner, scope, and approval |
| Infrastructure automation | Map expected cloud principal and task |
| Code assistant use | Separate interactive session model from offensive tool mix |

## 5. Validation workflow

1. Import the rule into a staging detection pipeline
2. Run against known-good baseline
3. Run against authorized suspicious capture
4. Label each alert
5. Tune thresholds or filters
6. Add missing field mappings
7. Record precision and recall
8. Peer review the rule
9. Deploy with monitoring
10. Review after the first production week

## 6. Sigma validation

```bash
sigma check rule.yml
sigma convert --target splunk rule.yml
sigma convert --target lucene rule.yml
```

Also validate:

- YAML schema
- ATT&CK technique IDs
- Field names
- False-positive documentation
- Rule level and status
- Test evidence link

## 7. Elastic and Splunk validation

For each query:

- Execute against a captured test index
- Record expected event count
- Confirm no syntax errors
- Confirm the time window and timezone
- Confirm aggregation keys
- Confirm output fields for triage
- Save the query with the rule

## 8. Falco validation

For each Falco rule:

- Run the rule in audit mode
- Trigger only an approved benign action
- Confirm output fields
- Confirm no duplicate alert storm
- Confirm image and process matching is scoped
- Promote after testing

## 9. Coverage matrix

| Behavior | Data source | Rule | ATT&CK | Test result | Gap |
|---|---|---|---|---|---|
| Model API burst | AI gateway | rule ID | T1595 | pass/fail |  |
| Tool-call burst | Agent runtime | rule ID | T1059 | pass/fail |  |
| IAM discovery | Cloud audit | rule ID | T1526 | pass/fail |  |
| Valid account use | Identity provider | rule ID | T1078 | pass/fail |  |
| Process execution | EDR/Falco | rule ID | T1059 | pass/fail |  |

## 10. Retirement criteria

Retire or rewrite a rule when:

- Required telemetry is no longer collected
- False positives exceed agreed limits
- No test evidence exists
- The framework or environment no longer emits the field
- A better correlated rule replaces it

Detection content is a lifecycle artifact, not a one-time deployment.
