# kali-claw v0.5.8-alpha Quickstart

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.8-alpha** / Python package version `0.5.8a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

This quickstart describes the **integrated** v0.5.8-alpha browser workflow. The current branch contains the v0.5.5-alpha baseline plus the v0.5.8-alpha backend and frontend packages; the acceptance script is green.

The desktop UI uses a sidebar. Project creation no longer asks you to paste authorization-document text; the workbench generates a local authorization record from the project details. Authorization is now checked continuously against the recorded time window, file existence, non-empty state, and SHA-256.

Runtime authorization states:

| State | Meaning |
|---|---|
| `valid` | Authorization is active |
| `not-yet-valid` | Authorization window has not started |
| `expired` | Authorization window has ended |
| `missing` | Authorization file is missing |
| `invalid` | Authorization file is empty or the time window is invalid |
| `hash-mismatch` | Authorization file differs from the recorded hash |

## 1. Prerequisites

- macOS or Linux
- Python 3.11 or newer
- A local `kali-claw` source checkout or installed package
- An explicit project workspace root
- Authorization for every target you import

v0.5.8-alpha does **not** require:

- a remote model account
- a public network listener
- a database server
- a container runtime

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected after integration:

```text
kali-claw 0.5.8a1
```

## 3. Start the local Web workbench

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --host 127.0.0.1 \
  --port 8765 \
  --root ./projects
```

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

The service remains local and single-user. It must not be exposed to a network interface other than loopback.

### Optional: reuse authorization in the CLI

If you repeatedly use the same local authorization record, create a profile once:

```bash
mkdir -p .kali-claw
cat > .kali-claw/authorization-profile.json <<'JSON'
{
  "authorization_file": "authorization.txt",
  "start_time": "2026-12-20T09:00:00+08:00",
  "end_time": "2026-12-20T18:00:00+08:00",
  "emergency_contact": "Duty desk"
}
JSON
```

Then `project init` can omit those four fields. You can also set
`KALI_CLAW_AUTHORIZATION_PROFILE` to another profile path, or pass
`--authorization-profile` explicitly.

### CTF mode

If you are working on a local CTF target and do not have a signed authorization
document, add `--ctf` to `project init`. kali-claw will generate a local
authorization record and a 24-hour window automatically. You can still override
the window or emergency contact explicitly.

```bash
PYTHONPATH=src python3 -m kali_claw project init \
  --name "CTF Challenge" \
  --client "CTF" \
  --scope challenge.example.test \
  --ctf
```

### Lab mode

For a local lab environment where you also do not want to provide a signed
authorization document, use `--lab`. It behaves like `--ctf` but creates a
unique `lab-authorization-*.txt` record.

```bash
PYTHONPATH=src python3 -m kali_claw project init \
  --name "Local Lab" \
  --client "Lab" \
  --scope lab.example.test \
  --lab
```

### Authorization lifecycle

Use `kali-claw project status --project <project>` to inspect:

- current authorization state;
- authorization mode;
- blocked state;
- next action.

If the authorization is `not-yet-valid` or `expired`, stage execution, tool execution, and artifact submission are blocked.

## 4. Use the sidebar and create a project

Before exercising the coverage-task workflow, use the sidebar to:

1. create an authorized project;
2. import asset observations;
3. inspect the computed asset graph;
4. inspect endpoint coverage;
5. add evidence or findings;
6. read one evidence record through the untrusted-output boundary.

The existing CLI and browser paths remain unchanged. The authorization textarea is intentionally removed from the browser form; the backend still writes an authorization file.

## 5. Target: create a coverage task

Open **Coverage Tasks**.

1. Select the project.
2. Choose one uncovered in-scope endpoint from the computed coverage model.
3. Enter:
   - `asset_id`
   - `reason`
   - `action`
4. Submit the task.

Target API:

```text
POST /api/projects/{project_id}/coverage/tasks
```

The task must:

- reference an existing computed asset;
- start in the `open` state;
- be append-only;
- reject an unknown asset;
- reject a duplicate task for the same endpoint.

## 6. Target: update task status

Open **Coverage Tasks**.

1. Select the task.
2. Choose a supported status transition, for example `in_progress`.
3. Optional: add a note.
4. Submit the status update.

Target API:

```text
POST /api/projects/{project_id}/coverage/tasks/status
```

The update must:

- append a history entry;
- preserve earlier states;
- reject unsupported transitions such as `deleted`.

## 7. Target: handle evidence read failures

Open **Evidence Failure**.

Use this page when an evidence read fails because:

- the evidence ID is unknown;
- the raw output file is missing;
- the SHA-256 does not match the index.

Target behavior:

- the request still requires a local session;
- the response returns a sanitized error;
- the response must **not** return `framed_output` or `boundary_nonce`;
- the frontend renders the failure with text only, never HTML injection.

## 8. Acceptance commands

After implementation integration, run:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
PYTHONPATH=src python3 scripts/verify_asset_graph.py
PYTHONPATH=src python3 scripts/verify_evidence_show.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

Expected version:

```text
kali-claw 0.5.8a1
```

## 9. Limitations

- Coverage Tasks and Evidence Failure are integrated and accepted on this branch.
- The CLI equivalents for coverage tasks are not part of the v0.5.8-alpha target.
- Coverage tasks are a workflow aid, not proof that an endpoint is tested.
- Evidence failure messages remain local and must not leak absolute paths.
- The Web UI remains local and single-user.

## 10. Documentation

- [User Guide](USER-GUIDE-v0.5.8-alpha.md)
- [Release Note](releases/RELEASE-v0.5.8-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
- [Product Documentation](product/README.md)
