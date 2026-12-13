"use strict";

(function () {
  const API_SESSION = "/api/session";
  const API_PROJECTS = "/api/projects";
  const API_PROJECT = (projectId) => `/api/projects/${encodeURIComponent(projectId)}`;
  const API_STATUS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/status`;
  const API_SCOPE_CHECK = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/scope-check`;
  const API_POLICY = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/policy`;
  const API_EVIDENCE = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/evidence`;
  const API_ARTIFACTS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/artifacts`;
  const API_FINDINGS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/findings`;
  const API_RETESTS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/retests`;
  const API_REPORT = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/report`;
  const API_REPORT_DOWNLOAD = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/report/download`;
  const API_RUNS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/runs`;
  const API_JOB = (jobId) => `/api/jobs/${encodeURIComponent(jobId)}`;
  const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;

  const HIGH_RISK_STAGES = new Set(["exploitation", "post-exploitation"]);
  const STAGES = [
    { name: "project-scope", requirements: ["project.json", "scope.md", "authorization.md"], generated: true },
    { name: "recon", requirements: ["recon/recon-report.md", "assets/asset-inventory.json"] },
    { name: "asset-mapping", requirements: ["assets/attack-surface.md"] },
    { name: "threat-model", requirements: ["threat-model/threat-model.md", "threat-model/test-paths.md"] },
    { name: "vuln-analysis", requirements: ["vulnerabilities/candidate-list.json", "vulnerabilities/finding-registry.json"] },
    { name: "vuln-verification", requirements: ["verification/verification-result.json"] },
    { name: "exploitation", requirements: ["exploitation/exploitation-evidence.md"], highRisk: true },
    { name: "post-exploitation", requirements: ["post-exploitation/impact-evidence.md"], highRisk: true },
    { name: "evidence-reporting", requirements: ["evidence/evidence-index.json", "report/final-report.md"], generated: true },
    { name: "remediation-retest", requirements: ["retest/retest-result.md"] },
  ];
  const i18n = window.KaliClawI18n;
  const t = i18n.t.bind(i18n);
  const backendError = i18n.backendError.bind(i18n);
  const TERMINAL_JOB_STATES = new Set(["complete", "completed", "success", "failed", "error", "cancelled", "canceled"]);

  const state = {
    csrfToken: null,
    projects: [],
    project: null,
    status: null,
    evidence: [],
    findings: [],
    policy: null,
    retests: [],
    selectedProjectId: null,
    loadedProjectId: null,
    jobToken: 0,
    lastJob: null,
  };

  function qs(name) {
    return document.querySelector(name);
  }

  function text(element, value) {
    if (element) {
      element.textContent = value == null || value === "" ? "—" : String(value);
    }
  }

  function emptyRow(tbody, columns, message) {
    tbody.replaceChildren();
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = columns;
    cell.className = "empty-cell";
    cell.textContent = message;
    row.append(cell);
    tbody.append(row);
  }

  function setPill(element, message, tone) {
    if (!element) return;
    element.textContent = message;
    element.className = "status-pill";
    if (tone) element.classList.add(`is-${tone}`);
  }

  function renderProjectLabels() {
    const label = state.project ? state.project.name || state.selectedProjectId : t("d.noProject");
    for (const id of ["policy-project", "artifact-upload-project", "retest-project", "report-download-project"]) {
      setPill(qs(`#${id}`), label);
    }
  }

  function displayValue(value) {
    if (value == null || value === "") return "—";
    if (Array.isArray(value)) {
      return value.length ? value.map((item) => String(item)).join(", ") : "—";
    }
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  function findingIdentity(finding) {
    if (!finding || typeof finding !== "object") return "";
    return String(finding.finding_id ?? finding.id ?? "");
  }

  function message(kind, value) {
    const element = qs("#global-message");
    if (!element) return;
    element.textContent = value;
    element.className = `message is-${kind}`;
  }

  function clearMessage() {
    const element = qs("#global-message");
    if (!element) return;
    element.textContent = "";
    element.className = "message is-hidden";
  }

  function field(form, name) {
    return form.elements[name];
  }

  function formValue(form, name, fallback = "") {
    const input = field(form, name);
    return input && input.value ? input.value.trim() : fallback;
  }

  function numberValue(form, name, fallback) {
    const raw = formValue(form, name, "");
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  function extractError(payload, response) {
    if (payload && typeof payload === "object") {
      for (const key of ["error", "message", "detail"]) {
        if (typeof payload[key] === "string" && payload[key].trim()) {
          return payload[key];
        }
      }
    }
    if (typeof payload === "string" && payload.trim()) return payload;
    return t("d.requestFailed", { status: response.status, reason: response.statusText });
  }

  async function readJson(response) {
    if (response.status === 204) return null;
    const raw = await response.text();
    if (!raw.trim()) return null;
    try {
      return JSON.parse(raw);
    } catch (_error) {
      return raw;
    }
  }

  function extractCsrfToken(payload) {
    if (!payload || typeof payload !== "object") return null;
    const candidates = [
      payload.csrf_token,
      payload.csrfToken,
      payload.csrf,
      payload.token,
      payload.session && payload.session.csrf_token,
      payload.session && payload.session.csrfToken,
    ];
    for (const candidate of candidates) {
      if (typeof candidate === "string" && candidate.trim()) return candidate.trim();
    }
    return null;
  }

  async function refreshSession() {
    const element = qs("#session-state");
    setPill(element, t("s.session-checking"));
    try {
      const response = await fetch(API_SESSION, {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      const payload = await readJson(response);
      if (!response.ok) throw new Error(backendError(extractError(payload, response)));
      state.csrfToken = extractCsrfToken(payload);
      if (!state.csrfToken) throw new Error(t("d.csrfMissing"));
      setPill(element, t("d.sessionReady"), "success");
      return state.csrfToken;
    } catch (error) {
      state.csrfToken = null;
      setPill(element, t("d.sessionUnavailable"), "danger");
      throw error;
    }
  }

  async function apiFetch(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    let body = options.body;
    if (body !== undefined && body !== null && typeof body !== "string") {
      body = JSON.stringify(body);
      headers["Content-Type"] = "application/json";
    }
    const sendRequest = () => fetch(path, { method, credentials: "same-origin", headers, body });

    let response = null;
    let payload = null;
    if (method !== "GET" && method !== "HEAD") {
      if (!state.csrfToken) await refreshSession();
      headers["X-CSRF-Token"] = state.csrfToken;
      response = await sendRequest();
      payload = await readJson(response);
      if (response.status === 403) {
        state.csrfToken = null;
        await refreshSession();
        headers["X-CSRF-Token"] = state.csrfToken;
        response = await sendRequest();
        payload = await readJson(response);
      }
    } else {
      response = await sendRequest();
      payload = await readJson(response);
    }
    if (!response.ok) throw new Error(backendError(extractError(payload, response)));
    return payload;
  }

  function normalizeProjects(payload) {
    if (Array.isArray(payload)) return payload;
    if (payload && Array.isArray(payload.projects)) return payload.projects;
    if (payload && Array.isArray(payload.items)) return payload.items;
    return [];
  }

  function projectIdentity(project) {
    if (!project || typeof project !== "object") return "";
    return String(project.project_id ?? project.id ?? project.projectId ?? "");
  }

  function statusFromProject(project, status) {
    return status || (project && (project.status || project.status_snapshot)) || {};
  }

  function normalizeRecords(payload, keys = ["records", "items", "findings", "evidence"]) {
    if (Array.isArray(payload)) return payload;
    if (!payload || typeof payload !== "object") return [];
    for (const key of keys) {
      if (Array.isArray(payload[key])) return payload[key];
    }
    return [];
  }

  function renderProjects() {
    const select = qs("#project-select");
    const tbody = qs("#project-table-body");
    const previous = state.selectedProjectId;
    select.replaceChildren();
    if (!state.projects.length) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = t("d.noProjects");
      select.append(option);
      select.disabled = true;
      emptyRow(tbody, 4, t("d.noProjects"));
      state.project = null;
      state.status = null;
      return;
    }
    select.disabled = false;
    for (const project of state.projects) {
      const option = document.createElement("option");
      const identity = projectIdentity(project);
      option.value = identity;
      option.textContent = project.name || identity;
      select.append(option);
    }
    if (previous && state.projects.some((project) => projectIdentity(project) === previous)) {
      select.value = previous;
    } else {
      select.selectedIndex = 0;
      state.selectedProjectId = projectIdentity(state.projects[0]);
      select.value = state.selectedProjectId;
    }

    tbody.replaceChildren();
    for (const project of state.projects) {
      const status = statusFromProject(project);
      const row = document.createElement("tr");
      for (const value of [project.name || projectIdentity(project), project.client || "—", status.current_stage || project.current_stage || "—", status.authorization_status || project.authorization_status || t("d.unknown")]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      tbody.append(row);
    }
    text(qs("#metric-projects"), state.projects.length);
  }

  function renderOverview() {
    const content = qs("#overview-content");
    setPill(qs("#overview-project"), state.project ? state.project.name || state.selectedProjectId : t("d.noProject"));
    if (!state.project || !state.status) {
      content.replaceChildren();
      content.className = "empty-state";
      content.textContent = t("d.selectProject");
      return;
    }
    const project = state.project;
    const status = state.status;
    content.className = "overview-grid";
    content.replaceChildren();

    const summary = document.createElement("dl");
    summary.className = "definition-grid";
    const values = [
      [t("d.projectId"), projectIdentity(project) || state.selectedProjectId],
      [t("d.client"), project.client || "—"],
      [t("d.currentStage"), status.current_stage || "—"],
      [t("d.authorization"), status.authorization_status || t("d.unknown")],
      [t("d.evidenceRecords"), status.evidence_count ?? "—"],
      [t("d.findings"), status.finding_count ?? "—"],
      [t("d.reportReady"), status.report_ready ? t("d.yes") : t("d.no")],
      [t("d.updatedAt"), status.updated_at || "—"],
    ];
    for (const [term, value] of values) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = String(value);
      summary.append(dt, dd);
    }

    const next = document.createElement("section");
    next.className = "panel";
    const nextTitle = document.createElement("h3");
    nextTitle.textContent = t("d.nextAction");
    const nextText = document.createElement("p");
    nextText.textContent = status.next_action || t("d.noNextAction");
    next.append(nextTitle, nextText);

    const missingPanel = document.createElement("section");
    missingPanel.className = "panel";
    const missingTitle = document.createElement("h3");
    missingTitle.textContent = t("d.missingArtifacts");
    const missingList = document.createElement("ul");
    missingList.className = "scope-list";
    const missing = Array.isArray(status.missing_artifacts) ? status.missing_artifacts : [];
    if (!missing.length) {
      const item = document.createElement("li");
      item.textContent = t("d.none");
      missingList.append(item);
    } else {
      for (const itemValue of missing) {
        const item = document.createElement("li");
        item.textContent = `${itemValue.stage || "stage"}: ${itemValue.path || t("d.unknown")}`;
        missingList.append(item);
      }
    }
    missingPanel.append(missingTitle, missingList);
    content.append(summary, next, missingPanel);

    text(qs("#metric-current-stage"), status.current_stage || t("d.complete"));
    text(qs("#metric-evidence"), status.evidence_count ?? 0);
    text(qs("#metric-findings"), status.finding_count ?? 0);
    setPill(qs("#session-state"), state.csrfToken ? t("d.sessionReady") : t("d.sessionUnavailable"), state.csrfToken ? "success" : "danger");
    if (status.blocked) message("error", backendError(status.blocked_reason) || t("d.projectBlocked"));
    else clearMessage();
  }

  function renderStageBoard() {
    const list = qs("#stage-list");
    list.replaceChildren();
    if (!state.status) {
      const item = document.createElement("li");
      item.className = "empty-state";
      item.textContent = t("d.noProjectSelected");
      list.append(item);
      return;
    }
    for (const stage of STAGES) {
      const completed = state.status.completed_stages || [];
      const isComplete = completed.includes(stage.name);
      const isCurrent = state.status.current_stage === stage.name;
      const missing = new Set((state.status.missing_artifacts || []).filter((item) => item.stage === stage.name).map((item) => item.path));
      const card = document.createElement("li");
      card.className = "stage-card";
      const name = document.createElement("div");
      name.className = "stage-name";
      name.textContent = t(`d.stage.${stage.name}`);
      const requirements = document.createElement("div");
      requirements.className = "stage-requirements";
      for (const requirement of stage.requirements) {
        const chip = document.createElement("span");
        chip.className = `requirement${missing.has(requirement) ? " missing" : ""}`;
        chip.textContent = requirement;
        requirements.append(chip);
      }
      const status = document.createElement("span");
      status.className = "status-pill";
      if (isComplete) {
        status.textContent = t("d.stageComplete");
        status.classList.add("is-success");
      } else if (isCurrent) {
        status.textContent = stage.highRisk ? t("d.currentApprovalRequired") : t("d.current");
        status.classList.add(stage.highRisk ? "is-warning" : "is-success");
      } else {
        status.textContent = stage.generated ? t("d.generated") : t("d.pending");
      }
      card.append(name, requirements, status);
      list.append(card);
    }
  }

  function renderScope() {
    const assets = qs("#scope-assets");
    const prohibited = qs("#scope-prohibited");
    assets.replaceChildren();
    prohibited.replaceChildren();
    setPill(qs("#scope-project"), state.project ? state.project.name || state.selectedProjectId : t("d.noProject"));
    const project = state.project || {};
    const target = project.target || {};
    const assetValues = Array.isArray(target.assets) ? target.assets : [];
    const prohibitedValues = Array.isArray(target.prohibited_actions) ? target.prohibited_actions : [];
    if (!assetValues.length) {
      const item = document.createElement("li");
      item.className = "empty-state";
      item.textContent = t("d.noAuthorizedAssets");
      assets.append(item);
    } else {
      for (const value of assetValues) {
        const item = document.createElement("li");
        item.textContent = value;
        assets.append(item);
      }
    }
    if (!prohibitedValues.length) {
      const item = document.createElement("li");
      item.textContent = t("d.noProhibitedActions");
      prohibited.append(item);
    } else {
      for (const value of prohibitedValues) {
        const item = document.createElement("li");
        item.textContent = value;
        prohibited.append(item);
      }
    }
  }

  function normalizePolicy(payload) {
    if (!payload || typeof payload !== "object") return {};
    return payload.policy && typeof payload.policy === "object" ? payload.policy : payload;
  }

  function renderPolicy() {
    renderProjectLabels();
    const content = qs("#policy-content");
    const boundaries = qs("#policy-boundaries");
    content.replaceChildren();
    boundaries.replaceChildren();
    if (!state.policy) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = t("d.policyNotLoaded");
      content.append(empty);
      const item = document.createElement("li");
      item.className = "empty-state";
      item.textContent = t("d.noSafetyBoundaries");
      boundaries.append(item);
      return;
    }

    const policy = normalizePolicy(state.policy);
    const values = [
      [t("d.networkMode"), policy.network_mode ?? policy.network?.mode ?? policy.network],
      [t("d.sandboxMode"), policy.sandbox_mode ?? policy.sandbox?.mode ?? policy.sandbox],
      [t("d.scope"), policy.scope ?? policy.scope_entries ?? policy.target_scope],
      [t("d.allowlist"), policy.allowlist ?? policy.allowed_hosts ?? policy.api_hosts],
      [t("d.budget"), policy.budget ?? policy.max_budget_usd],
    ];
    for (const [term, value] of values) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = displayValue(value);
      content.append(dt, dd);
    }

    const safety = policy.safety_boundaries ?? policy.security_boundaries ?? policy.boundaries;
    const items = Array.isArray(safety)
      ? safety.map((item) => String(item))
      : safety == null || safety === ""
        ? []
        : [displayValue(safety)];
    if (!items.length) {
      const item = document.createElement("li");
      item.className = "empty-state";
      item.textContent = t("d.noSafetyBoundaries");
      boundaries.append(item);
    } else {
      for (const value of items) {
        const item = document.createElement("li");
        item.textContent = value;
        boundaries.append(item);
      }
    }
  }

  async function loadPolicy() {
    renderProjectLabels();
    if (!state.selectedProjectId) {
      state.policy = null;
      renderPolicy();
      return;
    }
    try {
      state.policy = await apiFetch(API_POLICY(state.selectedProjectId));
      renderPolicy();
    } catch (error) {
      state.policy = null;
      renderPolicy();
      message("error", error.message);
    }
  }

  function renderEvidence() {
    const tbody = qs("#evidence-table-body");
    setPill(qs("#evidence-project"), state.project ? state.project.name || state.selectedProjectId : t("d.noProject"));
    if (!state.evidence.length) {
      emptyRow(tbody, 7, t("d.noEvidenceRecords"));
      return;
    }
    tbody.replaceChildren();
    for (const record of state.evidence) {
      const row = document.createElement("tr");
      const values = [record.evidence_id || record.id, record.stage, record.skill, record.tool, record.target, record.judgement, record.hash];
      values.forEach((value, index) => {
        const cell = document.createElement("td");
        cell.textContent = value == null || value === "" ? "—" : String(value);
        if (index === 6) cell.className = "hash-cell";
        row.append(cell);
      });
      tbody.append(row);
    }
  }

  function renderFindings() {
    const tbody = qs("#finding-table-body");
    setPill(qs("#finding-project"), state.project ? state.project.name || state.selectedProjectId : t("d.noProject"));
    if (!state.findings.length) {
      emptyRow(tbody, 4, t("d.noFindings"));
      return;
    }
    tbody.replaceChildren();
    for (const finding of state.findings) {
      const row = document.createElement("tr");
      const values = [finding.title, finding.severity, finding.target || finding.affected_target, finding.evidence_id || finding.evidence || "—"];
      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = value == null || value === "" ? "—" : String(value);
        row.append(cell);
      }
      tbody.append(row);
    }
  }

  function renderRetests() {
    renderProjectLabels();
    const tbody = qs("#retest-table-body");
    if (!state.retests.length) {
      emptyRow(tbody, 5, t("d.noRetests"));
      return;
    }
    tbody.replaceChildren();
    for (const retest of state.retests) {
      const row = document.createElement("tr");
      const values = [
        retest.retest_id ?? retest.id,
        retest.finding_id ?? retest.finding,
        retest.verdict,
        retest.evidence_id ?? retest.evidence,
        retest.executed_at ?? retest.created_at,
      ];
      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = value == null || value === "" ? "—" : String(value);
        row.append(cell);
      }
      tbody.append(row);
    }
  }

  function populateRetestFindings() {
    const select = qs("#retest-finding");
    const submit = qs("#retest-form button[type='submit']");
    const previous = select.value;
    select.replaceChildren();
    if (!state.findings.length) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = t("d.noFindings");
      select.append(option);
      select.disabled = true;
      if (submit) submit.disabled = true;
      return;
    }
    for (const finding of state.findings) {
      const option = document.createElement("option");
      const identity = findingIdentity(finding);
      option.value = identity;
      option.textContent = `${identity} · ${finding.title || finding.risk || t("d.unknown")}`;
      select.append(option);
    }
    select.disabled = false;
    if (submit) submit.disabled = false;
    if (previous && state.findings.some((finding) => findingIdentity(finding) === previous)) {
      select.value = previous;
    } else {
      select.selectedIndex = 0;
    }
  }

  async function loadRetests() {
    renderProjectLabels();
    if (!state.selectedProjectId) {
      state.retests = [];
      renderRetests();
      populateRetestFindings();
      return;
    }
    try {
      state.retests = normalizeRecords(await apiFetch(API_RETESTS(state.selectedProjectId)), ["retests", "records", "items"]);
      renderRetests();
      populateRetestFindings();
    } catch (error) {
      state.retests = [];
      renderRetests();
      populateRetestFindings();
      message("error", error.message);
    }
  }

  function populateStageSelects() {
    const artifactStage = qs("#artifact-stage");
    const runStage = qs("#run-stage");
    const uploadStage = qs("#artifact-upload-stage");
    const retestStage = qs("#retest-stage");
    const executable = STAGES.filter((stage) => !stage.generated);
    for (const select of [artifactStage, runStage, uploadStage]) {
      select.replaceChildren();
      for (const stage of executable) {
        const option = document.createElement("option");
        option.value = stage.name;
        option.textContent = t(`d.stage.${stage.name}`);
        select.append(option);
      }
      if (state.status && state.status.current_stage && executable.some((stage) => stage.name === state.status.current_stage)) {
        select.value = state.status.current_stage;
      }
    }
    retestStage.replaceChildren();
    for (const stage of STAGES) {
      const option = document.createElement("option");
      option.value = stage.name;
      option.textContent = t(`d.stage.${stage.name}`);
      retestStage.append(option);
    }
    if (state.status && state.status.current_stage) retestStage.value = state.status.current_stage;
    else retestStage.value = "remediation-retest";
    updateArtifactDestinations();
    updateArtifactUploadDestinations();
    updateApprovalRequirements();
    populateRetestFindings();
  }

  function updateArtifactDestinations() {
    const stageName = qs("#artifact-stage").value;
    const destination = qs("#artifact-destination");
    destination.replaceChildren();
    const stage = STAGES.find((item) => item.name === stageName);
    for (const requirement of stage ? stage.requirements : []) {
      const option = document.createElement("option");
      option.value = requirement;
      option.textContent = requirement;
      destination.append(option);
    }
  }

  function updateArtifactUploadDestinations() {
    const stageName = qs("#artifact-upload-stage").value;
    const destination = qs("#artifact-upload-destination");
    destination.replaceChildren();
    const stage = STAGES.find((item) => item.name === stageName);
    for (const requirement of stage ? stage.requirements : []) {
      const option = document.createElement("option");
      option.value = requirement;
      option.textContent = requirement;
      destination.append(option);
    }
  }

  function updateApprovalRequirements() {
    const artifactStage = qs("#artifact-stage").value;
    const runStage = qs("#run-stage").value;
    const uploadStage = qs("#artifact-upload-stage").value;
    const retestStage = qs("#retest-stage").value;
    const artifactField = qs("#artifact-approval-field");
    const artifactInput = qs("#artifact-human-approval");
    const runField = qs("#run-approval-field");
    const runInput = qs("#run-human-approval");
    const uploadField = qs("#artifact-upload-approval-field");
    const uploadInput = qs("#artifact-upload-human-approval");
    const retestField = qs("#retest-approval-field");
    const retestInput = qs("#retest-human-approval");
    const artifactRequired = HIGH_RISK_STAGES.has(artifactStage);
    const runRequired = HIGH_RISK_STAGES.has(runStage);
    const uploadRequired = HIGH_RISK_STAGES.has(uploadStage);
    const retestRequired = HIGH_RISK_STAGES.has(retestStage);
    artifactField.classList.toggle("is-hidden", !artifactRequired);
    artifactInput.required = artifactRequired;
    artifactInput.disabled = !artifactRequired;
    if (!artifactRequired) artifactInput.value = "";
    runField.classList.toggle("is-hidden", !runRequired);
    runInput.required = runRequired;
    runInput.disabled = !runRequired;
    if (!runRequired) runInput.value = "";
    uploadField.classList.toggle("is-hidden", !uploadRequired);
    uploadInput.required = uploadRequired;
    uploadInput.disabled = !uploadRequired;
    if (!uploadRequired) uploadInput.value = "";
    retestField.classList.toggle("is-hidden", !retestRequired);
    retestInput.required = retestRequired;
    retestInput.disabled = !retestRequired;
    if (!retestRequired) retestInput.value = "";
  }

  function updateArtifactUploadMode() {
    const form = qs("#artifact-upload-form");
    const mode = formValue(form, "mode", "file");
    const fileInput = qs("#artifact-upload-file");
    const contentInput = qs("#artifact-upload-content");
    const isFile = mode === "file";
    fileInput.required = isFile;
    fileInput.disabled = !isFile;
    contentInput.required = !isFile;
    contentInput.disabled = isFile;
    if (!isFile) {
      fileInput.value = "";
      const result = qs("#artifact-upload-file-result");
      result.textContent = t("d.textModeEnabled");
      result.className = "result-box scope-pending";
    } else {
      showSelectedFile(null);
    }
  }

  function formatBytes(size) {
    if (!Number.isFinite(size) || size <= 0) return "0 B";
    const units = ["B", "KiB", "MiB"];
    let value = size;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit += 1;
    }
    return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
  }

  function showSelectedFile(file) {
    const result = qs("#artifact-upload-file-result");
    if (!file) {
      result.textContent = t("d.noFileSelected");
      result.className = "result-box";
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      result.textContent = t("d.fileTooLarge", { size: formatBytes(file.size), limit: formatBytes(MAX_UPLOAD_BYTES) });
      result.className = "result-box scope-reject";
      return;
    }
    result.textContent = t("d.fileSelected", { name: file.name, size: formatBytes(file.size) });
    result.className = "result-box scope-pending";
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        const separator = result.indexOf(",");
        if (!result.startsWith("data:") || separator < 0) {
          reject(new Error(t("d.fileReadFailed")));
          return;
        }
        resolve(result.slice(separator + 1));
      };
      reader.onerror = () => reject(new Error(t("d.fileReadFailed")));
      reader.readAsDataURL(file);
    });
  }

  function setFormBusy(form, busy) {
    const submit = form.querySelector('button[type="submit"]');
    if (submit) submit.disabled = busy;
    for (const input of form.elements) input.setAttribute("aria-busy", busy ? "true" : "false");
  }

  async function loadProjects() {
    state.projects = normalizeProjects(await apiFetch(API_PROJECTS));
    renderProjects();
    state.selectedProjectId = qs("#project-select").value;
    await loadProject();
  }

  async function loadProject() {
    if (!state.selectedProjectId) {
      state.project = null;
      state.status = null;
      state.evidence = [];
      state.findings = [];
      state.policy = null;
      state.retests = [];
      state.loadedProjectId = null;
      renderOverview();
      renderStageBoard();
      renderScope();
      renderEvidence();
      renderFindings();
      renderPolicy();
      renderRetests();
      populateRetestFindings();
      renderProjectLabels();
      return;
    }
    const projectChanged = state.loadedProjectId !== state.selectedProjectId;
    state.loadedProjectId = state.selectedProjectId;
    const [project, status] = await Promise.all([
      apiFetch(API_PROJECT(state.selectedProjectId)),
      apiFetch(API_STATUS(state.selectedProjectId)),
    ]);
    state.project = project && typeof project === "object" && (project.project || project.detail) ? project.project || project.detail : project;
    state.status = status && status.status ? status.status : status;
    populateStageSelects();
    renderOverview();
    renderStageBoard();
    renderScope();
    if (projectChanged) {
      state.policy = null;
      state.retests = [];
      renderPolicy();
      renderRetests();
      if (!qs("#view-policy").classList.contains("is-hidden")) {
        loadPolicy().catch((error) => message("error", error.message));
      }
      if (!qs("#view-retests").classList.contains("is-hidden")) {
        loadRetests().catch((error) => message("error", error.message));
      }
    }
    state.evidence = normalizeRecords(await apiFetch(API_EVIDENCE(state.selectedProjectId)), ["records", "items", "evidence"]);
    state.findings = normalizeRecords(await apiFetch(API_FINDINGS(state.selectedProjectId)), ["findings", "records", "items"]);
    renderEvidence();
    renderFindings();
    populateRetestFindings();
    renderProjectLabels();
  }

  async function refreshAll() {
    clearMessage();
    try {
      await refreshSession();
      await loadProjects();
    } catch (error) {
      message("error", error.message);
    }
  }

  function showView(name) {
    for (const view of document.querySelectorAll(".app-view")) {
      view.classList.toggle("is-hidden", view.id !== `view-${name}`);
    }
    for (const link of document.querySelectorAll(".nav-link")) {
      link.classList.toggle("is-active", link.dataset.view === name);
    }
    if (name === "policy") {
      loadPolicy().catch((error) => message("error", error.message));
    }
    if (name === "retests") {
      loadRetests().catch((error) => message("error", error.message));
    }
  }

  async function submitProject(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const assets = formValue(form, "assets").split(/\n+/).map((value) => value.trim()).filter(Boolean);
    const prohibited = formValue(form, "prohibited_actions").split(/\n+/).map((value) => value.trim()).filter(Boolean);
    let payload = null;
    let start = null;
    let end = null;
    const buildPayload = () => {
      start = new Date(formValue(form, "start_time"));
      end = new Date(formValue(form, "end_time"));
      if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
        throw new Error(t("d.invalidTimes"));
      }
      if (end <= start) {
        throw new Error(t("d.windowOrder"));
      }
      return {
      name: formValue(form, "name"),
      client: formValue(form, "client"),
      target_type: formValue(form, "target_type"),
      scope: assets,
      prohibited_actions: prohibited,
      authorization_content: form.elements.authorization_content.value,
        start_time: start.toISOString(),
        end_time: end.toISOString(),
      emergency_contact: formValue(form, "emergency_contact"),
      };
    };
    try {
      setFormBusy(form, true);
      payload = buildPayload();
      const result = await apiFetch(API_PROJECTS, { method: "POST", body: payload });
      const identity = result && (projectIdentity(result) || projectIdentity(result.project));
      message("success", identity ? t("d.projectCreatedWith", { id: identity }) : t("d.projectCreated"));
      form.reset();
      await loadProjects();
      if (identity) {
        state.selectedProjectId = identity;
        qs("#project-select").value = identity;
        await loadProject();
      }
      showView("project-overview");
    } catch (error) {
      message("error", error.message);
    } finally {
      setFormBusy(form, false);
    }
  }

  async function submitScopeCheck(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const target = formValue(form, "target");
    const result = qs("#scope-check-result");
    try {
      setFormBusy(form, true);
      const payload = await apiFetch(API_SCOPE_CHECK(state.selectedProjectId), { method: "POST", body: { target } });
      const allowed = Boolean(payload && (payload.allowed ?? payload.in_scope ?? payload.valid ?? payload.passed));
      result.textContent = `${allowed ? t("d.pass") : t("d.rejected")} · ${JSON.stringify(payload)}`;
      result.className = `result-box ${allowed ? "scope-pass" : "scope-reject"}`;
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  async function submitArtifact(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const stage = formValue(form, "stage");
    const destination = formValue(form, "destination");
    const content = form.elements.content.value;
    const approval = formValue(form, "human_approval");
    const result = qs("#artifact-result");
    if (HIGH_RISK_STAGES.has(stage) && !approval) {
      result.textContent = t("d.highRiskApprovalRequired");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      setFormBusy(form, true);
      const payload = await apiFetch(API_ARTIFACTS(state.selectedProjectId), {
        method: "POST",
        body: { stage, destination, content, human_approval: approval || undefined },
      });
      result.textContent = `${t("d.pass")} · ${JSON.stringify(payload)}`;
      result.className = "result-box scope-pass";
      await loadProject();
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  async function submitArtifactUpload(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!state.selectedProjectId) {
      message("error", t("d.noProjectSelected"));
      return;
    }
    const stage = formValue(form, "stage");
    const destination = formValue(form, "destination");
    const mode = formValue(form, "mode", "file");
    const approval = formValue(form, "human_approval");
    const result = qs("#artifact-upload-result");
    if (HIGH_RISK_STAGES.has(stage) && !approval) {
      result.textContent = t("d.highRiskApprovalRequired");
      result.className = "result-box scope-reject";
      return;
    }

    try {
      setFormBusy(form, true);
      let payload = null;
      if (mode === "file") {
        const file = form.elements.file.files && form.elements.file.files[0];
        if (!file) throw new Error(t("d.noFileSelected"));
        if (file.size <= 0) throw new Error(t("errors.artifactContentEmpty"));
        if (file.size > MAX_UPLOAD_BYTES) {
          throw new Error(t("d.fileTooLarge", { size: formatBytes(file.size), limit: formatBytes(MAX_UPLOAD_BYTES) }));
        }
        const contentBase64 = await readFileAsBase64(file);
        payload = {
          stage,
          destination,
          content_base64: contentBase64,
          human_approval: approval || undefined,
        };
      } else {
        const content = form.elements.content.value;
        if (!content.trim()) throw new Error(t("errors.artifactContentEmpty"));
        payload = {
          stage,
          destination,
          content,
          human_approval: approval || undefined,
        };
      }
      const response = await apiFetch(API_ARTIFACTS(state.selectedProjectId), { method: "POST", body: payload });
      result.textContent = `${t("d.pass")} · ${JSON.stringify(response)}`;
      result.className = "result-box scope-pass";
      form.reset();
      populateStageSelects();
      updateArtifactUploadMode();
      showSelectedFile(null);
      await loadProject();
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  async function submitFinding(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = {
      title: formValue(form, "title"),
      severity: formValue(form, "severity"),
      target: formValue(form, "target"),
      evidence_id: formValue(form, "evidence_id") || undefined,
      description: formValue(form, "description"),
      remediation: formValue(form, "remediation"),
    };
    try {
      setFormBusy(form, true);
      await apiFetch(API_FINDINGS(state.selectedProjectId), { method: "POST", body: payload });
      message("success", t("d.findingCreated"));
      form.reset();
      state.findings = normalizeRecords(await apiFetch(API_FINDINGS(state.selectedProjectId)), ["findings", "records", "items"]);
      renderFindings();
    } catch (error) {
      message("error", error.message);
    } finally {
      setFormBusy(form, false);
    }
  }

  async function submitRetest(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const result = qs("#retest-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    const findingId = formValue(form, "finding_id");
    const findingExists = state.findings.some((finding) => findingIdentity(finding) === findingId);
    if (!findingId || !findingExists) {
      result.textContent = t("d.retestFindingRequired");
      result.className = "result-box scope-reject";
      return;
    }
    const stage = formValue(form, "stage");
    const approval = formValue(form, "human_approval");
    if (HIGH_RISK_STAGES.has(stage) && !approval) {
      result.textContent = t("d.highRiskApprovalRequired");
      result.className = "result-box scope-reject";
      return;
    }
    const payload = {
      finding_id: findingId,
      verdict: formValue(form, "verdict"),
      stage,
      result_summary: formValue(form, "result_summary"),
      raw_output: form.elements.raw_output.value,
      human_approval: approval || undefined,
    };
    try {
      setFormBusy(form, true);
      const response = await apiFetch(API_RETESTS(state.selectedProjectId), { method: "POST", body: payload });
      result.textContent = `${t("d.pass")} · ${JSON.stringify(response)}`;
      result.className = "result-box scope-pass";
      state.retests = normalizeRecords(await apiFetch(API_RETESTS(state.selectedProjectId)), ["retests", "records", "items"]);
      renderRetests();
      await loadProject();
      populateRetestFindings();
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  function extractJobId(payload) {
    if (!payload || typeof payload !== "object") return "";
    return String(payload.job_id ?? payload.jobId ?? payload.id ?? "");
  }

  function renderJob(payload, final = false) {
    const result = qs("#job-result");
    state.lastJob = payload;
    const status = String(payload?.status || "unknown");
    const textValue = [
      t("d.job", { id: extractJobId(payload) || "—" }),
      t("d.status", { value: status }),
      t("d.stageValue", { value: payload?.stage || "—" }),
      t("d.agentValue", { value: payload?.agent || payload?.agent_name || "—" }),
      payload?.result ? t("d.resultValue", { value: JSON.stringify(payload.result) }) : "",
      payload?.error ? t("d.errorValue", { value: payload.error }) : "",
    ].filter(Boolean).join("\n");
    result.textContent = textValue;
    result.className = `result-box ${TERMINAL_JOB_STATES.has(status) ? (String(status).match(/fail|error|cancel/) ? "scope-reject" : "scope-pass") : "scope-pending"}`;
    if (final && status.match(/complete|success/)) message("success", t("d.agentRunCompleted"));
  }

  async function pollJob(jobId, token) {
    if (token !== state.jobToken) return;
    try {
      const payload = await apiFetch(API_JOB(jobId));
      renderJob(payload, false);
      const status = String(payload?.status || "unknown");
      if (!TERMINAL_JOB_STATES.has(status)) {
        window.setTimeout(() => pollJob(jobId, token), 1000);
      } else {
        renderJob(payload, true);
        await loadProject();
      }
    } catch (error) {
      if (token === state.jobToken) {
        const result = qs("#job-result");
        result.textContent = t("d.jobPollingFailed", { message: error.message });
        result.className = "result-box scope-reject";
      }
    }
  }

  async function submitAgentRun(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const stage = formValue(form, "stage");
    const approval = formValue(form, "human_approval");
    const result = qs("#job-result");
    if (HIGH_RISK_STAGES.has(stage) && !approval) {
      result.textContent = t("d.highRiskApprovalRequired");
      result.className = "result-box scope-reject";
      return;
    }
    const payload = {
      stage,
      agent_name: formValue(form, "agent_name", "stub"),
      skill: formValue(form, "skill") || undefined,
      target: formValue(form, "target"),
      timeout_seconds: numberValue(form, "timeout_seconds", 1800),
      human_approval: approval || undefined,
    };
    try {
      setFormBusy(form, true);
      const response = await apiFetch(API_RUNS(state.selectedProjectId), { method: "POST", body: payload });
      const jobId = extractJobId(response);
      state.jobToken += 1;
      if (jobId) {
        renderJob({ ...response, status: response.status || "queued" });
        await pollJob(jobId, state.jobToken);
      } else {
        renderJob(response || { status: "unknown" }, true);
        await loadProject();
      }
      message("success", t("d.agentRunAccepted"));
    } catch (error) {
      message("error", error.message);
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  function extractReport(payload) {
    if (typeof payload === "string") return payload;
    if (!payload || typeof payload !== "object") return "";
    return String(payload.markdown ?? payload.report ?? payload.content ?? "");
  }

  function safeDownloadFilename(value, fallback) {
    let raw = String(value || "");
    try {
      raw = decodeURIComponent(raw);
    } catch (_error) {
      raw = String(value || "");
    }
    const basename = raw.split(/[\\/]/).pop() || "";
    const sanitized = basename.replace(/[^A-Za-z0-9._-]/g, "-").slice(0, 160);
    if (!sanitized || sanitized === "." || sanitized === "..") return fallback;
    return sanitized;
  }

  function reportDownloadFilename(response) {
    const fallback = `kali-claw-${String(state.selectedProjectId || "project")}-report.md`.replace(/[^A-Za-z0-9._-]/g, "-");
    const disposition = response.headers.get("Content-Disposition") || "";
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
    return safeDownloadFilename(match ? match[1] : "", fallback);
  }

  async function downloadReport() {
    const button = qs("#download-report");
    const status = qs("#report-download-status");
    const result = qs("#report-download-result");
    if (!state.selectedProjectId) {
      setPill(status, t("d.downloadFailed"), "danger");
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    let objectUrl = null;
    try {
      button.disabled = true;
      setPill(status, t("d.downloading"), "warning");
      result.textContent = t("d.requestingDownload");
      result.className = "result-box scope-pending";
      const response = await fetch(API_REPORT_DOWNLOAD(state.selectedProjectId), {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/octet-stream, application/json" },
      });
      if (!response.ok) {
        const payload = await readJson(response);
        throw new Error(backendError(extractError(payload, response)));
      }
      const blob = await response.blob();
      objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = reportDownloadFilename(response);
      document.body.append(link);
      link.click();
      link.remove();
      result.textContent = t("d.downloadStarted", { filename: link.download });
      result.className = "result-box scope-pass";
      setPill(status, t("d.downloadStartedLabel"), "success");
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
      setPill(status, t("d.downloadFailed"), "danger");
      message("error", error.message);
    } finally {
      if (objectUrl) URL.revokeObjectURL(objectUrl);
      button.disabled = false;
    }
  }

  async function generateReport() {
    const button = qs("#generate-report");
    const status = qs("#report-status");
    const preview = qs("#report-preview");
    try {
      button.disabled = true;
      setPill(status, t("d.generating"), "warning");
      preview.textContent = t("d.requestingReport");
      const payload = await apiFetch(API_REPORT(state.selectedProjectId), { method: "POST", body: {} });
      const jobId = extractJobId(payload);
      if (jobId && !extractReport(payload)) {
        setPill(status, t("d.jobRunning"), "warning");
        state.jobToken += 1;
        const token = state.jobToken;
        await pollJob(jobId, token);
        setPill(status, t("d.jobValue", { id: jobId }));
        preview.textContent = t("d.reportJobRunning");
      } else {
        const markdown = extractReport(payload);
        window.kaliClawMarkdown.renderMarkdown(preview, markdown);
        setPill(status, t("d.reportGenerated"), "success");
      }
    } catch (error) {
      setPill(status, t("d.reportFailed"), "danger");
      preview.textContent = error.message;
      message("error", error.message);
    } finally {
      button.disabled = false;
    }
  }

  function wireEvents() {
    document.querySelectorAll(".nav-link").forEach((link) => {
      link.addEventListener("click", () => showView(link.dataset.view));
    });
    document.querySelectorAll("[data-goto-view]").forEach((button) => {
      button.addEventListener("click", () => showView(button.dataset.gotoView));
    });
    qs("#refresh-all").addEventListener("click", refreshAll);
    qs("#project-select").addEventListener("change", async (event) => {
      state.selectedProjectId = event.target.value;
      try {
        await loadProject();
      } catch (error) {
        message("error", error.message);
      }
    });
    qs("#create-project-form").addEventListener("submit", submitProject);
    qs("#scope-check-form").addEventListener("submit", submitScopeCheck);
    qs("#artifact-form").addEventListener("submit", submitArtifact);
    qs("#artifact-upload-form").addEventListener("submit", submitArtifactUpload);
    qs("#finding-form").addEventListener("submit", submitFinding);
    qs("#retest-form").addEventListener("submit", submitRetest);
    qs("#agent-run-form").addEventListener("submit", submitAgentRun);
    qs("#generate-report").addEventListener("click", generateReport);
    qs("#download-report").addEventListener("click", downloadReport);
    qs("#refresh-policy").addEventListener("click", () => {
      loadPolicy().catch((error) => message("error", error.message));
    });
    qs("#artifact-stage").addEventListener("change", () => {
      updateArtifactDestinations();
      updateApprovalRequirements();
    });
    qs("#artifact-upload-mode").addEventListener("change", updateArtifactUploadMode);
    qs("#artifact-upload-stage").addEventListener("change", () => {
      updateArtifactUploadDestinations();
      updateApprovalRequirements();
    });
    qs("#artifact-upload-file").addEventListener("change", (event) => {
      showSelectedFile(event.currentTarget.files && event.currentTarget.files[0]);
    });
    qs("#retest-stage").addEventListener("change", updateApprovalRequirements);
    qs("#run-stage").addEventListener("change", updateApprovalRequirements);
    document.addEventListener("kali-claw:i18n-updated", () => {
      renderProjects();
      renderOverview();
      renderStageBoard();
      renderScope();
      renderEvidence();
      renderFindings();
      renderPolicy();
      renderRetests();
      populateStageSelects();
      if (state.lastJob) renderJob(state.lastJob, false);
    });
  }

  function initialize() {
    populateStageSelects();
    updateArtifactUploadMode();
    showSelectedFile(null);
    wireEvents();
    showView("dashboard");
    refreshAll();
  }

  document.addEventListener("DOMContentLoaded", initialize);
})();
