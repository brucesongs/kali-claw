"use strict";

(function () {
  const API_SESSION = "/api/session";
  const API_PROJECTS = "/api/projects";
  const API_PROJECT = (projectId) => `/api/projects/${encodeURIComponent(projectId)}`;
  const API_STATUS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/status`;
  const API_AUTHORIZATION_AUDIT = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/authorization/audit`;
  const API_AUTHORIZATION_AUDIT_EXPORT = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/authorization/audit/export`;
  const API_AUTHORIZATION_APPROVAL_IDENTITY = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/authorization/approval-identity`;
  const API_AUTHORIZATION_RENEW = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/authorization/renew`;
  const API_AUTHORIZATION_RENEWAL_REQUESTS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/authorization/renewal-requests`;
  const API_AUTHORIZATION_RENEWAL_DECISION = (projectId, decision) => `/api/projects/${encodeURIComponent(projectId)}/authorization/renew/${encodeURIComponent(decision)}`;
  const API_SCOPE_CHECK = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/scope-check`;
  const API_ASSET_GRAPH = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/assets/graph`;
  const API_COVERAGE = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/assets/coverage`;
  const API_COVERAGE_TASKS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/coverage/tasks`;
  const API_COVERAGE_TASK_STATUS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/coverage/tasks/status`;
  const API_POLICY = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/policy`;
  const API_EVIDENCE = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/evidence`;
  const API_EVIDENCE_DETAIL = (projectId, evidenceId) => `/api/projects/${encodeURIComponent(projectId)}/evidence/${encodeURIComponent(evidenceId)}`;
  const API_ASSET_ANCHORS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/assets/anchor`;
  const API_ARTIFACTS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/artifacts`;
  const API_ARTIFACT_BATCH = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/artifacts/batch`;
  const API_FINDINGS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/findings`;
  const API_RETESTS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/retests`;
  const API_REPORT = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/report`;
  const API_REPORTS = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/reports`;
  const API_REPORTS_DOWNLOAD = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/reports/download`;
  const API_REPORT_FILE = (projectId, filename) => `/api/projects/${encodeURIComponent(projectId)}/reports/${encodeURIComponent(filename)}`;
  const API_READ_ONLY_DELIVERY_PACKAGE = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/reports/read-only-package`;
  const API_READ_ONLY_DELIVERY_PACKAGE_DOWNLOAD = (projectId) => `/api/projects/${encodeURIComponent(projectId)}/reports/read-only-package/download`;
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
  const EVIDENCE_FAILURE_REASONS = new Map([
    ["index_missing", "d.evidenceFailureIndexMissing"],
    ["evidence_index_missing", "d.evidenceFailureIndexMissing"],
    ["hash_mismatch", "d.evidenceFailureHashMismatch"],
    ["raw_output_missing", "d.evidenceFailureRawMissing"],
    ["raw_file_missing", "d.evidenceFailureRawMissing"],
    ["raw_missing", "d.evidenceFailureRawMissing"],
    ["nonce_invalid", "d.evidenceFailureNonceInvalid"],
    ["invalid_nonce", "d.evidenceFailureNonceInvalid"],
    ["nonce_mismatch", "d.evidenceFailureNonceInvalid"],
  ]);
  const AUTHORIZATION_STATUS_LABELS = new Map([
    ["valid", "d.authorizationStatusValid"],
    ["not-yet-valid", "d.authorizationStatusNotYetValid"],
    ["expired", "d.authorizationStatusExpired"],
    ["missing", "d.authorizationStatusMissing"],
    ["invalid", "d.authorizationStatusInvalid"],
    ["invalid-window", "d.authorizationStatusInvalidWindow"],
    ["hash-mismatch", "d.authorizationStatusHashMismatch"],
  ]);
  const AUTHORIZATION_STATUS_DETAILS = new Map([
    ["valid", "d.authorizationDetailValid"],
    ["not-yet-valid", "d.authorizationDetailNotYetValid"],
    ["expired", "d.authorizationDetailExpired"],
    ["missing", "d.authorizationDetailMissing"],
    ["invalid", "d.authorizationDetailInvalid"],
    ["invalid-window", "d.authorizationDetailInvalidWindow"],
    ["hash-mismatch", "d.authorizationDetailHashMismatch"],
  ]);
  const AUTHORIZATION_STATUS_TONES = new Map([
    ["valid", "success"],
    ["not-yet-valid", "warning"],
    ["expired", "danger"],
    ["missing", "danger"],
    ["invalid", "danger"],
    ["invalid-window", "danger"],
    ["hash-mismatch", "danger"],
  ]);
  const AUTHORIZATION_MODE_LABELS = new Map([
    ["external", "d.authorizationModeExternal"],
    ["web-local", "d.authorizationModeWebLocal"],
    ["ctf", "d.authorizationModeCtf"],
    ["lab", "d.authorizationModeLab"],
    ["profile", "d.authorizationModeProfile"],
  ]);
  const AUTHORIZATION_AUDIT_EVENT_LABELS = new Map([
    ["project-created", "d.authorizationAuditEventProjectCreated"],
    ["status-observed", "d.authorizationAuditEventStatusObserved"],
    ["authorization-renewal-requested", "d.authorizationAuditEventRenewalRequested"],
    ["authorization-renewal-approved", "d.authorizationAuditEventRenewalApproved"],
    ["authorization-renewal-rejected", "d.authorizationAuditEventRenewalRejected"],
  ]);

  const state = {
    csrfToken: null,
    projects: [],
    project: null,
    status: null,
    authorizationAudit: [],
    authorizationAuditExport: null,
    authorizationAuditExportError: null,
    authorizationApprovalIdentity: null,
    authorizationApprovalIdentityValid: false,
    authorizationApprovalIdentityError: null,
    authorizationRenewal: null,
    authorizationRenewalRequests: [],
    authorizationRenewalApprovalResult: null,
    readOnlyDeliveryPackage: null,
    readOnlyDeliveryPackageError: null,
    evidence: [],
    findings: [],
    assetGraph: null,
    assetCoverage: null,
    coverageTasks: [],
    evidenceDetail: null,
    evidenceDetailError: null,
    policy: null,
    retests: [],
    reports: [],
    uploadFiles: [],
    uploadDestinations: [],
    batchResults: [],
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
    for (const id of [
      "policy-project",
      "asset-graph-project",
      "coverage-project",
      "evidence-detail-project",
      "artifact-upload-project",
      "retest-project",
      "report-download-project",
    ]) {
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

  function normalizeAuthorizationApprovalIdentity(payload) {
    if (!payload) return null;
    if (typeof payload === "string") {
      return {
        name: payload,
        keyId: "",
        keyFingerprint: "",
        algorithm: "",
        bound: true,
        valid: true,
      };
    }
    const source = payload && typeof payload === "object" ? payload : {};
    const identity = source.identity && typeof source.identity === "object" ? source.identity : source;
    const key = source.key && typeof source.key === "object" ? source.key : source;
    const bound = source.identity_bound === true
      || source.bound === true
      || identity.bound === true
      || identity.identity_bound === true;
    const valid = source.key_valid === true
      || source.valid === true
      || key.valid === true
      || key.key_valid === true;
    return {
      name: String(
        identity.name
          ?? identity.identity
          ?? identity.reviewer
          ?? source.name
          ?? "",
      ),
      keyId: String(key.key_id ?? key.id ?? source.key_id ?? source.keyId ?? ""),
      keyFingerprint: String(
        key.fingerprint
          ?? key.key_fingerprint
          ?? source.fingerprint
          ?? source.key_fingerprint
          ?? "",
      ),
      algorithm: String(key.algorithm ?? source.algorithm ?? ""),
      bound,
      valid,
    };
  }

  function renderAuthorizationApprovalIdentity() {
    const name = qs("#authorization-approval-identity-name");
    const keyId = qs("#authorization-approval-key-id");
    const keyFingerprint = qs("#authorization-approval-key-fingerprint");
    const algorithm = qs("#authorization-approval-key-algorithm");
    const status = qs("#authorization-approval-identity-status");
    if (!name || !keyId || !keyFingerprint || !algorithm || !status) return;
    const payload = state.status?.authorization_approval_identity
      ?? state.project?.authorization_approval_identity
      ?? state.authorizationApprovalIdentity;
    const identity = normalizeAuthorizationApprovalIdentity(payload);
    state.authorizationApprovalIdentity = identity;
    state.authorizationApprovalIdentityValid = Boolean(identity && identity.bound && identity.valid);
    text(name, identity?.name || "—");
    text(keyId, identity?.keyId || "—");
    text(keyFingerprint, identity?.keyFingerprint || "—");
    text(algorithm, identity?.algorithm || "—");
    setPill(
      status,
      state.authorizationApprovalIdentityValid
        ? t("d.authorizationApprovalIdentityBound")
        : identity
          ? t("d.authorizationApprovalIdentityInvalid")
          : t("d.authorizationApprovalIdentityUnknown"),
      state.authorizationApprovalIdentityValid ? "success" : "warning",
    );
    const reviewerInput = qs("#authorization-renewal-approved-by");
    if (
      state.authorizationApprovalIdentityValid
      && identity?.name
      && reviewerInput
      && !reviewerInput.value
    ) {
      reviewerInput.value = identity.name;
    }
  }

  async function loadAuthorizationApprovalIdentity() {
    const embedded = state.status?.authorization_approval_identity
      ?? state.project?.authorization_approval_identity;
    if (embedded) {
      state.authorizationApprovalIdentity = normalizeAuthorizationApprovalIdentity(embedded);
      state.authorizationApprovalIdentityError = null;
      renderAuthorizationApprovalIdentity();
      return;
    }
    if (!state.selectedProjectId) {
      state.authorizationApprovalIdentity = null;
      state.authorizationApprovalIdentityError = null;
      renderAuthorizationApprovalIdentity();
      return;
    }
    try {
      state.authorizationApprovalIdentity = normalizeAuthorizationApprovalIdentity(
        await apiFetch(API_AUTHORIZATION_APPROVAL_IDENTITY(state.selectedProjectId)),
      );
      state.authorizationApprovalIdentityError = null;
    } catch (error) {
      state.authorizationApprovalIdentity = null;
      state.authorizationApprovalIdentityError = error.message;
    }
    renderAuthorizationApprovalIdentity();
  }

  function normalizeAuthorizationLifecycle(project, status) {
    const authorization = project && typeof project === "object" && project.authorization && typeof project.authorization === "object"
      ? project.authorization
      : {};
    const source = status && typeof status === "object" ? status : {};
    const remaining = Number(
      source.authorization_remaining_seconds ?? source.authorizationRemainingSeconds,
    );
    return {
      status: String(source.authorization_status ?? source.authorizationStatus ?? ""),
      mode: String(source.authorization_mode ?? source.authorizationMode ?? authorization.mode ?? ""),
      startTime: String(
        source.authorization_start_time ??
          source.authorizationStartTime ??
          authorization.start_time ??
          "",
      ),
      endTime: String(
        source.authorization_end_time ??
          source.authorizationEndTime ??
          authorization.end_time ??
          "",
      ),
      remainingSeconds: Number.isFinite(remaining) && remaining >= 0 ? Math.floor(remaining) : null,
      warning: String(source.authorization_expiry_warning ?? source.authorizationExpiryWarning ?? ""),
    };
  }

  function authorizationLabel(status) {
    const key = AUTHORIZATION_STATUS_LABELS.get(status);
    return key ? t(key) : status || t("d.unknown");
  }

  function authorizationModeLabel(mode) {
    const key = AUTHORIZATION_MODE_LABELS.get(mode);
    return key ? t(key) : mode || t("d.unknown");
  }

  function authorizationStatusTone(status) {
    return AUTHORIZATION_STATUS_TONES.get(status) || "";
  }

  function authorizationDetail(status) {
    const key = AUTHORIZATION_STATUS_DETAILS.get(status);
    return key ? t(key) : t("d.authorizationDetailUnknown");
  }

  function formatAuthorizationTime(value) {
    if (!value) return "—";
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) return value;
    return new Intl.DateTimeFormat(i18n.language, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(parsed);
  }

  function formatAuthorizationRemaining(seconds) {
    if (seconds == null) return "—";
    const totalMinutes = Math.max(1, Math.round(seconds / 60));
    if (totalMinutes < 60) {
      return t("d.authorizationRemainingMinutes", { minutes: totalMinutes });
    }
    const hours = Math.floor(totalMinutes / 60);
    const minutes = totalMinutes % 60;
    if (!minutes) return t("d.authorizationRemainingHours", { hours });
    return t("d.authorizationRemainingHoursMinutes", { hours, minutes });
  }

  function setAuthorizationWarning(element, message) {
    if (!element) return;
    element.textContent = message || "";
    element.className = "status-pill is-warning authorization-warning";
    if (!message) element.classList.add("is-hidden");
  }

  function renderAuthorizationLifecycle() {
    const selectedSummary = state.projects.find((project) => projectIdentity(project) === state.selectedProjectId);
    const project = state.project || selectedSummary || null;
    const lifecycle = normalizeAuthorizationLifecycle(project, state.status || statusFromProject(project));
    const remaining = formatAuthorizationRemaining(lifecycle.remainingSeconds);
    const warning = lifecycle.warning === "expiring-soon"
      ? t("d.authorizationExpiringSoon", { remaining })
      : "";
    const detail = warning || authorizationDetail(lifecycle.status);

    for (const prefix of ["dashboard", "overview"]) {
      setPill(
        qs(`#${prefix}-authorization-status`),
        authorizationLabel(lifecycle.status),
        authorizationStatusTone(lifecycle.status),
      );
      setPill(qs(`#${prefix}-authorization-mode`), authorizationModeLabel(lifecycle.mode));
      setAuthorizationWarning(qs(`#${prefix}-authorization-warning`), warning);
      text(qs(`#${prefix}-authorization-start`), formatAuthorizationTime(lifecycle.startTime));
      text(qs(`#${prefix}-authorization-end`), formatAuthorizationTime(lifecycle.endTime));
      text(qs(`#${prefix}-authorization-remaining`), remaining);
      text(qs(`#${prefix}-authorization-detail`), detail);
    }
    renderAuthorizationReportBoundary();
  }

  function renderAuthorizationAudit() {
    const tbody = qs("#authorization-audit-table-body");
    if (!tbody) return;
    if (!state.selectedProjectId) {
      emptyRow(tbody, 7, t("d.noProjectSelected"));
      return;
    }
    const records = Array.isArray(state.authorizationAudit) ? state.authorizationAudit : [];
    if (!records.length) {
      emptyRow(tbody, 7, t("d.noAuthorizationAuditRecords"));
      return;
    }
    tbody.replaceChildren();
    for (const record of records) {
      const eventKey = AUTHORIZATION_AUDIT_EVENT_LABELS.get(String(record.event || ""));
      const row = document.createElement("tr");
      for (const value of [
        eventKey ? t(eventKey) : String(record.event || "—"),
        formatAuthorizationTime(String(record.observed_at || "")),
        authorizationLabel(String(record.authorization_status || "")),
        authorizationModeLabel(String(record.authorization_mode || "")),
        record.authorization_expiry_warning === "expiring-soon"
          ? t("d.authorizationExpiringSoonLabel")
          : "—",
        formatAuthorizationRemaining(
          Number.isFinite(Number(record.remaining_seconds))
            ? Number(record.remaining_seconds)
            : null,
        ),
        String(record.source || "—"),
      ]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      tbody.append(row);
    }
  }

  function authorizationRenewalLifecycle(payload) {
    const renewal = payload && typeof payload === "object"
      ? (payload.renewal_request ?? payload.renewal ?? payload)
      : {};
    const renewalRequest = payload && typeof payload === "object"
      ? (payload.renewal_request ?? null)
      : null;
    const status = payload && typeof payload === "object" ? (payload.status ?? payload) : {};
    const source = renewalRequest ?? renewal;
    return {
      ...normalizeAuthorizationLifecycle(source, status),
      auditEventId: String(
        renewal.audit_event_id
          ?? renewal.auditEventId
          ?? status.authorization_audit_event_id
          ?? "",
      ),
    };
  }

  function normalizeAuthorizationRenewal(payload, previousLifecycle) {
    const current = authorizationRenewalLifecycle(payload);
    return {
      previous: previousLifecycle,
      current,
    };
  }

  function renderAuthorizationReportBoundary() {
    const boundary = state.status?.authorization_report_boundary ?? state.project?.authorization_report_boundary;
    const backendMessage = typeof boundary === "string"
      ? boundary
      : boundary?.message ?? boundary?.detail ?? "";
    const reportReadOnly = Boolean(
      boundary?.report_read_only === true
        || state.status?.report_read_only === true,
    );
    const message = backendMessage || (reportReadOnly ? t("d.authorizationReportBoundaryExpired") : "");
    for (const element of document.querySelectorAll("[id$='-authorization-report-boundary']")) {
      element.textContent = message;
      element.classList.toggle("is-hidden", !message);
    }
    setReportReadonly(reportReadOnly);
  }

  function setReportReadonly(readonly) {
    const isReadonly = Boolean(readonly);
    document.body.classList.toggle("report-readonly-mode", isReadonly);
    document.body.dataset.authorizationReadonly = isReadonly ? "true" : "false";
    const banner = qs("#report-readonly-banner");
    if (banner) banner.classList.toggle("is-hidden", !isReadonly);
    const detail = qs("#report-readonly-detail");
    if (detail) detail.textContent = t("s.report-readonly-detail");
    for (const formId of [
      "agent-run-form",
      "retest-form",
      "artifact-form",
      "artifact-upload-form",
    ]) {
      const form = qs(`#${formId}`);
      if (!form) continue;
      form.setAttribute("aria-readonly", isReadonly ? "true" : "false");
      for (const element of form.elements) element.disabled = isReadonly;
    }
    const generateReportButton = qs("#generate-report");
    if (generateReportButton) generateReportButton.disabled = isReadonly;
    const readOnlyPackageButton = qs("#export-read-only-delivery-package");
    if (readOnlyPackageButton) readOnlyPackageButton.disabled = false;
  }

  function normalizeAuthorizationRenewalRequests() {
    const source = state.authorizationRenewalRequests ?? [];
    if (!Array.isArray(source)) return [];
    return source
      .filter((request) => request && typeof request === "object")
      .map((request) => {
        const proposed = request.proposed_authorization ?? request.renewal ?? request;
        return {
          requestId: String(request.request_id ?? request.id ?? ""),
          status: String(request.status ?? ""),
          mode: String(proposed.mode ?? proposed.authorization_mode ?? ""),
          startTime: String(proposed.start_time ?? proposed.start_time ?? ""),
          endTime: String(proposed.end_time ?? proposed.end_time ?? ""),
          requestedAt: String(request.requested_at ?? request.created_at ?? ""),
          auditEventId: String(request.audit_event_id ?? ""),
        };
      });
  }

  function renderAuthorizationRenewalRequests() {
    const tbody = qs("#authorization-renewal-request-table-body");
    if (!tbody) return;
    if (!state.selectedProjectId) {
      emptyRow(tbody, 7, t("d.noProjectSelected"));
      return;
    }
    const requests = normalizeAuthorizationRenewalRequests();
    if (!requests.length) {
      emptyRow(tbody, 7, t("d.noPendingAuthorizationRenewals"));
      return;
    }
    tbody.replaceChildren();
    for (const request of requests) {
      const row = document.createElement("tr");
      for (const value of [
        request.requestId,
        request.status,
        authorizationModeLabel(request.mode),
        formatAuthorizationTime(request.startTime),
        formatAuthorizationTime(request.endTime),
        formatAuthorizationTime(request.requestedAt),
      ]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      const actionCell = document.createElement("td");
      const group = document.createElement("div");
      group.className = "approval-button-group";
      for (const decision of ["approve", "reject"]) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = decision === "approve" ? "primary-button" : "secondary-button";
        button.dataset.requestId = request.requestId;
        button.dataset.decision = decision;
        button.disabled = request.status !== "pending" || !state.authorizationApprovalIdentityValid;
        button.textContent = decision === "approve" ? t("s.approve") : t("s.reject");
        button.addEventListener("click", submitAuthorizationRenewalApproval);
        group.append(button);
      }
      actionCell.append(group);
      row.append(actionCell);
      tbody.append(row);
    }
  }

  async function loadAuthorizationRenewalRequests() {
    if (!state.selectedProjectId) {
      state.authorizationRenewalRequests = [];
      renderAuthorizationRenewalRequests();
      return;
    }
    const payload = await apiFetch(API_AUTHORIZATION_RENEWAL_REQUESTS(state.selectedProjectId));
    const source = payload && typeof payload === "object"
      ? (payload.renewal_requests ?? payload.authorization_renewal_requests ?? [])
      : [];
    state.authorizationRenewalRequests = Array.isArray(source) ? source : [];
    renderAuthorizationRenewalRequests();
  }

  async function submitAuthorizationRenewalApproval(event) {
    const button = event.currentTarget;
    const requestId = String(button.dataset.requestId || "");
    const decision = String(button.dataset.decision || "");
    const result = qs("#authorization-renewal-approval-result");
    if (!state.selectedProjectId || !requestId || !["approve", "reject"].includes(decision)) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      button.disabled = true;
      const approvalForm = qs("#authorization-renewal-approval-form");
      const reviewer = formValue(approvalForm, "approved_by");
      const note = formValue(approvalForm, "approval_note");
      if (!reviewer) {
        throw new Error(t("d.authorizationRenewalReviewerRequired"));
      }
      if (!state.authorizationApprovalIdentityValid) {
        throw new Error(t("d.authorizationApprovalIdentityRequired"));
      }
      result.textContent = t("d.authorizationRenewalApproving");
      result.className = "result-box scope-pending";
      const payload = await apiFetch(
        API_AUTHORIZATION_RENEWAL_DECISION(state.selectedProjectId, decision),
        {
          method: "POST",
          body: {
            request_id: requestId,
            approved_by: reviewer,
            rejected_by: reviewer,
            approval_note: note || null,
            rejection_reason: note || null,
          },
        },
      );
      const renewal = payload && typeof payload === "object" ? (payload.renewal ?? payload) : {};
      const current = renewal.current ?? renewal;
      const mode = authorizationModeLabel(String(current.mode ?? ""));
      const window = `${formatAuthorizationTime(String(current.start_time ?? ""))} → ${formatAuthorizationTime(String(current.end_time ?? ""))}`;
      const auditEvent = String(renewal.audit_event_id ?? current.audit_event_id ?? "—");
      const decisionText = decision === "approve"
        ? t("d.authorizationRenewalApproved")
        : t("d.authorizationRenewalRejected");
      result.textContent = `${decisionText} · ${mode} · ${window} · ${t("s.audit-event")}: ${auditEvent}`;
      result.className = decision === "approve" ? "result-box scope-pass" : "result-box scope-reject";
      state.authorizationRenewalApprovalResult = result.textContent;
      await loadProject();
    } catch (error) {
      button.disabled = false;
      result.textContent = `${t("d.authorizationRenewalApprovalFailed")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    }
  }

  function renderAuthorizationRenewalComparison() {
    const tbody = qs("#authorization-renewal-table-body");
    if (!tbody) return;
    const currentLifecycle = normalizeAuthorizationLifecycle(state.project, state.status || statusFromProject(state.project));
    const renewal = state.authorizationRenewal;
    const previous = renewal ? renewal.previous : currentLifecycle;
    const current = renewal ? renewal.current : currentLifecycle;
    const rows = [
      { label: t("d.authorizationCurrent"), lifecycle: previous },
      { label: t("d.authorizationNew"), lifecycle: current },
    ];
    tbody.replaceChildren();
    for (const row of rows) {
      const tr = document.createElement("tr");
      for (const value of [
        row.label,
        authorizationModeLabel(row.lifecycle.mode),
        formatAuthorizationTime(row.lifecycle.startTime),
        formatAuthorizationTime(row.lifecycle.endTime),
        authorizationLabel(row.lifecycle.status),
        row.lifecycle.auditEventId || "—",
      ]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        tr.append(cell);
      }
      tbody.append(tr);
    }
  }

  function toggleAuthorizationRenewalForm() {
    const form = qs("#authorization-renewal-form");
    if (!form) return;
    form.classList.toggle("is-hidden");
    if (!form.classList.contains("is-hidden")) {
      const firstInput = form.querySelector("input");
      if (firstInput) firstInput.focus();
    }
  }

  async function submitAuthorizationRenewal(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const result = qs("#authorization-renewal-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    const start = new Date(formValue(form, "start_time"));
    const end = new Date(formValue(form, "end_time"));
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
      result.textContent = t("d.invalidTimes");
      result.className = "result-box scope-reject";
      return;
    }
    const emergencyContact = formValue(form, "emergency_contact");
    if (!emergencyContact) {
      result.textContent = t("d.authorizationRenewalContactRequired");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      setFormBusy(form, true);
      result.textContent = t("d.authorizationRenewalSubmitting");
      result.className = "result-box scope-pending";
      const previousLifecycle = normalizeAuthorizationLifecycle(
        state.project,
        state.status || statusFromProject(state.project),
      );
      const projectName = String(state.project?.name ?? state.selectedProjectId ?? "");
      const client = String(state.project?.client ?? "");
      const scope = Array.isArray(state.project?.target?.assets)
        ? state.project.target.assets.join(", ")
        : "";
      const authorizationContent = [
        "Local authorization renewal record",
        `Project: ${projectName}`,
        `Client: ${client}`,
        `Scope: ${scope}`,
        `Window: ${start.toISOString()} to ${end.toISOString()}`,
        `Emergency contact: ${emergencyContact}`,
      ].join("\n");
      const payload = await apiFetch(API_AUTHORIZATION_RENEW(state.selectedProjectId), {
        method: "POST",
        body: {
          start_time: start.toISOString(),
          end_time: end.toISOString(),
          emergency_contact: emergencyContact,
          authorization_content: authorizationContent,
        },
      });
      state.authorizationRenewal = normalizeAuthorizationRenewal(payload, previousLifecycle);
      renderAuthorizationRenewalComparison();
      result.textContent = t("d.authorizationRenewalSubmitted");
      result.className = "result-box scope-pending";
      await loadProject();
    } catch (error) {
      result.textContent = `${t("d.authorizationRenewalFailed")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  function normalizeAuthorizationAuditExport(payload) {
    const exportDocument = payload && typeof payload === "object"
      ? (payload.audit_export ?? payload)
      : {};
    const integritySource = exportDocument.integrity ?? {};
    const verificationSource = exportDocument.verification
      ?? exportDocument.signature_verification
      ?? exportDocument.signature_status
      ?? exportDocument.signature
      ?? {};
    const signatureSource = verificationSource && typeof verificationSource === "object"
      ? verificationSource
      : {};
    const integrity = integritySource && typeof integritySource === "object" ? integritySource : {};
    const signature = signatureSource && typeof signatureSource === "object" ? signatureSource : {};
    const checklistSource = exportDocument.verification_checklist
      ?? exportDocument.checklist
      ?? signature.verification_checklist
      ?? [];
    const checklist = Array.isArray(checklistSource)
      ? checklistSource.map((item) => {
          if (typeof item === "string") return { label: item, status: "" };
          if (!item || typeof item !== "object") return { label: "", status: "" };
          return {
            label: String(item.label ?? item.name ?? item.check ?? item.description ?? ""),
            status: String(item.status ?? item.result ?? item.state ?? ""),
          };
        })
      : [];
    const signatureValid = typeof signature.valid === "boolean"
      ? signature.valid
      : typeof exportDocument.signature_valid === "boolean"
      ? exportDocument.signature_valid
      : null;
    return {
      hashChainValid: typeof signature.hash_chain_valid === "boolean"
        ? signature.hash_chain_valid
        : typeof exportDocument.hash_chain_valid === "boolean"
        ? exportDocument.hash_chain_valid
        : null,
      signatureValid,
      signatureAlgorithm: String(
        signature.algorithm
          ?? integrity.algorithm
          ?? exportDocument.signature_algorithm
          ?? "",
      ),
      signedAt: String(
        signature.signed_at
          ?? exportDocument.exported_at
          ?? exportDocument.signed_at
          ?? "",
      ),
      eventCount: Number(exportDocument.event_count ?? ""),
      checklist,
    };
  }

  function triStateLabel(value, validKey, invalidKey, unknownKey) {
    if (value === true) return t(validKey);
    if (value === false) return t(invalidKey);
    return t(unknownKey);
  }

  function renderAuthorizationAuditExport() {
    const hashStatus = qs("#authorization-audit-hash-chain-status");
    const signatureStatus = qs("#authorization-audit-signature-status");
    const checklist = qs("#authorization-audit-checklist");
    if (!hashStatus || !signatureStatus || !checklist) return;
    const exportDocument = state.authorizationAuditExport;
    const hashValid = exportDocument ? exportDocument.hashChainValid : null;
    const signatureValid = exportDocument ? exportDocument.signatureValid : null;
    setPill(
      hashStatus,
      triStateLabel(
        hashValid,
        "d.authorizationAuditHashChainValid",
        "d.authorizationAuditHashChainInvalid",
        "d.authorizationAuditHashChainUnknown",
      ),
      hashValid === true ? "success" : hashValid === false ? "danger" : "warning",
    );
    setPill(
      signatureStatus,
      triStateLabel(
        signatureValid,
        "d.authorizationAuditSignatureValid",
        "d.authorizationAuditSignatureInvalid",
        "d.authorizationAuditSignatureUnknown",
      ),
      signatureValid === true ? "success" : signatureValid === false ? "danger" : "warning",
    );
    text(qs("#authorization-audit-signature-algorithm"), exportDocument?.signatureAlgorithm || "—");
    text(qs("#authorization-audit-signed-at"), formatAuthorizationTime(exportDocument?.signedAt || ""));
    text(
      qs("#authorization-audit-event-count"),
      Number.isFinite(exportDocument?.eventCount) ? exportDocument.eventCount : "—",
    );
    checklist.replaceChildren();
    if (state.authorizationAuditExportError) {
      const item = document.createElement("li");
      item.textContent = backendError(state.authorizationAuditExportError);
      checklist.append(item);
      return;
    }
    if (!exportDocument || !exportDocument.checklist.length) {
      const item = document.createElement("li");
      item.textContent = t("d.authorizationAuditChecklistEmpty");
      checklist.append(item);
      return;
    }
    for (const entry of exportDocument.checklist) {
      const item = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = entry.label || "—";
      item.append(label);
      if (entry.status) {
        const status = document.createElement("span");
        status.className = "status-pill";
        status.textContent = entry.status;
        item.append(status);
      }
      checklist.append(item);
    }
  }

  async function loadAuthorizationAuditExport() {
    if (!state.selectedProjectId) {
      state.authorizationAuditExport = null;
      state.authorizationAuditExportError = null;
      renderAuthorizationAuditExport();
      return;
    }
    try {
      state.authorizationAuditExport = normalizeAuthorizationAuditExport(
        await apiFetch(API_AUTHORIZATION_AUDIT_EXPORT(state.selectedProjectId)),
      );
      state.authorizationAuditExportError = null;
    } catch (error) {
      state.authorizationAuditExport = null;
      state.authorizationAuditExportError = error.message;
    }
    renderAuthorizationAuditExport();
  }

  function authorizationAuditMarkdown(exportPayload) {
    const exportDocument = exportPayload?.audit_export ?? exportPayload ?? {};
    const records = normalizeRecords(exportDocument, ["records"]);
    const normalized = normalizeAuthorizationAuditExport(exportPayload);
    const lines = [
      "# Authorization audit",
      `Project ID: ${String(exportPayload?.project_id ?? state.selectedProjectId ?? "—")}`,
      `Hash chain valid: ${String(exportDocument.hash_chain_valid ?? "—")}`,
      `Signature valid: ${String(normalized.signatureValid ?? "—")}`,
      `Signature algorithm: ${normalized.signatureAlgorithm || "—"}`,
      `Signed at: ${normalized.signedAt || "—"}`,
      `Event count: ${String(exportDocument.event_count ?? records.length)}`,
      "",
      "## Verification checklist",
    ];
    if (!normalized.checklist.length) {
      lines.push(`- ${t("d.authorizationAuditChecklistEmpty")}`);
    } else {
      for (const entry of normalized.checklist) {
        lines.push(`- ${entry.label || "—"}: ${entry.status || "—"}`);
      }
    }
    lines.push("", "## Audit records");
    for (const record of records) {
      lines.push(`## ${String(record.event_id ?? record.id ?? "—")}`);
      lines.push(`- Event: ${String(record.event ?? "—")}`);
      lines.push(`- Observed at: ${String(record.observed_at ?? "—")}`);
      lines.push(`- Authorization status: ${String(record.authorization_status ?? "—")}`);
      lines.push(`- Authorization mode: ${String(record.authorization_mode ?? "—")}`);
      lines.push(`- Warning: ${String(record.authorization_expiry_warning ?? "—")}`);
      lines.push(`- Remaining seconds: ${String(record.remaining_seconds ?? "—")}`);
      lines.push(`- Source: ${String(record.source ?? "—")}`);
      lines.push("");
    }
    return lines.join("\n");
  }

  function authorizationAuditVerificationGuideMarkdown(exportPayload) {
    const exportDocument = exportPayload?.audit_export ?? exportPayload ?? {};
    const records = normalizeRecords(exportDocument, ["records"]);
    const normalized = normalizeAuthorizationAuditExport(exportPayload);
    const lines = [
      "# Authorization audit offline verification",
      `Project ID: ${String(exportPayload?.project_id ?? state.selectedProjectId ?? "—")}`,
      `Hash chain valid: ${String(normalized.hashChainValid ?? "—")}`,
      `Signature valid: ${String(normalized.signatureValid ?? "—")}`,
      `Signature algorithm: ${normalized.signatureAlgorithm || "—"}`,
      `Signed at: ${normalized.signedAt || "—"}`,
      `Event count: ${String(exportDocument.event_count ?? records.length)}`,
      "",
      "## Offline verification steps",
      "1. Keep the exported JSON and the local signing key on the offline reviewer machine.",
      "2. Recompute the payload SHA-256 and compare it with the export integrity metadata.",
      "3. Verify the HMAC-SHA256 signature over the exported payload and integrity manifest.",
      "4. Validate every audit event hash-chain link from the first record to the latest record.",
      "5. Confirm the event count and the latest event ID before accepting the audit export.",
      "",
      "## Verification checklist",
    ];
    if (!normalized.checklist.length) {
      lines.push(`- ${t("d.authorizationAuditChecklistEmpty")}`);
    } else {
      for (const entry of normalized.checklist) {
        lines.push(`- ${entry.label || "—"}: ${entry.status || "—"}`);
      }
    }
    lines.push("", "## Audit records");
    for (const record of records) {
      lines.push(`### ${String(record.event_id ?? record.id ?? "—")}`);
      lines.push(`- Event: ${String(record.event ?? "—")}`);
      lines.push(`- Observed at: ${String(record.observed_at ?? "—")}`);
      lines.push(`- Authorization status: ${String(record.authorization_status ?? "—")}`);
      lines.push(`- Authorization mode: ${String(record.authorization_mode ?? "—")}`);
      lines.push(`- Warning: ${String(record.authorization_expiry_warning ?? "—")}`);
      lines.push(`- Remaining seconds: ${String(record.remaining_seconds ?? "—")}`);
      lines.push(`- Source: ${String(record.source ?? "—")}`);
      lines.push("");
    }
    return lines.join("\n");
  }

  function triggerAuthorizationAuditDownload(blob, filename) {
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
  }

  async function downloadAuthorizationAuditExport(format) {
    const result = qs("#authorization-audit-export-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      result.textContent = t("d.authorizationAuditExporting");
      result.className = "result-box scope-pending";
      const exportPayload = await apiFetch(API_AUTHORIZATION_AUDIT_EXPORT(state.selectedProjectId));
      const normalized = normalizeAuthorizationAuditExport(exportPayload);
      state.authorizationAuditExport = normalized;
      state.authorizationAuditExportError = null;
      renderAuthorizationAuditExport();
      if (normalized.hashChainValid === false || normalized.signatureValid === false) {
        throw new Error(t("d.authorizationAuditVerificationFailed"));
      }
      const isJson = format === "json";
      const content = isJson
        ? JSON.stringify(exportPayload, null, 2)
        : authorizationAuditMarkdown(exportPayload);
      const blob = new Blob([content], { type: isJson ? "application/json" : "text/markdown" });
      const filename = `authorization-audit.${isJson ? "json" : "md"}`;
      triggerAuthorizationAuditDownload(blob, filename);
      result.textContent = t("d.authorizationAuditExported", { format: isJson ? "JSON" : "Markdown" });
      result.className = "result-box scope-pass";
    } catch (error) {
      result.textContent = `${t("d.authorizationAuditExportFailed")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    }
  }

  async function downloadAuthorizationAuditVerificationGuide() {
    const result = qs("#authorization-audit-export-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      result.textContent = t("d.authorizationAuditGuideExporting");
      result.className = "result-box scope-pending";
      const exportPayload = state.authorizationAuditExportError
        ? null
        : await apiFetch(API_AUTHORIZATION_AUDIT_EXPORT(state.selectedProjectId));
      if (!exportPayload) {
        throw new Error(t("d.authorizationAuditGuideEmpty"));
      }
      const normalized = normalizeAuthorizationAuditExport(exportPayload);
      state.authorizationAuditExport = normalized;
      state.authorizationAuditExportError = null;
      renderAuthorizationAuditExport();
      if (normalized.hashChainValid === false || normalized.signatureValid === false) {
        throw new Error(t("d.authorizationAuditVerificationFailed"));
      }
      const content = authorizationAuditVerificationGuideMarkdown(exportPayload);
      const blob = new Blob([content], { type: "text/markdown" });
      triggerAuthorizationAuditDownload(blob, "authorization-audit-verification-guide.md");
      result.textContent = t("d.authorizationAuditGuideExported");
      result.className = "result-box scope-pass";
    } catch (error) {
      result.textContent = `${t("d.authorizationAuditGuideExportFailed")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    }
  }

  function normalizeRecords(payload, keys = ["records", "items", "findings", "evidence"]) {
    if (Array.isArray(payload)) return payload;
    if (!payload || typeof payload !== "object") return [];
    for (const key of keys) {
      if (Array.isArray(payload[key])) return payload[key];
    }
    return [];
  }

  function safeProjectPath(value) {
    const raw = String(value ?? "").replace(/^file:\/\//, "");
    if (!raw) return "—";
    if (/^(?:[A-Za-z]:)?[\\/]/.test(raw)) {
      return raw.split(/[\\/]/).filter(Boolean).pop() || "—";
    }
    return raw;
  }

  function normalizeBatchResults(payload) {
    const records = normalizeRecords(payload, ["results", "artifacts", "items", "records"]);
    return records.map((record, index) => {
      const artifact = record && typeof record.artifact === "object" ? record.artifact : {};
      const error = record && (record.error ?? record.message ?? record.detail);
      let success = !error;
      if (record && typeof record === "object") {
        if (typeof record.success === "boolean") success = record.success;
        else if (typeof record.ok === "boolean") success = record.ok;
        else if (record.status === "failed" || record.status === "error") success = false;
        else if (record.status === "success" || record.status === "complete") success = !error;
      }
      return {
        filename: String(record?.filename ?? record?.name ?? artifact.filename ?? `file-${index + 1}`).split(/[\\/]/).pop() || `file-${index + 1}`,
        success,
        artifactPath: safeProjectPath(record?.artifact_path ?? record?.path ?? artifact.path ?? artifact.artifact_path ?? "—"),
        sha256: String(record?.sha256 ?? record?.hash ?? artifact.sha256 ?? artifact.hash ?? "—"),
        evidenceId: String(record?.evidence_id ?? record?.evidence ?? artifact.evidence_id ?? artifact.evidence ?? "—"),
        error: error == null ? "" : String(error),
      };
    });
  }

  function normalizeReportFiles(payload) {
    return normalizeRecords(payload, ["reports", "files", "items", "records"])
      .map((report) => {
        const rawFilename = String(report?.filename ?? report?.name ?? report?.path ?? "");
        return {
          filename: rawFilename.split(/[\\/]/).pop() || "",
          size: report?.size ?? report?.size_bytes ?? "",
          sha256: String(report?.sha256 ?? report?.hash ?? "—"),
          updatedAt: String(report?.updated_at ?? report?.modified_at ?? report?.generated_at ?? "—"),
        };
      })
      .filter((report) => report.filename);
  }

  function normalizeAssetGraph(payload) {
    const document = payload?.asset_graph ?? payload?.graph ?? payload;
    if (!document || typeof document !== "object") return null;
    const nodes = normalizeRecords(document, ["assets", "nodes", "items"]).map((asset) => ({
      assetId: String(asset?.asset_id ?? asset?.id ?? ""),
      type: String(asset?.type ?? "—"),
      value: String(asset?.value ?? asset?.name ?? "—"),
      parentId: String(asset?.parent_id ?? asset?.parent ?? "—"),
      inScope: Boolean(asset?.in_scope ?? asset?.inScope),
      anchors: normalizeRecords(asset, ["anchors", "records", "items"]),
    }));
    const rawEdges = normalizeRecords(document, ["edges", "relations"]);
    const edges = rawEdges.length
      ? rawEdges.map((edge) => ({
          from: String(edge?.from ?? edge?.source ?? edge?.parent_id ?? "—"),
          to: String(edge?.to ?? edge?.target ?? edge?.asset_id ?? "—"),
          relation: String(edge?.relation ?? edge?.type ?? "parent-child"),
        }))
      : nodes
          .filter((node) => node.parentId && node.parentId !== "—")
          .map((node) => ({
            from: node.parentId,
            to: node.assetId,
            relation: "parent-child",
          }));
    return {
      nodes: nodes.filter((node) => node.assetId),
      edges,
      anchors: normalizeRecords(document, ["anchors", "asset_anchors"]),
    };
  }

  function normalizeAssetCoverage(payload) {
    const document = payload?.coverage ?? payload;
    if (!document || typeof document !== "object") return null;
    return {
      coveragePercent: document.coverage_percent ?? document.coveragePercent ?? null,
      numerator: document.numerator ?? 0,
      denominator: document.denominator ?? 0,
      untestedEndpoints: normalizeRecords(document, ["untested_endpoints", "untestedEndpoints", "uncovered_endpoints"]).map((item) => ({
        assetId: String(item?.asset_id ?? item?.assetId ?? item ?? ""),
        value: typeof item === "object" ? String(item?.value ?? item?.endpoint ?? "—") : String(item ?? "—"),
      })).filter((item) => item.assetId),
      countsByType: document.counts_by_type ?? document.countsByType ?? {},
      outOfScopeAssets: document.out_of_scope_assets ?? 0,
      outOfScopeEndpoints: document.out_of_scope_endpoints ?? 0,
      anchorCount: document.anchor_count ?? 0,
      anchoredOutOfScopeAssetIds: normalizeRecords(document, ["anchored_out_of_scope_asset_ids", "anchoredOutOfScopeAssetIds"]).map((item) => String(item)),
      danglingAnchorAssetIds: normalizeRecords(document, ["dangling_anchor_asset_ids", "danglingAnchorAssetIds"]).map((item) => String(item)),
      remediationTasks: normalizeRemediationTasks(document),
    };
  }

  function normalizeRemediationTasks(document) {
    const tasks = normalizeRecords(document, [
      "remediation_tasks",
      "remediationTasks",
      "coverage_tasks",
      "coverageTasks",
      "tasks",
    ]);
    return tasks
      .map((task) => {
        if (typeof task === "string") {
          return {
            taskId: "—",
            assetId: task,
            endpoint: "—",
            status: "—",
            action: "—",
            requiredEvidenceType: "—",
          };
        }
        const item = task && typeof task === "object" ? task : {};
        return {
          taskId: String(item.task_id ?? item.taskId ?? item.id ?? "—"),
          assetId: String(item.asset_id ?? item.assetId ?? item.asset ?? "—"),
          endpoint: String(item.endpoint ?? item.value ?? item.target ?? "—"),
          status: String(item.status ?? item.state ?? "—"),
          reason: String(item.reason ?? item.note ?? "—"),
          action: String(
            item.recommended_action ?? item.recommendedAction ?? item.suggested_action ?? item.suggestedAction ?? item.action ?? "—",
          ),
          requiredEvidenceType: String(
            item.required_evidence_type ??
              item.requiredEvidenceType ??
              item.evidence_type ??
              item.evidenceType ??
              "—",
          ),
        };
      })
      .filter((task) => task.assetId !== "—" || task.endpoint !== "—" || task.taskId !== "—");
  }

  function evidenceFailureReason(code) {
    if (typeof code !== "string" || !code.trim()) return "";
    const normalized = code.trim().toLowerCase().replace(/[\s-]+/g, "_");
    const key = EVIDENCE_FAILURE_REASONS.get(normalized);
    return key ? t(key) : code;
  }

  function normalizeEvidenceFailure(payload) {
    if (!payload || typeof payload !== "object") return null;
    const status = String(payload.read_status ?? payload.readStatus ?? payload.status ?? "");
    const code = String(
      payload.failure_reason ??
        payload.failureReason ??
        payload.error_code ??
        payload.errorCode ??
        payload.error ??
        "",
    );
    const detail = String(payload.failure_detail ?? payload.failureDetail ?? payload.message ?? "");
    const failed = /fail|error|invalid|missing|mismatch/i.test(status) || Boolean(code);
    if (!failed) return null;
    return { status, code, detail };
  }

  function normalizeEvidenceDetail(payload) {
    const record = payload?.record ?? payload?.evidence ?? payload;
    const safeRecord = record && typeof record === "object" ? record : {};
    return {
      record: safeRecord,
      framedOutput: String(payload?.framed_output ?? payload?.framedOutput ?? ""),
      boundaryNonce: String(payload?.boundary_nonce ?? payload?.boundaryNonce ?? ""),
      integrity: String(payload?.integrity ?? ""),
      readStatus: String(payload?.read_status ?? payload?.readStatus ?? payload?.status ?? ""),
      failure: normalizeEvidenceFailure(payload),
    };
  }

  function formatPercent(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return "—";
    return `${number.toFixed(1)}%`;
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
      emptyRow(tbody, 5, t("d.noProjects"));
      state.project = null;
      state.status = null;
      state.authorizationAudit = [];
      state.authorizationAuditExport = null;
      state.authorizationAuditExportError = null;
      state.authorizationApprovalIdentity = null;
      state.authorizationApprovalIdentityValid = false;
      state.authorizationApprovalIdentityError = null;
      state.authorizationRenewal = null;
      state.authorizationRenewalApprovalResult = null;
      state.readOnlyDeliveryPackage = null;
      state.readOnlyDeliveryPackageError = null;
      state.authorizationRenewalRequests = [];
      state.authorizationRenewalRequests = [];
      renderAuthorizationLifecycle();
      renderAuthorizationAuditExport();
      renderAuthorizationRenewalRequests();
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
      const lifecycle = normalizeAuthorizationLifecycle(project, status);
      for (const value of [
        project.name || projectIdentity(project),
        project.client || "—",
        status.current_stage || project.current_stage || "—",
        authorizationLabel(lifecycle.status),
        authorizationModeLabel(lifecycle.mode),
      ]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      tbody.append(row);
    }
    text(qs("#metric-projects"), state.projects.length);
    renderAuthorizationLifecycle();
  }

  function renderOverview() {
    const content = qs("#overview-content");
    setPill(qs("#overview-project"), state.project ? state.project.name || state.selectedProjectId : t("d.noProject"));
    renderAuthorizationLifecycle();
    renderAuthorizationAudit();
    renderAuthorizationAuditExport();
    renderAuthorizationApprovalIdentity();
    renderAuthorizationRenewalRequests();
    renderAuthorizationRenewalComparison();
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

  function fallbackCoverageFromGraph(graph) {
    if (!graph) return null;
    const endpoints = graph.nodes.filter((node) => node.type === "endpoint");
    const inScope = endpoints.filter((node) => node.inScope);
    const anchoredIds = new Set(graph.anchors.map((anchor) => String(anchor?.asset_id ?? anchor?.assetId ?? "")));
    const tested = inScope.filter((node) => anchoredIds.has(node.assetId));
    const known = new Map(graph.nodes.map((node) => [node.assetId, node]));
    return {
      coveragePercent: inScope.length ? (tested.length / inScope.length) * 100 : null,
      numerator: tested.length,
      denominator: inScope.length,
      untestedEndpoints: inScope
        .filter((node) => !anchoredIds.has(node.assetId))
        .map((node) => ({ assetId: node.assetId, value: node.value })),
      countsByType: {},
      outOfScopeAssets: graph.nodes.filter((node) => !node.inScope).length,
      outOfScopeEndpoints: endpoints.length - inScope.length,
      anchorCount: graph.anchors.length,
      anchoredOutOfScopeAssetIds: [...anchoredIds].filter((assetId) => {
        const node = known.get(assetId);
        return node ? !node.inScope : false;
      }),
      danglingAnchorAssetIds: [...anchoredIds].filter((assetId) => !known.has(assetId)),
    };
  }

  function renderAssetGraph() {
    renderProjectLabels();
    const nodeBody = qs("#asset-node-table-body");
    const edgeBody = qs("#asset-edge-table-body");
    const graph = state.assetGraph;
    const coverage = state.assetCoverage ?? fallbackCoverageFromGraph(graph);
    if (!graph) {
      emptyRow(nodeBody, 6, t("d.noAssetGraph"));
      emptyRow(edgeBody, 3, t("d.noEdges"));
      text(qs("#metric-asset-nodes"), 0);
      text(qs("#metric-asset-edges"), 0);
      text(qs("#metric-asset-coverage"), "—");
      text(qs("#metric-asset-out-of-scope-anchors"), 0);
      populateAssetAnchorAssets();
      return;
    }
    nodeBody.replaceChildren();
    for (const node of graph.nodes) {
      const row = document.createElement("tr");
      const values = [
        node.assetId,
        node.type,
        node.value,
        node.parentId,
        node.inScope ? t("d.inScope") : t("d.outOfScope"),
        node.anchors.length,
      ];
      for (const value of values) {
        const cell = document.createElement("td");
        cell.textContent = String(value);
        row.append(cell);
      }
      nodeBody.append(row);
    }
    if (!graph.nodes.length) emptyRow(nodeBody, 6, t("d.noAssetGraph"));

    edgeBody.replaceChildren();
    for (const edge of graph.edges) {
      const row = document.createElement("tr");
      for (const value of [edge.from, edge.to, edge.relation]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      edgeBody.append(row);
    }
    if (!graph.edges.length) emptyRow(edgeBody, 3, t("d.noEdges"));

    text(qs("#metric-asset-nodes"), graph.nodes.length);
    text(qs("#metric-asset-edges"), graph.edges.length);
    text(qs("#metric-asset-coverage"), coverage ? formatPercent(coverage.coveragePercent) : "—");
    text(qs("#metric-asset-out-of-scope-anchors"), coverage ? coverage.anchoredOutOfScopeAssetIds.length : 0);
    populateAssetAnchorAssets();
  }

  function renderCoverage() {
    renderProjectLabels();
    const coverage = state.assetCoverage ?? fallbackCoverageFromGraph(state.assetGraph);
    const untestedBody = qs("#coverage-untested-table-body");
    const dimensionBody = qs("#coverage-dimension-table-body");
    const remediationBody = qs("#coverage-remediation-table-body");
    const remediationCount = qs("#coverage-remediation-count");
    const suggestions = qs("#coverage-suggestions");
    suggestions.replaceChildren();
    if (!coverage) {
      text(qs("#metric-coverage-percent"), "—");
      text(qs("#metric-coverage-denominator"), 0);
      text(qs("#metric-coverage-numerator"), 0);
      text(qs("#metric-coverage-untested"), 0);
      emptyRow(untestedBody, 3, t("d.noCoverage"));
      emptyRow(dimensionBody, 5, t("d.noAssetGraph"));
      emptyRow(remediationBody, 6, t("d.noCoverageRemediationTasks"));
      setPill(remediationCount, t("d.coverageRemediationTaskCount", { count: 0 }), "success");
      const item = document.createElement("li");
      item.textContent = t("d.coverageSuggestionNoGraph");
      suggestions.append(item);
      return;
    }
    text(qs("#metric-coverage-percent"), formatPercent(coverage.coveragePercent));
    text(qs("#metric-coverage-denominator"), coverage.denominator);
    text(qs("#metric-coverage-numerator"), coverage.numerator);
    text(qs("#metric-coverage-untested"), coverage.untestedEndpoints.length);
    const remediationTasks = coverage.remediationTasks || [];
    setPill(
      remediationCount,
      t("d.coverageRemediationTaskCount", { count: remediationTasks.length }),
      remediationTasks.length ? "warning" : "success",
    );

    untestedBody.replaceChildren();
    for (const endpoint of coverage.untestedEndpoints) {
      const row = document.createElement("tr");
      for (const value of [endpoint.assetId, endpoint.value, t("d.coverageNextStepTestAndAnchor")]) {
        const cell = document.createElement("td");
        cell.textContent = String(value);
        row.append(cell);
      }
      untestedBody.append(row);
    }
    if (!coverage.untestedEndpoints.length) {
      emptyRow(untestedBody, 3, t("d.noUncoveredEndpoints"));
    }

    remediationBody.replaceChildren();
    for (const task of remediationTasks) {
      const row = document.createElement("tr");
      for (const value of [
        task.taskId,
        task.assetId,
        task.endpoint,
        task.status,
        task.action,
        task.requiredEvidenceType,
      ]) {
        const cell = document.createElement("td");
        cell.textContent = String(value || "—");
        row.append(cell);
      }
      remediationBody.append(row);
    }
    if (!remediationTasks.length) {
      emptyRow(remediationBody, 6, t("d.noCoverageRemediationTasks"));
    }

    dimensionBody.replaceChildren();
    const graph = state.assetGraph;
    if (graph) {
      const types = [...new Set(graph.nodes.map((node) => node.type))].sort();
      for (const assetType of types) {
        const nodes = graph.nodes.filter((node) => node.type === assetType);
        const inScope = nodes.filter((node) => node.inScope);
        const anchored = inScope.filter((node) => node.anchors.length > 0);
        const row = document.createElement("tr");
        for (const value of [
          assetType,
          nodes.length,
          inScope.length,
          anchored.length,
          inScope.length ? formatPercent((anchored.length / inScope.length) * 100) : "—",
        ]) {
          const cell = document.createElement("td");
          cell.textContent = String(value);
          row.append(cell);
        }
        dimensionBody.append(row);
      }
    }
    if (!dimensionBody.children.length) {
      emptyRow(dimensionBody, 5, t("d.noAssetGraph"));
    }

    const suggestionKeys = [];
    if (!state.assetGraph) suggestionKeys.push("d.coverageSuggestionNoGraph");
    if (coverage.untestedEndpoints.length) {
      suggestionKeys.push("d.coverageSuggestionTestEndpoint");
    } else if (coverage.denominator) {
      suggestionKeys.push("d.coverageSuggestionMaintain");
    } else {
      suggestionKeys.push("d.coverageSuggestionDeriveEndpoints");
    }
    if (coverage.anchoredOutOfScopeAssetIds.length || coverage.danglingAnchorAssetIds.length) {
      suggestionKeys.push("d.coverageSuggestionReviewAnchors");
    }
    for (const key of suggestionKeys) {
      const item = document.createElement("li");
      item.textContent = t(key, {
        count: coverage.untestedEndpoints.length,
        outOfScope: coverage.anchoredOutOfScopeAssetIds.length,
        dangling: coverage.danglingAnchorAssetIds.length,
      });
      suggestions.append(item);
    }
  }

  function renderEvidenceDetail() {
    renderProjectLabels();
    const metadata = qs("#evidence-detail-metadata");
    const output = qs("#evidence-detail-output");
    const nonce = qs("#evidence-detail-nonce");
    const integrity = qs("#evidence-detail-integrity");
    const readStatus = qs("#evidence-detail-read-status");
    metadata.replaceChildren();
    const detail = state.evidenceDetail;
    if (!detail) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = t("d.evidenceDetailNotLoaded");
      metadata.append(empty);
      output.textContent = t("d.untrustedOutputNotLoaded");
      output.className = "untrusted-output";
      nonce.textContent = "—";
      setPill(integrity, t("d.notLoaded"), "warning");
      if (state.evidenceDetailError) {
        setPill(readStatus, t("d.evidenceReadFailed"), "danger");
        renderEvidenceFailure(state.evidenceDetailError.message);
      } else {
        setPill(readStatus, t("d.notLoaded"), "warning");
        renderEvidenceFailure("");
      }
      return;
    }
    const record = detail.record;
    const values = [
      [t("d.evidenceId"), record.evidence_id ?? record.id],
      [t("d.stage"), record.stage],
      [t("d.skill"), record.skill],
      [t("d.tool"), record.tool],
      [t("d.target"), record.target],
      [t("d.judgement"), record.judgement],
      [t("d.integrity"), detail.integrity],
      [t("d.rawOutputPath"), safeProjectPath(record.raw_output_path)],
    ];
    for (const [term, value] of values) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = value == null || value === "" ? "—" : String(value);
      metadata.append(dt, dd);
    }
    output.textContent = detail.framedOutput || t("d.untrustedOutputNotLoaded");
    output.className = "untrusted-output";
    nonce.textContent = detail.boundaryNonce || "—";
    const verified = detail.integrity === "verified";
    setPill(integrity, verified ? t("d.verified") : t("d.integrityUnknown"), verified ? "success" : "warning");
    if (detail.failure) {
      setPill(readStatus, t("d.evidenceReadFailed"), "danger");
      const reason = evidenceFailureReason(detail.failure.code);
      const message = reason && detail.failure.detail
        ? t("d.evidenceFailureWithDetail", { reason, detail: detail.failure.detail })
        : reason || detail.failure.detail || t("d.evidenceReadUnknownFailure");
      renderEvidenceFailure(message);
    } else {
      setPill(readStatus, t("d.evidenceReadSuccess"), "success");
      renderEvidenceFailure("");
    }
  }

  function renderEvidenceFailure(message) {
    const element = qs("#evidence-failure-result");
    if (!element) return;
    element.textContent = message || t("d.evidenceReadNoFailure");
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

  async function loadAssetGraph() {
    renderAssetGraph();
    if (!state.selectedProjectId) {
      state.assetGraph = null;
      renderAssetGraph();
      return;
    }
    try {
      state.assetGraph = normalizeAssetGraph(await apiFetch(API_ASSET_GRAPH(state.selectedProjectId)));
      renderAssetGraph();
    } catch (error) {
      state.assetGraph = null;
      renderAssetGraph();
      message("error", error.message);
    }
  }

  async function loadCoverage() {
    renderCoverage();
    if (!state.selectedProjectId) {
      state.assetCoverage = null;
      state.coverageTasks = [];
      renderCoverage();
      renderCoverageTasks();
      return;
    }
    try {
      state.assetCoverage = normalizeAssetCoverage(await apiFetch(API_COVERAGE(state.selectedProjectId)));
      state.coverageTasks = normalizeRemediationTasks(
        await apiFetch(API_COVERAGE_TASKS(state.selectedProjectId)),
      );
      renderCoverage();
      renderCoverageTasks();
    } catch (error) {
      state.assetCoverage = null;
      state.coverageTasks = [];
      renderCoverage();
      renderCoverageTasks();
      message("error", error.message);
    }
  }

  function renderCoverageTasks() {
    const body = qs("#coverage-task-table-body");
    const count = qs("#coverage-task-count");
    const project = qs("#coverage-tasks-project");
    setPill(project, state.selectedProjectId || t("d.noProject"), state.selectedProjectId ? "success" : "warning");
    body.replaceChildren();
    const tasks = state.coverageTasks || [];
    for (const task of tasks) {
      const row = document.createElement("tr");
      for (const value of [task.taskId, task.assetId, task.endpoint, task.status, task.reason, task.action]) {
        const cell = document.createElement("td");
        cell.textContent = String(value || "—");
        row.append(cell);
      }
      body.append(row);
    }
    if (!tasks.length) {
      emptyRow(body, 6, t("d.noCoverageRemediationTasks"));
    }
    setPill(count, t("d.coverageRemediationTaskCount", { count: tasks.length }), tasks.length ? "warning" : "success");
  }

  async function submitCoverageTask(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const result = qs("#coverage-task-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    const assetId = formValue(form, "asset_id");
    const reason = formValue(form, "reason");
    const action = formValue(form, "action");
    if (!assetId) {
      result.textContent = t("d.assetAnchorFieldsRequired");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      setFormBusy(form, true);
      const payload = { asset_id: assetId };
      if (reason) payload.reason = reason;
      if (action) payload.action = action;
      const response = await apiFetch(API_COVERAGE_TASKS(state.selectedProjectId), {
        method: "POST",
        body: payload,
      });
      const created = Boolean(response?.created);
      const taskId = String(response?.task?.task_id ?? response?.task?.id ?? "");
      result.textContent = created
        ? t("d.coverageTaskCreated", { id: taskId })
        : t("d.coverageTaskAlreadyExists", { id: taskId });
      result.className = "result-box scope-pass";
      await loadCoverage();
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  async function submitCoverageTaskStatus(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const result = qs("#coverage-task-status-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    const taskId = formValue(form, "task_id");
    const status = formValue(form, "status");
    const note = formValue(form, "note");
    if (!taskId || !status) {
      result.textContent = t("d.assetAnchorFieldsRequired");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      setFormBusy(form, true);
      const payload = { task_id: taskId, status };
      if (note) payload.note = note;
      const response = await apiFetch(API_COVERAGE_TASK_STATUS(state.selectedProjectId), {
        method: "POST",
        body: payload,
      });
      const updatedStatus = String(response?.task?.status ?? status);
      result.textContent = t("d.coverageTaskStatusUpdated", { status: updatedStatus });
      result.className = "result-box scope-pass";
      await loadCoverage();
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
    }
  }

  async function loadEvidenceDetail(evidenceId) {
    renderEvidenceDetail();
    state.evidenceDetailError = null;
    if (!state.selectedProjectId) {
      state.evidenceDetail = null;
      state.authorizationAudit = [];
      renderEvidenceDetail();
      return;
    }
    const identifier = String(evidenceId ?? qs("#evidence-detail-id").value ?? "").trim();
    if (!identifier) {
      state.evidenceDetail = null;
      renderEvidenceDetail();
      return;
    }
    try {
      state.evidenceDetail = normalizeEvidenceDetail(
        await apiFetch(API_EVIDENCE_DETAIL(state.selectedProjectId, identifier)),
      );
      state.evidenceDetailError = null;
      renderEvidenceDetail();
    } catch (error) {
      state.evidenceDetail = null;
      const failureMessage = evidenceFailureReason(error.message) || error.message;
      state.evidenceDetailError = { message: failureMessage };
      renderEvidenceDetail();
      message("error", failureMessage);
    }
  }

  async function openEvidenceDetail(evidenceId) {
    qs("#evidence-detail-id").value = evidenceId;
    showView("evidence-detail");
  }

  function renderEvidence() {
    const tbody = qs("#evidence-table-body");
    setPill(qs("#evidence-project"), state.project ? state.project.name || state.selectedProjectId : t("d.noProject"));
    if (!state.evidence.length) {
      emptyRow(tbody, 8, t("d.noEvidenceRecords"));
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
      const action = document.createElement("td");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary-button";
      button.textContent = t("d.view");
      button.addEventListener("click", () => {
        openEvidenceDetail(String(record.evidence_id || record.id || "")).catch((error) => message("error", error.message));
      });
      action.append(button);
      row.append(action);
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

  function populateAssetAnchorAssets() {
    const select = qs("#asset-anchor-asset");
    const submit = qs("#asset-anchor-form button[type='submit']");
    const previous = select.value;
    select.replaceChildren();
    const nodes = state.assetGraph?.nodes || [];
    if (!nodes.length) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = t("d.noAssets");
      select.append(option);
      select.disabled = true;
      if (submit) submit.disabled = true;
      return;
    }
    for (const node of nodes) {
      const option = document.createElement("option");
      option.value = node.assetId;
      option.textContent = `${node.assetId} · ${node.type} · ${node.value}`;
      select.append(option);
    }
    select.disabled = false;
    if (submit) submit.disabled = false;
    if (previous && nodes.some((node) => node.assetId === previous)) {
      select.value = previous;
    } else {
      select.selectedIndex = 0;
    }
  }

  function updateAssetAnchorRecordPlaceholder() {
    const input = qs("#asset-anchor-record-id");
    input.placeholder = qs("#asset-anchor-record-type").value === "evidence"
      ? t("d.evidenceIdPlaceholder")
      : t("d.findingIdPlaceholder");
  }

  function populateAssetAnchorRecordIds() {
    const list = qs("#asset-anchor-record-options");
    const recordType = qs("#asset-anchor-record-type").value;
    list.replaceChildren();
    const records = recordType === "evidence" ? state.evidence : state.findings;
    for (const record of records) {
      const identity = recordType === "evidence"
        ? String(record.evidence_id ?? record.id ?? "")
        : findingIdentity(record);
      if (!identity) continue;
      const option = document.createElement("option");
      option.value = identity;
      option.textContent = record.title || record.tool || identity;
      list.append(option);
    }
  }

  async function submitAssetAnchor(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const result = qs("#asset-anchor-result");
    if (!state.selectedProjectId) {
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    const assetId = formValue(form, "asset_id");
    const recordType = formValue(form, "record_type");
    const recordId = formValue(form, "record_id");
    const note = formValue(form, "note");
    if (!assetId || !recordType || !recordId) {
      result.textContent = t("d.assetAnchorFieldsRequired");
      result.className = "result-box scope-reject";
      return;
    }
    try {
      setFormBusy(form, true);
      const payload = {
        asset_id: assetId,
        record_type: recordType,
        record_id: recordId,
        note: note || undefined,
      };
      if (recordType === "evidence") payload.evidence_id = recordId;
      else payload.finding_id = recordId;
      const response = await apiFetch(API_ASSET_ANCHORS(state.selectedProjectId), {
        method: "POST",
        body: payload,
      });
      const anchor = response?.anchor ?? response;
      const created = response?.created ?? true;
      result.textContent = created
        ? t("d.assetAnchorCreated", { id: String(anchor?.record_id ?? recordId) })
        : t("d.assetAnchorAlreadyExists", { id: String(anchor?.record_id ?? recordId) });
      result.className = "result-box scope-pass";
      await Promise.all([loadAssetGraph(), loadCoverage()]);
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
    } finally {
      setFormBusy(form, false);
      if (!state.assetGraph?.nodes.length) {
        const submit = form.querySelector('button[type="submit"]');
        if (submit) submit.disabled = true;
      }
    }
  }

  function renderReports() {
    renderProjectLabels();
    const tbody = qs("#report-list-table-body");
    if (!tbody) return;
    if (!state.reports.length) {
      emptyRow(tbody, 5, t("d.noReportFiles"));
      return;
    }
    tbody.replaceChildren();
    for (const report of state.reports) {
      const row = document.createElement("tr");
      const filename = document.createElement("td");
      filename.textContent = report.filename;
      const size = document.createElement("td");
      const sizeNumber = Number(report.size);
      size.textContent = report.size !== "" && Number.isFinite(sizeNumber) ? formatBytes(sizeNumber) : "—";
      const sha = document.createElement("td");
      sha.className = "hash-cell";
      sha.textContent = report.sha256;
      const updatedAt = document.createElement("td");
      updatedAt.textContent = report.updatedAt;
      const action = document.createElement("td");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary-button";
      button.textContent = t("d.download");
      button.addEventListener("click", () => {
        downloadReportFile(report.filename).catch((error) => message("error", error.message));
      });
      action.append(button);
      row.append(filename, size, sha, updatedAt, action);
      tbody.append(row);
    }
  }

  async function loadReports() {
    renderProjectLabels();
    if (!state.selectedProjectId) {
      state.reports = [];
      renderReports();
      return;
    }
    try {
      state.reports = normalizeReportFiles(await apiFetch(API_REPORTS(state.selectedProjectId)));
      renderReports();
    } catch (error) {
      state.reports = [];
      renderReports();
      message("error", error.message);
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
    renderSelectedUploadFiles();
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

  function updateArtifactUploadMode(clearResults = true) {
    const form = qs("#artifact-upload-form");
    const mode = formValue(form, "mode", "file");
    const fileInput = qs("#artifact-upload-file");
    const contentInput = qs("#artifact-upload-content");
    const isFile = mode === "file";
    if (clearResults) {
      state.batchResults = [];
      renderBatchResults(state.batchResults);
    }
    fileInput.required = isFile;
    fileInput.disabled = !isFile;
    contentInput.required = !isFile;
    contentInput.disabled = isFile;
    if (!isFile) {
      fileInput.value = "";
      state.uploadFiles = [];
      state.uploadDestinations = [];
      const result = qs("#artifact-upload-file-result");
      result.textContent = t("d.textModeEnabled");
      result.className = "result-box scope-pending";
      renderSelectedUploadFiles();
    } else {
      showSelectedFiles(fileInput.files);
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

  function currentUploadRequirements() {
    const stageName = qs("#artifact-upload-stage").value;
    const stage = STAGES.find((item) => item.name === stageName);
    return stage ? stage.requirements : [];
  }

  function renderSelectedUploadFiles() {
    const tbody = qs("#artifact-upload-file-table-body");
    if (!tbody) return;
    const requirements = currentUploadRequirements();
    const files = state.uploadFiles;
    if (!files.length) {
      emptyRow(tbody, 4, t("d.noFilesSelected"));
      return;
    }
    tbody.replaceChildren();
    const defaultDestination = qs("#artifact-upload-destination").value;
    files.forEach((file, index) => {
      const previous = state.uploadDestinations[index];
      const destination = requirements.includes(previous)
        ? previous
        : requirements[index] || requirements[0] || defaultDestination;
      state.uploadDestinations[index] = destination;

      const row = document.createElement("tr");
      const nameCell = document.createElement("td");
      nameCell.textContent = file.name;
      const sizeCell = document.createElement("td");
      sizeCell.textContent = formatBytes(file.size);
      const destinationCell = document.createElement("td");
      const destinationSelect = document.createElement("select");
      destinationSelect.className = "batch-destination";
      destinationSelect.dataset.fileIndex = String(index);
      for (const requirement of requirements) {
        const option = document.createElement("option");
        option.value = requirement;
        option.textContent = requirement;
        destinationSelect.append(option);
      }
      destinationSelect.disabled = !requirements.length;
      destinationSelect.value = destination;
      destinationSelect.addEventListener("change", () => {
        state.uploadDestinations[index] = destinationSelect.value;
      });
      destinationCell.append(destinationSelect);
      const statusCell = document.createElement("td");
      statusCell.textContent = file.size <= 0
        ? t("d.fileEmpty")
        : file.size > MAX_UPLOAD_BYTES
          ? t("d.fileTooLarge", { size: formatBytes(file.size), limit: formatBytes(MAX_UPLOAD_BYTES) })
          : t("d.ready");
      row.append(nameCell, sizeCell, destinationCell, statusCell);
      tbody.append(row);
    });
  }

  function showSelectedFile(file) {
    showSelectedFiles(file ? [file] : []);
  }

  function showSelectedFiles(files) {
    const result = qs("#artifact-upload-file-result");
    const selected = Array.from(files || []);
    state.uploadFiles = selected;
    state.uploadDestinations = selected.map((_, index) => state.uploadDestinations[index] || "");
    if (!selected.length) {
      result.textContent = t("d.noFileSelected");
      result.className = "result-box";
      renderSelectedUploadFiles();
      return;
    }
    const invalid = selected.filter((file) => file.size <= 0 || file.size > MAX_UPLOAD_BYTES);
    result.textContent = invalid.length
      ? t("d.someFilesInvalid", { count: String(invalid.length) })
      : t("d.filesSelected", { count: String(selected.length) });
    result.className = invalid.length ? "result-box scope-reject" : "result-box scope-pending";
    renderSelectedUploadFiles();
  }

  function renderBatchResults(results) {
    const tbody = qs("#artifact-upload-result-table-body");
    if (!results.length) {
      emptyRow(tbody, 5, t("d.noUploadResult"));
      return;
    }
    tbody.replaceChildren();
    for (const result of results) {
      const row = document.createElement("tr");
      const filename = document.createElement("td");
      filename.textContent = result.filename;
      const status = document.createElement("td");
      status.textContent = result.success ? t("d.pass") : result.error || t("d.rejected");
      status.className = result.success ? "status-pill is-success" : "status-pill is-danger";
      const path = document.createElement("td");
      path.textContent = result.artifactPath;
      const sha = document.createElement("td");
      sha.className = "hash-cell";
      sha.textContent = result.sha256;
      const evidence = document.createElement("td");
      evidence.textContent = result.evidenceId;
      row.append(filename, status, path, sha, evidence);
      tbody.append(row);
    }
  }

  function selectedBatchDestinations() {
    const destinations = Array.from(document.querySelectorAll("#artifact-upload-file-table-body .batch-destination")).map((select) => select.value);
    if (destinations.length !== state.uploadFiles.length) {
      return state.uploadFiles.map((_, index) => state.uploadDestinations[index] || "");
    }
    return destinations;
  }

  function batchFilesAreValid() {
    return state.uploadFiles.length > 0 && state.uploadFiles.every((file) => file.size > 0 && file.size <= MAX_UPLOAD_BYTES);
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
      state.authorizationAudit = [];
      state.authorizationAuditExport = null;
      state.authorizationAuditExportError = null;
      state.authorizationRenewal = null;
      state.authorizationRenewalApprovalResult = null;
      state.evidence = [];
      state.findings = [];
      state.assetGraph = null;
      state.assetCoverage = null;
      state.evidenceDetail = null;
      state.policy = null;
      state.retests = [];
      state.reports = [];
      state.uploadFiles = [];
      state.uploadDestinations = [];
      state.batchResults = [];
      state.loadedProjectId = null;
      renderOverview();
      renderAuthorizationAuditExport();
      renderAuthorizationApprovalIdentity();
      renderAuthorizationRenewalRequests();
      renderReadOnlyDeliveryPackage();
      renderStageBoard();
      renderScope();
      renderEvidence();
      renderFindings();
      populateAssetAnchorRecordIds();
      renderAssetGraph();
      renderCoverage();
      renderEvidenceDetail();
      renderPolicy();
      renderRetests();
      renderReports();
      renderBatchResults(state.batchResults);
      renderSelectedUploadFiles();
      populateRetestFindings();
      renderProjectLabels();
      return;
    }
    const projectChanged = state.loadedProjectId !== state.selectedProjectId;
    if (projectChanged) {
      state.authorizationRenewal = null;
      state.authorizationRenewalApprovalResult = null;
    }
    state.loadedProjectId = state.selectedProjectId;
    const [project, status] = await Promise.all([
      apiFetch(API_PROJECT(state.selectedProjectId)),
      apiFetch(API_STATUS(state.selectedProjectId)),
    ]);
    state.project = project && typeof project === "object" && (project.project || project.detail) ? project.project || project.detail : project;
    state.status = status && status.status ? status.status : status;
    await loadAuthorizationApprovalIdentity();
    state.authorizationAudit = normalizeRecords(
      await apiFetch(API_AUTHORIZATION_AUDIT(state.selectedProjectId)),
      ["records"],
    );
    await loadAuthorizationRenewalRequests();
    await loadAuthorizationAuditExport();
    populateStageSelects();
    renderOverview();
    renderStageBoard();
    renderScope();
    if (projectChanged) {
      state.policy = null;
      state.assetGraph = null;
      state.assetCoverage = null;
      state.evidenceDetail = null;
      state.retests = [];
      state.reports = [];
      state.uploadFiles = [];
      state.uploadDestinations = [];
      state.batchResults = [];
      renderPolicy();
      renderAssetGraph();
      renderCoverage();
      renderEvidenceDetail();
      renderRetests();
      renderReports();
      renderBatchResults(state.batchResults);
      renderSelectedUploadFiles();
      if (!qs("#view-policy").classList.contains("is-hidden")) {
        loadPolicy().catch((error) => message("error", error.message));
      }
      if (!qs("#view-asset-graph").classList.contains("is-hidden")) {
        loadAssetGraph().catch((error) => message("error", error.message));
      }
      if (!qs("#view-coverage").classList.contains("is-hidden")) {
        loadCoverage().catch((error) => message("error", error.message));
      }
      if (!qs("#view-evidence-detail").classList.contains("is-hidden")) {
        loadEvidenceDetail().catch((error) => message("error", error.message));
      }
      if (!qs("#view-retests").classList.contains("is-hidden")) {
        loadRetests().catch((error) => message("error", error.message));
      }
    }
    if (!qs("#view-report-download").classList.contains("is-hidden")) {
      loadReports().catch((error) => message("error", error.message));
      loadReadOnlyDeliveryPackage().catch((error) => message("error", error.message));
    }
    state.evidence = normalizeRecords(await apiFetch(API_EVIDENCE(state.selectedProjectId)), ["records", "items", "evidence"]);
    state.findings = normalizeRecords(await apiFetch(API_FINDINGS(state.selectedProjectId)), ["findings", "records", "items"]);
    renderEvidence();
    renderFindings();
    populateAssetAnchorRecordIds();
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
    if (name === "asset-graph") {
      loadAssetGraph().catch((error) => message("error", error.message));
    }
    if (name === "coverage") {
      loadCoverage().catch((error) => message("error", error.message));
    }
    if (name === "coverage-tasks") {
      loadCoverage().catch((error) => message("error", error.message));
    }
    if (name === "evidence-detail") {
      loadEvidenceDetail().catch((error) => message("error", error.message));
    }
    if (name === "retests") {
      loadRetests().catch((error) => message("error", error.message));
    }
    if (name === "report-download") {
      loadReports().catch((error) => message("error", error.message));
      loadReadOnlyDeliveryPackage().catch((error) => message("error", error.message));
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
      const name = formValue(form, "name");
      const client = formValue(form, "client");
      const emergencyContact = formValue(form, "emergency_contact");
      const authorizationContent = [
        "Local authorization record",
        `Project: ${name}`,
        `Client: ${client}`,
        `Scope: ${assets.join(", ")}`,
        `Window: ${start.toISOString()} to ${end.toISOString()}`,
        `Emergency contact: ${emergencyContact}`,
      ].join("\n");
      return {
      name,
      client,
      target_type: formValue(form, "target_type"),
      scope: assets,
      prohibited_actions: prohibited,
      authorization_content: authorizationContent,
      start_time: start.toISOString(),
      end_time: end.toISOString(),
      emergency_contact: emergencyContact,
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
    const resultTable = qs("#artifact-upload-result-table-body");
    if (mode === "file") showSelectedFiles(form.elements.file.files);
    if (HIGH_RISK_STAGES.has(stage) && !approval) {
      result.textContent = t("d.highRiskApprovalRequired");
      result.className = "result-box scope-reject";
      state.batchResults = state.uploadFiles.map((file) => ({
        filename: file.name,
        success: false,
        artifactPath: "—",
        sha256: "—",
        evidenceId: "—",
        error: t("d.highRiskApprovalRequired"),
      }));
      renderBatchResults(state.batchResults);
      return;
    }

    try {
      setFormBusy(form, true);
      let payload = null;
      let uploadFiles = [];
      if (mode === "file") {
        uploadFiles = state.uploadFiles;
        const invalidCount = uploadFiles.filter((file) => file.size <= 0 || file.size > MAX_UPLOAD_BYTES).length;
        if (!batchFilesAreValid()) throw new Error(t("d.someFilesInvalid", { count: String(invalidCount || uploadFiles.length) }));
        const destinations = selectedBatchDestinations();
        if (destinations.some((destination) => !destination)) throw new Error(t("d.batchDestinationRequired"));
        if (new Set(destinations).size !== destinations.length) throw new Error(t("d.duplicateBatchDestination"));
        const artifacts = [];
        for (let index = 0; index < uploadFiles.length; index += 1) {
          const file = uploadFiles[index];
          const contentBase64 = await readFileAsBase64(file);
          artifacts.push({
            filename: file.name,
            destination: destinations[index],
            content_base64: contentBase64,
          });
        }
        payload = {
          stage,
          artifacts,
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
      const response = await apiFetch(
        mode === "file"
          ? API_ARTIFACT_BATCH(state.selectedProjectId)
          : API_ARTIFACTS(state.selectedProjectId),
        { method: "POST", body: payload },
      );
      const batchResults = mode === "file" ? normalizeBatchResults(response) : normalizeBatchResults([response]);
      state.batchResults = batchResults;
      renderBatchResults(batchResults);
      const successCount = batchResults.filter((item) => item.success).length;
      result.textContent = t("d.batchUploadSummary", {
        success: String(successCount),
        total: String(batchResults.length),
      });
      result.className = successCount === batchResults.length && batchResults.length > 0
        ? "result-box scope-pass"
        : "result-box scope-reject";
      form.reset();
      state.uploadFiles = [];
      state.uploadDestinations = [];
      populateStageSelects();
      updateArtifactUploadMode(false);
      renderSelectedUploadFiles();
      await loadProject();
    } catch (error) {
      result.textContent = `${t("d.rejected")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
      if (mode === "file" && state.uploadFiles.length) {
        state.batchResults = state.uploadFiles.map((file) => ({
          filename: file.name,
          success: false,
          artifactPath: "—",
          sha256: "—",
          evidenceId: "—",
          error: error.message,
        }));
        renderBatchResults(state.batchResults);
      } else {
        emptyRow(resultTable, 5, t("d.noUploadResult"));
      }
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

  async function submitEvidenceDetail(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const evidenceId = formValue(form, "evidence_id");
    if (!evidenceId) {
      message("error", t("d.evidenceIdRequired"));
      return;
    }
    try {
      setFormBusy(form, true);
      await loadEvidenceDetail(evidenceId);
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

  function reportDownloadFilename(response, fallbackName = "report.md") {
    const fallback = safeDownloadFilename(
      fallbackName,
      `kali-claw-${String(state.selectedProjectId || "project")}-report.md`.replace(/[^A-Za-z0-9._-]/g, "-"),
    );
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
      const response = await fetch(API_REPORTS_DOWNLOAD(state.selectedProjectId), {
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
      if (!link.download.toLowerCase().endsWith(".zip")) {
        link.download = safeDownloadFilename(
          `kali-claw-${String(state.selectedProjectId || "project")}-reports.zip`,
          link.download,
        );
      }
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

  async function downloadReportFile(filename) {
    const status = qs("#report-download-status");
    const result = qs("#report-download-result");
    if (!state.selectedProjectId) {
      setPill(status, t("d.downloadFailed"), "danger");
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    const safeFilename = safeDownloadFilename(filename, "");
    if (!safeFilename) throw new Error(t("d.invalidReportFilename"));
    let objectUrl = null;
    try {
      setPill(status, t("d.downloading"), "warning");
      result.textContent = t("d.requestingDownload");
      result.className = "result-box scope-pending";
      const response = await fetch(API_REPORT_FILE(state.selectedProjectId, safeFilename), {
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
      link.download = safeFilename;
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
      throw error;
    } finally {
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    }
  }

  function normalizeReadOnlyDeliveryPackage(payload) {
    if (!payload || typeof payload !== "object") return null;
    const source = payload.package ?? payload.read_only_package ?? payload;
    const filesSource = normalizeRecords(source, [
      "files",
      "manifest",
      "file_manifest",
      "items",
    ]);
    const files = filesSource
      .map((file) => {
        if (!file || typeof file !== "object") return null;
        return {
          filename: String(file.filename ?? file.name ?? "—"),
          size: Number(file.size ?? file.size_bytes ?? file.bytes ?? ""),
          sha256: String(file.sha256 ?? file.hash ?? file.digest ?? "—"),
          updatedAt: String(file.updated_at ?? file.modified_at ?? file.timestamp ?? ""),
          signatureValid: typeof file.signature_valid === "boolean"
            ? file.signature_valid
            : null,
        };
      })
      .filter(Boolean);
    const signatureSource = source.signature
      ?? source.integrity
      ?? source.verification
      ?? source.signature_status
      ?? {};
    const signature = signatureSource && typeof signatureSource === "object" ? signatureSource : {};
    return {
      files,
      fileCount: Number(source.file_count ?? files.length),
      hashChainValid: typeof source.hash_chain_valid === "boolean"
        ? source.hash_chain_valid
        : typeof signature.hash_chain_valid === "boolean"
          ? signature.hash_chain_valid
          : null,
      signatureValid: typeof signature.valid === "boolean"
        ? signature.valid
        : typeof source.signature_valid === "boolean"
          ? source.signature_valid
          : null,
      signatureAlgorithm: String(
        signature.algorithm
          ?? source.signature_algorithm
          ?? signature.integrity?.algorithm
          ?? "",
      ),
      signedAt: String(
        signature.signed_at
          ?? source.signed_at
          ?? signature.exported_at
          ?? "",
      ),
    };
  }

  function renderReadOnlyDeliveryPackage() {
    const status = qs("#read-only-delivery-package-status");
    const hashStatus = qs("#read-only-delivery-package-hash-status");
    const signatureStatus = qs("#read-only-delivery-package-signature-status");
    const signatureAlgorithm = qs("#read-only-delivery-package-signature-algorithm");
    const signedAt = qs("#read-only-delivery-package-signed-at");
    const fileCount = qs("#read-only-delivery-package-file-count");
    const tbody = qs("#read-only-delivery-package-file-table-body");
    if (
      !status
      || !hashStatus
      || !signatureStatus
      || !signatureAlgorithm
      || !signedAt
      || !fileCount
      || !tbody
    ) {
      return;
    }
    const packageDocument = state.readOnlyDeliveryPackage;
    if (state.readOnlyDeliveryPackageError) {
      setPill(status, t("d.readOnlyDeliveryPackageUnavailable"), "danger");
    } else if (!packageDocument) {
      setPill(status, t("d.readOnlyDeliveryPackageEmpty"), "warning");
    } else {
      setPill(status, t("d.readOnlyDeliveryPackageReady"), "success");
    }
    const hashValid = packageDocument ? packageDocument.hashChainValid : null;
    const signatureValid = packageDocument ? packageDocument.signatureValid : null;
    setPill(
      hashStatus,
      triStateLabel(
        hashValid,
        "d.authorizationAuditHashChainValid",
        "d.authorizationAuditHashChainInvalid",
        "d.authorizationAuditHashChainUnknown",
      ),
      hashValid === true ? "success" : hashValid === false ? "danger" : "warning",
    );
    setPill(
      signatureStatus,
      triStateLabel(
        signatureValid,
        "d.authorizationAuditSignatureValid",
        "d.authorizationAuditSignatureInvalid",
        "d.authorizationAuditSignatureUnknown",
      ),
      signatureValid === true ? "success" : signatureValid === false ? "danger" : "warning",
    );
    text(signatureAlgorithm, packageDocument?.signatureAlgorithm || "—");
    text(signedAt, formatAuthorizationTime(packageDocument?.signedAt || ""));
    text(fileCount, Number.isFinite(packageDocument?.fileCount) ? packageDocument.fileCount : "—");
    if (!state.selectedProjectId) {
      emptyRow(tbody, 5, t("d.noProjectSelected"));
      return;
    }
    if (!packageDocument || !packageDocument.files.length) {
      emptyRow(tbody, 5, t("d.readOnlyDeliveryPackageNoFiles"));
      return;
    }
    tbody.replaceChildren();
    for (const file of packageDocument.files) {
      const row = document.createElement("tr");
      for (const value of [
        file.filename,
        Number.isFinite(file.size) ? formatBytes(file.size) : "—",
        file.sha256,
        formatAuthorizationTime(file.updatedAt),
        triStateLabel(
          file.signatureValid,
          "d.authorizationAuditSignatureValid",
          "d.authorizationAuditSignatureInvalid",
          "d.authorizationAuditSignatureUnknown",
        ),
      ]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      tbody.append(row);
    }
  }

  async function loadReadOnlyDeliveryPackage() {
    if (!state.selectedProjectId) {
      state.readOnlyDeliveryPackage = null;
      state.readOnlyDeliveryPackageError = null;
      renderReadOnlyDeliveryPackage();
      return;
    }
    try {
      state.readOnlyDeliveryPackage = normalizeReadOnlyDeliveryPackage(
        await apiFetch(API_READ_ONLY_DELIVERY_PACKAGE(state.selectedProjectId)),
      );
      state.readOnlyDeliveryPackageError = null;
    } catch (error) {
      state.readOnlyDeliveryPackage = null;
      state.readOnlyDeliveryPackageError = error.message;
    }
    renderReadOnlyDeliveryPackage();
  }

  function readOnlyDeliveryPackageDownloadFilename(response) {
    const fallback = safeDownloadFilename(
      `kali-claw-${String(state.selectedProjectId || "project")}-read-only-package.zip`,
      "kali-claw-read-only-package.zip",
    );
    const disposition = response.headers.get("Content-Disposition") || "";
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
    return safeDownloadFilename(match ? match[1] : "", fallback);
  }

  async function downloadReadOnlyDeliveryPackage() {
    const button = qs("#export-read-only-delivery-package");
    const status = qs("#read-only-delivery-package-status");
    const result = qs("#read-only-delivery-package-result");
    if (!state.selectedProjectId) {
      setPill(status, t("d.readOnlyDeliveryPackageExportFailed"), "danger");
      result.textContent = t("d.noProjectSelected");
      result.className = "result-box scope-reject";
      return;
    }
    let objectUrl = null;
    try {
      button.disabled = true;
      setPill(status, t("d.readOnlyDeliveryPackageExporting"), "warning");
      result.textContent = t("d.readOnlyDeliveryPackageExporting");
      result.className = "result-box scope-pending";
      const response = await fetch(API_READ_ONLY_DELIVERY_PACKAGE_DOWNLOAD(state.selectedProjectId), {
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
      link.download = readOnlyDeliveryPackageDownloadFilename(response);
      if (!link.download.toLowerCase().endsWith(".zip")) {
        link.download = safeDownloadFilename(
          `kali-claw-${String(state.selectedProjectId || "project")}-read-only-package.zip`,
          link.download,
        );
      }
      document.body.append(link);
      link.click();
      link.remove();
      result.textContent = t("d.readOnlyDeliveryPackageExported", { filename: link.download });
      result.className = "result-box scope-pass";
      setPill(status, t("d.readOnlyDeliveryPackageExportedLabel"), "success");
    } catch (error) {
      result.textContent = `${t("d.readOnlyDeliveryPackageExportFailed")} · ${backendError(error.message)}`;
      result.className = "result-box scope-reject";
      setPill(status, t("d.readOnlyDeliveryPackageExportFailed"), "danger");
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
      await loadReports();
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
    qs("#show-authorization-renewal").addEventListener("click", toggleAuthorizationRenewalForm);
    qs("#authorization-renewal-form").addEventListener("submit", submitAuthorizationRenewal);
    qs("#export-authorization-audit-json").addEventListener("click", () => downloadAuthorizationAuditExport("json"));
    qs("#export-authorization-audit-markdown").addEventListener("click", () => downloadAuthorizationAuditExport("markdown"));
    qs("#export-authorization-audit-verification-guide").addEventListener("click", downloadAuthorizationAuditVerificationGuide);
    qs("#create-project-form").addEventListener("submit", submitProject);
    qs("#scope-check-form").addEventListener("submit", submitScopeCheck);
    qs("#asset-anchor-form").addEventListener("submit", submitAssetAnchor);
    qs("#coverage-task-form").addEventListener("submit", submitCoverageTask);
    qs("#coverage-task-status-form").addEventListener("submit", submitCoverageTaskStatus);
    qs("#evidence-detail-form").addEventListener("submit", submitEvidenceDetail);
    qs("#artifact-form").addEventListener("submit", submitArtifact);
    qs("#artifact-upload-form").addEventListener("submit", submitArtifactUpload);
    qs("#finding-form").addEventListener("submit", submitFinding);
    qs("#retest-form").addEventListener("submit", submitRetest);
    qs("#agent-run-form").addEventListener("submit", submitAgentRun);
    qs("#generate-report").addEventListener("click", generateReport);
    qs("#download-report").addEventListener("click", downloadReport);
    qs("#refresh-read-only-delivery-package").addEventListener("click", () => {
      loadReadOnlyDeliveryPackage().catch((error) => message("error", error.message));
    });
    qs("#export-read-only-delivery-package").addEventListener("click", downloadReadOnlyDeliveryPackage);
    qs("#refresh-reports").addEventListener("click", () => {
      loadReports().catch((error) => message("error", error.message));
    });
    qs("#refresh-policy").addEventListener("click", () => {
      loadPolicy().catch((error) => message("error", error.message));
    });
    qs("#refresh-asset-graph").addEventListener("click", () => {
      loadAssetGraph().catch((error) => message("error", error.message));
    });
    qs("#refresh-coverage").addEventListener("click", () => {
      loadCoverage().catch((error) => message("error", error.message));
    });
    qs("#refresh-coverage-tasks").addEventListener("click", () => {
      loadCoverage().catch((error) => message("error", error.message));
    });
    qs("#asset-anchor-record-type").addEventListener("change", () => {
      updateAssetAnchorRecordPlaceholder();
      populateAssetAnchorRecordIds();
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
      showSelectedFiles(event.currentTarget.files);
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
      renderAssetGraph();
      renderCoverage();
      renderCoverageTasks();
      renderEvidenceDetail();
      renderPolicy();
      renderRetests();
      renderReports();
      renderBatchResults(state.batchResults);
      populateStageSelects();
      renderSelectedUploadFiles();
      if (state.lastJob) renderJob(state.lastJob, false);
    });
  }

  function initialize() {
    populateStageSelects();
    updateAssetAnchorRecordPlaceholder();
    updateArtifactUploadMode();
    showSelectedFile(null);
    wireEvents();
    showView("dashboard");
    refreshAll();
  }

  document.addEventListener("DOMContentLoaded", initialize);
})();
