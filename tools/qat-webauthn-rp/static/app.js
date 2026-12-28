"use strict";

const $ = (id) => document.getElementById(id);

const state = {
  busy: false,
  assertion: null,
  demoContext: null,
  registryCount: 0,
  webauthnAvailable: Boolean(
    window.PublicKeyCredential &&
      navigator.credentials &&
      typeof navigator.credentials.create === "function" &&
      typeof navigator.credentials.get === "function"
  ),
};

const APPROVAL_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

function b64urlToBuffer(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid base64url value from server");
  }
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4 !== 0) {
    base64 += "=";
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToB64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function apiFetch(path, { method = "GET", body } = {}) {
  const init = { method, cache: "no-store", headers: {} };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const response = await fetch(path, init);
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (_error) {
    data = null;
  }
  if (!response.ok) {
    const detail = data && data.error ? data.error : null;
    const error = new Error(detail ? detail.message : `HTTP ${response.status}`);
    error.code = detail ? detail.code : `http_${response.status}`;
    error.status = response.status;
    error.details = detail ? detail.details : null;
    throw error;
  }
  return data;
}

function errorText(error) {
  if (!error) {
    return "Unknown error";
  }
  const bits = [];
  if (error.name && error.name !== "Error") {
    bits.push(error.name);
  }
  if (error.code) {
    bits.push(error.code);
  }
  if (error.status) {
    bits.push(`HTTP ${error.status}`);
  }
  return bits.length ? `${error.message} [${bits.join(" · ")}]` : String(error.message || error);
}

function setStatus(element, message, kind = "") {
  element.textContent = message;
  element.className = `status${kind ? ` ${kind}` : ""}`;
}

function showNotice(element, message, kind = "") {
  element.textContent = message;
  element.className = `notice${kind ? ` ${kind}` : ""}`;
}

function showCode(element, value, visible) {
  if (visible) {
    element.textContent = value;
    element.classList.remove("hidden");
  } else {
    element.textContent = "";
    element.classList.add("hidden");
  }
}

function decodeCreationOptions(options) {
  return {
    challenge: b64urlToBuffer(options.challenge),
    rp: options.rp,
    user: {
      ...options.user,
      id: b64urlToBuffer(options.user.id),
    },
    pubKeyCredParams: options.pubKeyCredParams,
    timeout: options.timeout,
    attestation: options.attestation,
    authenticatorSelection: options.authenticatorSelection,
    excludeCredentials: (options.excludeCredentials || []).map((item) => ({
      type: item.type,
      id: b64urlToBuffer(item.id),
      ...(item.transports ? { transports: item.transports } : {}),
    })),
  };
}

function decodeRequestOptions(options) {
  return {
    challenge: b64urlToBuffer(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification,
    allowCredentials: (options.allowCredentials || []).map((item) => ({
      type: item.type,
      id: b64urlToBuffer(item.id),
      ...(item.transports ? { transports: item.transports } : {}),
    })),
  };
}

function registrationCredentialToJson(credential) {
  const transports =
    typeof credential.response.getTransports === "function"
      ? credential.response.getTransports()
      : undefined;
  const response = {
    clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
    attestationObject: bufferToB64url(credential.response.attestationObject),
  };
  if (Array.isArray(transports)) {
    response.transports = transports;
  }
  return {
    id: credential.id,
    rawId: bufferToB64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults:
      typeof credential.getClientExtensionResults === "function"
        ? credential.getClientExtensionResults()
        : {},
    response,
  };
}

function assertionCredentialToQatJson(credential) {
  return {
    credential_id_b64url: bufferToB64url(credential.rawId),
    client_data_json_b64url: bufferToB64url(credential.response.clientDataJSON),
    authenticator_data_b64url: bufferToB64url(credential.response.authenticatorData),
    signature_b64url: bufferToB64url(credential.response.signature),
  };
}

function updateButtons() {
  const digest = $("approvalDigest").value.trim();
  const digestValid = APPROVAL_DIGEST_RE.test(digest);
  $("registerBtn").disabled = state.busy || !state.webauthnAvailable;
  $("loadDemoBtn").disabled = state.busy;
  $("assertBtn").disabled =
    state.busy || !state.webauthnAvailable || !digestValid || state.registryCount === 0;
  $("downloadAssertionBtn").disabled = state.busy || !state.assertion;
  $("verifyBtn").disabled = state.busy || !state.assertion;
  $("refreshRegistryBtn").disabled = state.busy;
}

function setBusy(busy) {
  state.busy = busy;
  updateButtons();
}

function renderRegistry(entries) {
  const container = $("registryList");
  container.textContent = "";
  state.registryCount = entries.length;
  if (entries.length === 0) {
    const empty = document.createElement("div");
    empty.className = "registry-empty";
    empty.textContent = "No credentials registered yet. Complete step 01 first.";
    container.appendChild(empty);
    updateButtons();
    return;
  }
  for (const entry of entries) {
    const item = document.createElement("div");
    item.className = "registry-item";

    const cred = document.createElement("span");
    cred.className = "cred";
    cred.textContent = entry.credential_id_b64url;
    item.appendChild(cred);

    const meta = document.createElement("div");
    meta.className = "registry-meta";
    const fields = [
      entry.approver_id,
      entry.approver_role,
      entry.algorithm,
      `status: ${entry.status}`,
      `last_sign_count: ${entry.last_sign_count}`,
      `rp: ${(entry.allowed_rp_ids || []).join(", ")}`,
      `origin: ${(entry.allowed_origins || []).join(", ")}`,
    ];
    for (const field of fields) {
      const span = document.createElement("span");
      span.textContent = field;
      meta.appendChild(span);
    }
    item.appendChild(meta);
    container.appendChild(item);
  }
  updateButtons();
}

async function refreshRegistry() {
  try {
    const data = await apiFetch("/api/registry");
    renderRegistry(data.credentials || []);
  } catch (error) {
    const container = $("registryList");
    container.textContent = "";
    const empty = document.createElement("div");
    empty.className = "registry-empty";
    empty.textContent = `Could not load registry: ${errorText(error)}`;
    container.appendChild(empty);
    state.registryCount = 0;
    updateButtons();
  }
}

function applyDemoContext(context, silent = false) {
  if (!context || typeof context.approval_digest !== "string") {
    return;
  }
  state.demoContext = context;
  $("approvalDigest").value = context.approval_digest;
  const expiry = context.expires_at_unix
    ? new Date(context.expires_at_unix * 1000).toLocaleString()
    : "unknown";
  $("demoMeta").textContent =
    `Prepared demo: ${context.operation || "operation"} · single_use_id ${context.single_use_id || "?"} · envelope expires ${expiry}`;
  if (!silent) {
    setStatus($("assertStatus"), "Prepared demo approval digest loaded.", "ok");
  }
  updateButtons();
}

async function loadDemoContext({ silent = false } = {}) {
  try {
    const context = await apiFetch("/api/demo-context");
    applyDemoContext(context, silent);
  } catch (error) {
    if (silent && error.status === 404) {
      $("demoMeta").textContent =
        "No prepared demo envelope yet. Run: python demo_cli.py prepare";
      return;
    }
    setStatus($("assertStatus"), `Could not load demo context: ${errorText(error)}`, "bad");
  }
}

async function onRegister() {
  if (state.busy) {
    return;
  }
  setBusy(true);
  showNotice($("attestationNotice"), "", "");
  $("attestationNotice").classList.add("hidden");
  showCode($("registerOutput"), "", false);
  try {
    if (!state.webauthnAvailable) {
      throw new Error("This browser does not expose WebAuthn navigator.credentials");
    }
    setStatus($("registerStatus"), "Requesting registration options…");
    const options = await apiFetch("/api/register/options", { method: "POST", body: {} });
    setStatus($("registerStatus"), "Waiting for authenticator / passkey prompt…");
    const publicKey = decodeCreationOptions(options);
    const credential = await navigator.credentials.create({ publicKey });
    if (!credential) {
      throw new Error("Authenticator returned no credential");
    }
    setStatus($("registerStatus"), "Sending registration response to the local RP…");
    const payload = registrationCredentialToJson(credential);
    const result = await apiFetch("/api/register/verify", {
      method: "POST",
      body: { credential: payload },
    });
    const evidence = result.registration_evidence;
    showNotice(
      $("attestationNotice"),
      `Attestation verification: ${result.attestation_verification} (verified=${String(result.attestation_verified)}). ` +
        `RP hash, UP/UV flags, credential ID, and ES256 key were checked. ` +
        `Format: ${evidence.attestation_format}. Attestation statement signatures/trust chains were NOT verified.`,
      "warn"
    );
    showCode(
      $("registerOutput"),
      JSON.stringify(
        {
          credential_id_b64url: result.credential_id_b64url,
          registry_entry: result.registry_entry,
          registration_evidence: result.registration_evidence,
        },
        null,
        2
      ),
      true
    );
    setStatus(
      $("registerStatus"),
      `Registered credential ${result.credential_id_b64url.slice(0, 18)}… in QAT-shaped registry.json.`,
      "ok"
    );
    await refreshRegistry();
  } catch (error) {
    setStatus($("registerStatus"), `Registration failed: ${errorText(error)}`, "bad");
  } finally {
    setBusy(false);
  }
}

async function onAssert() {
  if (state.busy) {
    return;
  }
  const digest = $("approvalDigest").value.trim();
  if (!APPROVAL_DIGEST_RE.test(digest)) {
    setStatus($("assertStatus"), "Enter a sha256:<64 lowercase hex> approval digest.", "bad");
    return;
  }
  if (state.registryCount === 0) {
    setStatus($("assertStatus"), "Register a credential before requesting an assertion.", "bad");
    return;
  }
  setBusy(true);
  state.assertion = null;
  showCode($("assertionJson"), "", false);
  showCode($("qatOutput"), "", false);
  $("qatResult").classList.add("hidden");
  try {
    setStatus($("assertStatus"), "Requesting assertion options bound to approval digest…");
    const options = await apiFetch("/api/assertion/options", {
      method: "POST",
      body: { approval_digest: digest },
    });
    setStatus($("assertStatus"), "Waiting for authenticator / passkey prompt…");
    const publicKey = decodeRequestOptions(options);
    const credential = await navigator.credentials.get({ publicKey });
    if (!credential) {
      throw new Error("Authenticator returned no assertion");
    }
    const assertion = assertionCredentialToQatJson(credential);
    state.assertion = assertion;
    showCode($("assertionJson"), JSON.stringify(assertion, null, 2), true);
    setStatus(
      $("assertStatus"),
      `Assertion produced for ${assertion.credential_id_b64url.slice(0, 18)}…; save it or send it to qat.exe.`,
      "ok"
    );
  } catch (error) {
    setStatus($("assertStatus"), `Assertion failed: ${errorText(error)}`, "bad");
  } finally {
    setBusy(false);
  }
}

function onDownloadAssertion() {
  if (!state.assertion) {
    return;
  }
  const blob = new Blob([JSON.stringify(state.assertion, null, 2) + "\n"], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "assertion.json";
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function onVerify() {
  if (state.busy || !state.assertion) {
    return;
  }
  setBusy(true);
  $("qatResult").classList.add("hidden");
  showCode($("qatOutput"), "", false);
  try {
    const result = await apiFetch("/api/assertion/finish", {
      method: "POST",
      body: { assertion: state.assertion, verify_with_qat: true },
    });
    const qat = result.qat || {};
    if (qat.ok) {
      const record = qat.record || {};
      showNotice(
        $("qatResult"),
        `qat approve registry-verify accepted the assertion. single_use_consumed=${String(record.single_use_consumed)} · sign_count=${record.sign_count} · approver=${record.approver_id || "?"}`,
        "ok"
      );
      showCode($("qatOutput"), JSON.stringify(record, null, 2), true);
      setStatus($("assertStatus"), "Assertion saved and verified by qat.exe.", "ok");
    } else if (qat.attempted) {
      showNotice(
        $("qatResult"),
        `Saved assertion.json, but qat.exe rejected it (exit ${qat.exit_code}). The single-use approval may already be consumed.`,
        "bad"
      );
      showCode(
        $("qatOutput"),
        JSON.stringify(
          {
            exit_code: qat.exit_code,
            stderr: qat.stderr || "",
            stdout: qat.stdout || "",
            record: qat.record || null,
          },
          null,
          2
        ),
        true
      );
      setStatus($("assertStatus"), "Assertion saved; qat.exe rejected verification.", "bad");
    } else {
      showNotice(
        $("qatResult"),
        `Assertion saved to ${result.assertion_path}. qat.exe was not invoked: ${qat.reason || "unavailable"}. Run the CLI command from README when available.`,
        "warn"
      );
      showCode($("qatOutput"), JSON.stringify(result, null, 2), true);
      setStatus($("assertStatus"), "Assertion saved; qat.exe verification not attempted.", "warn");
    }
    state.assertion = null;
    await refreshRegistry();
  } catch (error) {
    showNotice($("qatResult"), `Server rejected the finish request: ${errorText(error)}`, "bad");
    setStatus(
      $("assertStatus"),
      "Assertion finish failed. Re-run `python demo_cli.py prepare` for a fresh single-use envelope if needed.",
      "bad"
    );
  } finally {
    setBusy(false);
  }
}

async function loadHealth() {
  try {
    const health = await apiFetch("/api/health");
    const serverChip = $("serverStatus");
    serverChip.textContent = `RP server ok · ${health.origin}`;
    serverChip.className = "chip ok";

    const qatChip = $("qatStatus");
    qatChip.textContent = health.qat_available
      ? "qat.exe available"
      : "qat.exe unavailable — save-only mode";
    qatChip.className = `chip ${health.qat_available ? "ok" : "warn"}`;
  } catch (error) {
    const chip = $("serverStatus");
    chip.textContent = `RP server unreachable: ${errorText(error)}`;
    chip.className = "chip bad";
  }

  const secureChip = $("secureContext");
  if (window.isSecureContext && state.webauthnAvailable) {
    secureChip.textContent = "secure context · WebAuthn API present";
    secureChip.className = "chip ok";
  } else {
    secureChip.textContent = window.isSecureContext
      ? "WebAuthn API unavailable in this browser"
      : "NOT a secure context — open http://localhost:PORT";
    secureChip.className = "chip bad";
    setStatus(
      $("registerStatus"),
      "This browser cannot run the ceremony here. Open the server using http://localhost:<port>.",
      "bad"
    );
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  $("registerBtn").addEventListener("click", onRegister);
  $("refreshRegistryBtn").addEventListener("click", refreshRegistry);
  $("loadDemoBtn").addEventListener("click", () => loadDemoContext({ silent: false }));
  $("assertBtn").addEventListener("click", onAssert);
  $("downloadAssertionBtn").addEventListener("click", onDownloadAssertion);
  $("verifyBtn").addEventListener("click", onVerify);
  $("approvalDigest").addEventListener("input", updateButtons);

  updateButtons();
  await loadHealth();
  await refreshRegistry();
  await loadDemoContext({ silent: true });
  updateButtons();
});
