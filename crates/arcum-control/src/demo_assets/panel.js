"use strict";

(() => {
  const byId = (id) => document.getElementById(id);
  const operations = document.body.dataset.panel === "operations";
  const selector = operations ? "servers" : "tenants";
  const columns = operations ? ["Name", "Registration", "ID"] : ["Name", "ID"];
  const signIn = byId("sign-in");
  const panel = byId("dashboard");
  const notice = byId("notice");
  const rows = byId("rows");
  const table = byId("results");
  const empty = byId("empty");
  const sessionSummary = byId("session-summary");
  const tools = byId("operations-tools");
  const workspace = byId("ops-workspace");
  const inventoryFilter = byId("inventory-filter");
  const inventoryFilterCount = byId("inventory-filter-count");
  const overviewAccess = byId("overview-access");
  const overviewInventory = byId("overview-inventory");
  const settingsAccess = byId("settings-access");
  const selectedServer = byId("selected-server");
  const auditLoad = byId("load-audit");
  const jobsLoad = byId("load-jobs");
  const jobStatus = byId("job-status");
  const jobsTable = byId("jobs-table");
  const jobRows = byId("job-rows");
  const workspaceViews = ["overview", "servers", "monitoring", "files", "activity", "billing", "settings"];
  let currentView = "overview";
  let inventoryRecords = [];
  let accountSummary = "";
  const registration = byId("register-server");
  const registerButton = byId("register-button");
  const registerStatus = byId("register-status");
  const auditStatus = byId("audit-status");
  const auditTable = byId("audit-table");
  const auditRows = byId("audit-rows");
  const refresh = byId("refresh");
  const healthForm = byId("health-check");
  const healthServer = byId("health-server");
  const healthButton = byId("health-button");
  const healthStatus = byId("health-status");
  const healthDetails = byId("health-details");
  const serverRevoke = byId("revoke-server");
  const serverRevokeStatus = byId("server-revoke-status");
  const enrollmentButton = byId("issue-enrollment");
  const enrollmentStatus = byId("enrollment-status");
  const enrollmentDetails = byId("enrollment-details");
  const enrollmentInput = byId("enrollment-token");
  const enrollmentToggle = byId("toggle-enrollment");
  const fileOpen = byId("open-files");
  const fileParent = byId("file-parent");
  const fileLocation = byId("file-location");
  const fileStatus = byId("file-status");
  const fileEntries = byId("file-entries");
  const filePreview = byId("file-preview");
  const fileWrite = byId("file-write");
  const fileWriteStatus = byId("file-write-status");
  const fileCreateForm = byId("create-file");
  const folderCreateForm = byId("create-folder");
  const fileUpload = byId("upload-file");
  const folderName = byId("folder-name");
  const uploadButton = byId("upload-button");
  const folderButton = byId("folder-button");
  const trashStatus = byId("trash-status");
  const trashReceiptView = byId("trash-receipt-view");
  const trashReceipt = byId("trash-receipt");
  const restoreInput = byId("restore-receipt");
  const restoreButton = byId("restore-button");
  const restoreStatus = byId("restore-status");
  const invoiceLoad = byId("load-invoices");
  const invoiceStatus = byId("invoice-status");
  const invoiceTable = byId("invoices-table");
  const invoiceRows = byId("invoice-rows");
  const revokeSession = byId("revoke-session");
  let fileFolderLoaded = false;
  let pendingFileWrite = null;
  let filePath = "";
  let fileGeneration = 0;
  let healthGeneration = 0;
  let ticketExpiry = 0;
  let ticketTimer = null;
  let active = null;
  let operation = 0;

  function cell(parent, tag, value) {
    const item = document.createElement(tag);
    item.textContent = value;
    if (tag === "th") item.scope = "col";
    parent.append(item);
  }

  for (const column of columns) cell(byId("columns"), "th", column);
  if (operations) {
    byId("result-heading").textContent = "Operations workspace";
    refresh.textContent = "Refresh inventory";
    byId("inventory-mount").append(byId("inventory-region"));
    byId("settings-action-mount").append(byId("revoke-session"));
    for (const view of workspaceViews) {
      byId("nav-" + view).addEventListener("click", () => setWorkspaceView(view, true));
    }
    byId("from-overview-servers").addEventListener("click", () => setWorkspaceView("servers", true));
    inventoryFilter.addEventListener("input", () => {
      if (active) renderInventory();
    });
    jobsLoad.addEventListener("click", () => { void loadRecordedJobs(); });
    auditLoad.addEventListener("click", async () => {
      if (!active?.owner || auditLoad.disabled) return;
      const attempt = operation;
      auditLoad.disabled = true;
      try { await loadAudit(active.token, attempt); }
      finally { if (attempt === operation) auditLoad.disabled = false; }
    });
  }

  function status(message) {
    notice.textContent = message;
  }

  function authorizedViews() {
    if (!active) return [];
    if (active.owner) return workspaceViews;
    return active.demo ? ["overview", "servers"] : ["overview", "servers", "settings"];
  }

  function setWorkspaceView(view, moveFocus = false) {
    const available = authorizedViews();
    if (!available.length) return;
    currentView = available.includes(view) ? view : "overview";
    for (const name of workspaceViews) {
      const button = byId("nav-" + name);
      button.hidden = !available.includes(name);
      const open = name === currentView;
      byId("view-" + name).hidden = !open;
      if (open) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    if (moveFocus) byId("heading-" + currentView).focus();
  }

  function clearWorkspace() {
    workspace.hidden = true;
    currentView = "overview";
    inventoryRecords = [];
    accountSummary = "";
    inventoryFilter.value = "";
    inventoryFilterCount.textContent = "";
    overviewAccess.textContent = "";
    overviewInventory.textContent = "";
    settingsAccess.textContent = "";
    selectedServer.hidden = true;
    for (const name of workspaceViews) {
      const button = byId("nav-" + name);
      button.hidden = true;
      button.removeAttribute("aria-current");
      byId("view-" + name).hidden = true;
    }
  }

  function registrationState(record) {
    return record.revoked === true ? "Revoked" : record.revoked === false ? "Registered" : "Unknown";
  }

  function renderInventory() {
    const query = inventoryFilter.value.trim().toLocaleLowerCase();
    const visible = inventoryRecords.filter(record => !query || [
      record.id, typeof record.name === "string" ? record.name : "", registrationState(record)
    ].some(value => value.toLocaleLowerCase().includes(query)));
    inventoryFilterCount.textContent = "Showing " + visible.length + " of " + inventoryRecords.length + " returned inventory records.";
    showRecords(visible, query ? "No returned inventory records match this filter." : undefined);
  }

  function syncSelectedServer() {
    const selected = active?.owner && inventoryRecords.find(record => record.id === healthServer.value);
    selectedServer.hidden = !selected;
    byId("selected-server-name").textContent = selected ? (typeof selected.name === "string" && selected.name ? selected.name : selected.id) : "";
    byId("selected-server-id").textContent = selected ? selected.id : "";
    byId("selected-server-registration").textContent = selected ? registrationState(selected) : "";
  }

  function openServerActivity(serverId) {
    if (!active?.owner || !inventoryRecords.some(record => record.id === serverId)) return;
    healthServer.value = serverId;
    resetHealth();
    setWorkspaceView("monitoring", true);
  }

  function reset(message) {
    operation += 1;
    active = null;
    revokeSession.hidden = true;
    revokeSession.disabled = false;
    refresh.disabled = false;
    sessionSummary.hidden = true;
    sessionSummary.textContent = "";
    if (operations) {
      clearWorkspace();
      auditLoad.disabled = true;
      tools.hidden = true;
      registration.reset();
      registerButton.disabled = false;
      registerStatus.textContent = "";
      auditStatus.textContent = "";
      auditRows.replaceChildren();
      auditTable.hidden = true;
      resetJobs();
      resetHealth();
      healthServer.replaceChildren();
      healthButton.disabled = true;
      clearTicket("");
      resetFiles();
      resetInvoices();
      enrollmentButton.disabled = true;
    }
    panel.hidden = true;
    rows.replaceChildren();
    signIn.hidden = false;
    status(message);
  }

  function showRecords(records, blankMessage = "No records are visible to this session.") {
    rows.replaceChildren();
    for (const record of records) {
      if (!record || typeof record !== "object") continue;
      const row = document.createElement("tr");
      if (operations && typeof record.id === "string") row.dataset.serverId = record.id;
      const name = typeof record.name === "string" && record.name ? record.name : record.id || "";
      if (operations && active?.owner && typeof record.id === "string") {
        const item = document.createElement("td");
        const button = document.createElement("button");
        button.className = "inventory-activity";
        button.type = "button";
        button.textContent = name;
        button.setAttribute("aria-label", "Inspect recorded activity for " + name);
        button.addEventListener("click", () => openServerActivity(record.id));
        item.append(button);
        row.append(item);
      } else cell(row, "td", name);
      if (operations) cell(row, "td", registrationState(record));
      cell(row, "td", typeof record.id === "string" ? record.id : "");
      rows.append(row);
    }
    empty.textContent = blankMessage;
    empty.hidden = rows.children.length !== 0;
    table.hidden = !empty.hidden;
    signIn.hidden = true;
    panel.hidden = false;
  }

  function request(path, bearer, method = "GET", data) {
    const headers = bearer ? { Authorization: "Bearer " + bearer } : {};
    if (data !== undefined) headers["Content-Type"] = "application/json";
    return fetch(path, {
      method, headers, body: data === undefined ? undefined : JSON.stringify(data),
      credentials: "omit", cache: "no-store", redirect: "error"
    });
  }

  function denied(result) {
    return result.status === 401 || result.status === 403;
  }

  function displayTime(seconds) {
    if (!Number.isFinite(seconds) || seconds <= 0) return "";
    const date = new Date(seconds * 1000);
    return Number.isFinite(date.getTime()) ? date.toLocaleString() : "";
  }

  function resetJobs() {
    jobsLoad.disabled = true;
    jobStatus.textContent = "";
    jobRows.replaceChildren();
    jobsTable.hidden = true;
  }

  function jobLabel(kind, state) {
    switch (kind + "/" + state) {
      case "terminal/open": return ["Terminal", "Open record"];
      case "terminal/closed": return ["Terminal", "Closed record"];
      case "deploy/queued": return ["Deployment", "Queued record"];
      case "diagnostic/pending": return ["Diagnostic", "Pending approval record"];
      case "diagnostic/approved": return ["Diagnostic", "Approval recorded"];
      default: return null;
    }
  }

  async function loadRecordedJobs() {
    if (!active?.owner || jobsLoad.disabled) return;
    const attempt = operation;
    resetJobs();
    jobStatus.textContent = "Loading recorded jobs…";
    try {
      const reply = await request("/v1/user/jobs", active.token);
      if (attempt !== operation) return;
      if (!reply.ok) {
        jobStatus.textContent = denied(reply) ? "This session cannot view recorded jobs."
          : reply.status === 413 ? "Too many stored job records. No partial results were returned."
          : "Recorded jobs are unavailable.";
        return;
      }
      const body = await reply.json();
      if (attempt !== operation) return;
      if (!body || !Array.isArray(body.jobs) || body.jobs.length > 32) throw new Error("unexpected stored jobs");
      for (const record of body.jobs) {
        if (!record || typeof record.id !== "string" || !record.id) continue;
        const label = jobLabel(record.kind, record.state);
        if (!label) continue;
        const row = document.createElement("tr");
        cell(row, "td", record.id);
        cell(row, "td", label[0]);
        cell(row, "td", label[1]);
        cell(row, "td", typeof record.server_id === "string" && record.server_id ? record.server_id : "Not recorded");
        cell(row, "td", displayTime(record.opened_at) || "Not recorded");
        cell(row, "td", displayTime(record.updated_at) || "Not recorded");
        jobRows.append(row);
      }
      jobsTable.hidden = !jobRows.children.length;
      jobStatus.textContent = jobsTable.hidden ? "No supported stored job records were returned." : "";
    } catch {
      if (attempt === operation) jobStatus.textContent = "Recorded jobs are unavailable.";
    } finally {
      if (attempt === operation) jobsLoad.disabled = false;
    }
  }

  async function loadAudit(bearer, attempt) {
    auditRows.replaceChildren();
    auditTable.hidden = true;
    auditStatus.textContent = "Loading tenant audit…";
    try {
      const reply = await request("/v1/user/audit", bearer);
      if (attempt !== operation) return;
      if (!reply.ok) {
        auditStatus.textContent = denied(reply) ? "This session is not permitted to view audit activity."
          : "The audit service could not load records.";
        return;
      }
      const body = await reply.json();
      if (attempt !== operation) return;
      if (!Array.isArray(body.audit)) throw new Error("unexpected audit records");
      for (const record of body.audit) {
        if (!record || typeof record !== "object") continue;
        const row = document.createElement("tr");
        cell(row, "td", displayTime(record.at) || "Unknown");
        cell(row, "td", typeof record.action === "string" ? record.action : "");
        cell(row, "td", typeof record.target === "string" ? record.target : "");
        auditRows.append(row);
      }
      auditTable.hidden = auditRows.children.length === 0;
      auditStatus.textContent = auditTable.hidden ? "No tenant audit events are visible." : "";
    } catch {
      if (attempt === operation) auditStatus.textContent = "The audit service could not load records.";
    }
  }

  function resetHealth() {
    healthGeneration += 1;
    healthStatus.textContent = "";
    healthServer.disabled = false;
    healthDetails.hidden = true;
    byId("health-state").textContent = "";
    byId("health-heartbeat").textContent = "";
    byId("health-metrics").textContent = "";
    healthButton.disabled = !healthServer.value;
    serverRevokeStatus.textContent = "";
    serverRevoke.disabled = !active?.owner || !healthServer.value
      || healthServer.selectedOptions[0]?.dataset.revocable !== "true";
    syncSelectedServer();
  }

  function clearTicket(message) {
    if (ticketTimer !== null) clearTimeout(ticketTimer);
    ticketTimer = null;
    ticketExpiry = 0;
    enrollmentInput.value = "";
    enrollmentInput.type = "password";
    enrollmentToggle.textContent = "Reveal ticket";
    enrollmentToggle.setAttribute("aria-pressed", "false");
    byId("enrollment-expiry").textContent = "";
    enrollmentDetails.hidden = true;
    enrollmentStatus.textContent = message;
  }

  function showHealthOptions(servers) {
    const selected = healthServer.value;
    healthServer.replaceChildren();
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Select a server";
    healthServer.append(placeholder);
    for (const server of servers) {
      if (!server || typeof server.id !== "string" || !server.id) continue;
      const option = document.createElement("option");
      option.value = server.id;
      option.dataset.revocable = String(server.revoked === false);
      option.textContent = typeof server.name === "string" && server.name ? server.name : server.id;
      healthServer.append(option);
    }
    healthServer.value = Array.from(healthServer.options).some(option => option.value === selected) ? selected : "";
    resetHealth();
    if (healthServer.options.length === 1) healthStatus.textContent = "No server is registered in this inventory.";
  }

  function resetFiles() {
    fileGeneration += 1;
    filePath = "";
    fileLocation.textContent = "";
    fileStatus.textContent = "";
    fileEntries.replaceChildren();
    filePreview.textContent = "";
    filePreview.hidden = true;
    fileOpen.disabled = true;
    fileParent.hidden = true;
    clearFileWrite();
    clearTrashReceipt();
    restoreInput.value = "";
    restoreStatus.textContent = "";
    restoreButton.disabled = false;
  }

  function allowedName(name) {
    return typeof name === "string" && name.length > 0 && name.length <= 255
      && name !== "." && name !== ".." && !/[\\/\\\\\u0000-\u001f\u007f]/u.test(name);
  }

  function showFileEntries(body, path) {
    fileEntries.replaceChildren();
    for (const entry of body.entries.slice(0, 256)) {
      if (!entry || !allowedName(entry.name) || (entry.kind !== "directory" && entry.kind !== "file")) continue;
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = (entry.kind === "directory" ? "Open folder: " : "Preview text: ") + entry.name;
      const next = path ? path + "/" + entry.name : entry.name;
      button.addEventListener("click", () => {
        if (entry.kind === "directory") void browseFiles(next);
        else void previewFile(next);
      });
      item.append(button);
      if (entry.kind === "file" && createPath(path, entry.name) === next) {
        const trash = document.createElement("button");
        trash.type = "button";
        trash.textContent = "Move to trash: " + entry.name;
        trash.addEventListener("click", () => { void moveToTrash(next, trash); });
        item.append(trash);
      }
      fileEntries.append(item);
    }
    const messages = [];
    if (!fileEntries.children.length) messages.push("No supported entries were returned.");
    if (body.limited || body.entries.length > 256) messages.push("This listing was limited.");
    if (typeof body.audit_id === "string" && body.audit_id) messages.push("Listing recorded in tenant audit.");
    fileStatus.textContent = messages.join(" ");
  }

  async function browseFiles(path) {
    if (!active?.owner) return;
    if (pendingFileWrite) {
      fileWriteStatus.textContent = "Wait for the active creation request before moving to another folder.";
      return;
    }
    const attempt = operation;
    const sequence = ++fileGeneration;
    const current = () => attempt === operation && sequence === fileGeneration;
    fileEntries.replaceChildren();
    filePreview.hidden = true;
    filePreview.textContent = "";
    clearFileWrite();
    fileStatus.textContent = "Loading folder…";
    try {
      const reply = await request("/v1/user/file-browser/list", active.token, "POST", { path });
      if (!current()) return;
      if (!reply.ok) {
        fileStatus.textContent = denied(reply) ? "Your session is not permitted to open this folder."
          : reply.status === 404 ? "The folder is unavailable or the file browser is not enabled."
          : "The file browser could not load this folder.";
        return;
      }
      const body = await reply.json();
      if (!current()) return;
      if (!body || !Array.isArray(body.entries)) throw new Error("unexpected file entries");
      filePath = path;
      fileLocation.textContent = path ? "Folder: " + path : "Folder: tenant file root";
      fileParent.hidden = !path;
      showFileEntries(body, path);
      fileFolderLoaded = true;
      fileWrite.hidden = false;
      setFileWriteBusy(Boolean(pendingFileWrite));
    } catch {
      if (current()) fileStatus.textContent = "The file browser could not load this folder.";
    }
  }

  async function previewFile(path) {
    if (!active?.owner) return;
    if (pendingFileWrite) return;
    const attempt = operation;
    const sequence = ++fileGeneration;
    const current = () => attempt === operation && sequence === fileGeneration;
    filePreview.hidden = true;
    filePreview.textContent = "";
    fileStatus.textContent = "Loading text preview…";
    try {
      const reply = await request("/v1/user/file-browser/read", active.token, "POST", { path });
      if (!current()) return;
      if (!reply.ok) {
        fileStatus.textContent = denied(reply) ? "Your session is not permitted to preview this file."
          : "This file could not be previewed.";
        return;
      }
      const body = await reply.json();
      if (!current()) return;
      if (!body || !Number.isSafeInteger(body.bytes) || body.bytes < 0 || body.bytes > 65536
          || typeof body.content_hex !== "string" || body.content_hex.length !== body.bytes * 2
          || !/^[0-9a-f]*$/i.test(body.content_hex)) throw new Error("invalid file content");
      const bytes = new Uint8Array(body.bytes);
      for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(body.content_hex.slice(i * 2, i * 2 + 2), 16);
      let decoded;
      try {
        decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch {
        fileStatus.textContent = "Only UTF-8 text can be previewed here.";
        return;
      }
      filePreview.textContent = decoded;
      filePreview.hidden = false;
      fileStatus.textContent = "Preview: " + path + " (" + body.bytes + " bytes)."
        + (typeof body.audit_id === "string" && body.audit_id ? " Read recorded in tenant audit." : "");
    } catch {
      if (current()) fileStatus.textContent = "This file could not be previewed.";
    }
  }

  function setFileWriteBusy(busy) {
    uploadButton.disabled = busy;
    folderButton.disabled = busy;
  }

  function clearFileWrite() {
    fileFolderLoaded = false;
    fileWrite.hidden = true;
    fileWriteStatus.textContent = "";
    fileCreateForm.reset();
    folderCreateForm.reset();
    setFileWriteBusy(true);
  }

  function createPath(folder, name) {
    const len = value => new TextEncoder().encode(value).length;
    if (!allowedName(name) || name.startsWith(".") || len(name) > 255) return null;
    const path = folder ? folder + "/" + name : name;
    return len(path) <= 1024 ? path : null;
  }

  async function createEntry(file) {
    if (!active?.owner || !fileFolderLoaded || pendingFileWrite) return;
    const target = createPath(filePath, file ? file.name : folderName.value);
    if (!target) {
      fileWriteStatus.textContent = "Choose a single valid name, without a leading dot or path separators.";
      return;
    }
    if (file && (!Number.isSafeInteger(file.size) || file.size < 0 || file.size > 65536)) {
      fileWriteStatus.textContent = "This file exceeds the 64 KiB limit.";
      return;
    }
    const attempt = operation;
    const generation = fileGeneration;
    const current = () => attempt === operation && generation === fileGeneration;
    const pending = {};
    pendingFileWrite = pending;
    setFileWriteBusy(true);
    fileWriteStatus.textContent = file ? "Reading the selected file…" : "Creating folder…";
    let sent = false;
    try {
      const data = { path: target };
      if (file) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (!current()) return;
        if (bytes.length > 65536 || bytes.length !== file.size) {
          fileWriteStatus.textContent = "The selected file could not be read within the 64 KiB limit.";
          return;
        }
        data.content_hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
      }
      if (!current()) return;
      const endpoint = file ? "/v1/user/file-browser/create" : "/v1/user/file-browser/mkdir";
      fileWriteStatus.textContent = file ? "Creating new file…" : "Creating folder…";
      sent = true;
      const reply = await request(endpoint, active.token, "POST", data);
      if (!current()) return;
      let body;
      try { body = await reply.json(); } catch { body = null; }
      if (!current()) return;
      if (body?.error === "sandbox-create-uncertain") {
        fileWriteStatus.textContent = "This entry may have been created. Refresh the folder before trying again.";
        return;
      }
      if (reply.status === 409) {
        fileWriteStatus.textContent = "That name already exists. Nothing was overwritten. Choose a different name.";
        return;
      }
      if (!reply.ok) {
        fileWriteStatus.textContent = denied(reply) ? "This session cannot create entries in tenant lab storage."
          : reply.status === 413 ? "The upload exceeds 64 KiB."
          : reply.status === 400 ? "The selected filename or folder name is not accepted."
          : reply.status === 404 ? "The parent folder is no longer available."
          : "Creation was not confirmed. Refresh the folder before trying again.";
        return;
      }
      if (body?.created !== true || body.bytes !== (file?.size ?? 0) || typeof body.audit_id !== "string" || !body.audit_id) {
        throw new Error("unexpected creation response");
      }
      fileCreateForm.reset();
      folderCreateForm.reset();
      fileWriteStatus.textContent = (file ? "Created new file: " : "Created folder: ") + target
        + ". Refresh the folder to see it.";
    } catch {
      if (current()) fileWriteStatus.textContent = sent
        ? "Creation was not confirmed. Refresh the folder before trying again."
        : "The selected file could not be read. No creation request was sent.";
    } finally {
      if (pendingFileWrite === pending) {
        pendingFileWrite = null;
        if (active?.owner && fileFolderLoaded) setFileWriteBusy(false);
      }
    }
  }

  function resetInvoices() {
    invoiceRows.replaceChildren();
    invoiceStatus.textContent = "";
    invoiceTable.hidden = true;
    invoiceLoad.disabled = true;
  }

  function minorAmount(value) {
    if (Number.isSafeInteger(value) && value >= 0) return String(value);
    if (typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value)) return value;
    return "Not available as an exact integer";
  }

  async function browseInvoices() {
    if (!active?.owner || invoiceLoad.disabled) return;
    const attempt = operation;
    invoiceLoad.disabled = true;
    invoiceRows.replaceChildren();
    invoiceTable.hidden = true;
    invoiceStatus.textContent = "Loading invoice history…";
    try {
      const reply = await request("/v1/user/invoices", active.token);
      if (attempt !== operation) return;
      if (!reply.ok) {
        invoiceStatus.textContent = denied(reply) ? "Your session cannot view these invoices."
          : "Invoice history is unavailable.";
        return;
      }
      const body = await reply.json();
      if (attempt !== operation) return;
      if (!body || !Array.isArray(body.invoices)) throw new Error("unexpected invoice history");
      for (const invoice of body.invoices.slice(0, 256)) {
        if (!invoice || typeof invoice.invoice_id !== "string") continue;
        const row = document.createElement("tr");
        cell(row, "td", invoice.invoice_id);
        cell(row, "td", minorAmount(invoice.amount_minor));
        cell(row, "td", typeof invoice.currency === "string" && /^[A-Z]{3}$/.test(invoice.currency) ? invoice.currency : "Unknown");
        cell(row, "td", invoice.status === "open" ? "Open" : invoice.status === "void" ? "Void" : "Unknown");
        invoiceRows.append(row);
      }
      invoiceTable.hidden = invoiceRows.children.length === 0;
      const truncated = body.truncated === true || body.invoices.length > 256;
      invoiceStatus.textContent = [
        invoiceTable.hidden ? "No invoice records were returned." : "",
        truncated ? "Invoice history is truncated." : ""
      ].filter(Boolean).join(" ");
    } catch {
      if (attempt === operation) invoiceStatus.textContent = "Invoice history is unavailable.";
    } finally {
      if (attempt === operation) invoiceLoad.disabled = false;
    }
  }

  function clearTrashReceipt() {
    trashReceipt.value = "";
    trashReceiptView.hidden = true;
    trashStatus.textContent = "";
  }

  function recoveryReceipt(receipt, path) {
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)
        || Object.keys(receipt).length !== 2 || typeof receipt.id !== "string"
        || !/^[A-Za-z0-9_-]{1,128}$/.test(receipt.id)
        || typeof receipt.path !== "string" || (path !== undefined && receipt.path !== path)) return null;
    const parts = receipt.path.split("/");
    const name = parts.pop();
    if (parts.some(part => !allowedName(part) || part.startsWith(".") || new TextEncoder().encode(part).length > 255)
        || createPath(parts.join("/"), name) !== receipt.path) return null;
    return { id: receipt.id, path: receipt.path };
  }

  function presentReceipt(receipt) {
    trashReceipt.value = JSON.stringify(receipt);
    trashReceiptView.hidden = false;
  }

  function fileActionEnd(pending) {
    if (pendingFileWrite === pending) {
      pendingFileWrite = null;
      if (active?.owner && fileFolderLoaded) setFileWriteBusy(false);
    }
  }

  async function moveToTrash(path, button) {
    if (!active?.owner || !fileFolderLoaded || pendingFileWrite || button.disabled) return;
    if (trashReceipt.value) {
      trashStatus.textContent = "Save and clear the current recovery receipt before moving another file to trash.";
      return;
    }
    if (!window.confirm("Move " + JSON.stringify(path) + " to tenant lab trash? This does not permanently delete the file.")) return;
    const attempt = operation;
    const sequence = fileGeneration;
    const current = () => attempt === operation && sequence === fileGeneration;
    const pending = {};
    pendingFileWrite = pending;
    button.disabled = true;
    setFileWriteBusy(true);
    filePreview.hidden = true;
    filePreview.textContent = "";
    trashStatus.textContent = "Moving file to trash…";
    let refreshRequired = false;
    try {
      const reply = await request("/v1/user/file-browser/trash", active.token, "POST", { path });
      if (!current()) return;
      let body;
      try { body = await reply.json(); } catch { body = null; }
      if (!current()) return;
      const receipt = recoveryReceipt(body?.receipt, path);
      if (reply.status === 503 && body?.error === "sandbox-trash-uncertain") {
        if (receipt) presentReceipt(receipt);
        refreshRequired = true;
        trashStatus.textContent = receipt
          ? "The move was not confirmed. Save this recovery receipt, then refresh the folder before attempting another action."
          : "The move was not confirmed. Refresh the folder before attempting another action.";
        return;
      }
      if (!reply.ok) {
        refreshRequired = !denied(reply);
        trashStatus.textContent = denied(reply) ? "This session cannot move the selected file to trash."
          : reply.status === 404 ? "This file is unavailable. Refresh the folder before trying again."
          : "The move was not confirmed. Refresh the folder before attempting another action.";
        return;
      }
      if (body?.trashed !== true || !receipt || typeof body.audit_id !== "string" || !body.audit_id) {
        if (receipt) presentReceipt(receipt);
        throw new Error("unexpected trash response");
      }
      refreshRequired = true;
      presentReceipt(receipt);
      trashStatus.textContent = "Moved to trash: " + path + ". Save the receipt, then refresh the folder.";
    } catch {
      if (current()) {
        refreshRequired = true;
        trashStatus.textContent = "The move was not confirmed. Refresh the folder before attempting another action.";
      }
    } finally {
      fileActionEnd(pending);
      if (current()) button.disabled = refreshRequired;
    }
  }

  async function restoreFromReceipt() {
    if (!active?.owner || pendingFileWrite || restoreButton.disabled) return;
    let receipt;
    const source = restoreInput.value.trim();
    try {
      if (source.length > 4096) throw new Error("receipt too long");
      receipt = recoveryReceipt(JSON.parse(source));
    } catch {
      receipt = null;
    }
    if (!receipt) {
      restoreStatus.textContent = "Paste a valid receipt for a regular file.";
      return;
    }
    if (!window.confirm("Restore the file to " + JSON.stringify(receipt.path) + "? An occupied destination will not be overwritten.")) return;
    const attempt = operation;
    const sequence = fileGeneration;
    const current = () => attempt === operation && sequence === fileGeneration;
    const pending = {};
    pendingFileWrite = pending;
    restoreButton.disabled = true;
    setFileWriteBusy(true);
    restoreStatus.textContent = "Requesting restore to the original path…";
    try {
      const reply = await request("/v1/user/file-browser/restore", active.token, "POST", { receipt });
      if (!current()) return;
      if (!reply.ok) {
        restoreStatus.textContent = reply.status === 409 ? "The original path is already occupied. Nothing was overwritten; no alternate name was used."
          : denied(reply) ? "This session cannot restore the file."
          : reply.status === 404 ? "The file or receipt is unavailable. Recheck the receipt and original folder."
          : "Restore was not confirmed. Check the original folder before trying again.";
        return;
      }
      const body = await reply.json();
      if (!current()) return;
      if (body?.restored !== true || typeof body.audit_id !== "string" || !body.audit_id) {
        throw new Error("unexpected restore response");
      }
      restoreInput.value = "";
      if (trashReceipt.value === JSON.stringify(receipt)) clearTrashReceipt();
      restoreStatus.textContent = "Restored to original path: " + receipt.path + ". Refresh the folder to see it.";
    } catch {
      if (current()) restoreStatus.textContent = "Restore was not confirmed. Check the original folder before trying again.";
    } finally {
      fileActionEnd(pending);
      if (current()) restoreButton.disabled = false;
    }
  }

  function describeHealth(status, heartbeat) {
    switch (status) {
      case "recent": return heartbeat ? "Recent heartbeat (not proof of a current connection)" : "Unknown (heartbeat timestamp unavailable)";
      case "stale": return "Heartbeat is stale";
      default: return "Unknown";
    }
  }

  function describeMetrics(metrics) {
    if (!metrics || typeof metrics !== "object" || Array.isArray(metrics)) return "No metrics reported.";
    const items = [];
    for (const [key, label, count] of [
      ["uptime", "Recorded uptime", false],
      ["mem_available", "Recorded available memory", false],
      ["packages", "Recorded installed dpkg package count", true],
      ["services", "Recorded system service unit-file count (not running)", true]
    ]) {
      const measurement = metrics[key];
      if (!measurement || !Number.isFinite(measurement.value) || (count && (!Number.isSafeInteger(measurement.value) || measurement.value < 0))) continue;
      const measured = displayTime(measurement.at);
      items.push(label + ": " + measurement.value + (measured ? " (recorded " + measured + ")" : ""));
    }
    return items.length ? items.join("; ") : "No metrics reported.";
  }

  async function load(presented, demoViewer = false, message = "Connected.") {
    const attempt = ++operation;
    active = null;
    revokeSession.hidden = true;
    revokeSession.disabled = false;
    refresh.disabled = true;
    if (operations) {
      workspace.hidden = true;
      tools.hidden = true;
      auditLoad.disabled = true;
      auditStatus.textContent = "";
      auditRows.replaceChildren();
      auditTable.hidden = true;
      resetJobs();
      registerButton.disabled = true;
      resetHealth();
      clearTicket("");
      resetFiles();
      resetInvoices();
      enrollmentButton.disabled = true;
    }
    status("Loading authorized records…");
    try {
      let profile = null;
      if (operations && !demoViewer) {
        const session = await request("/v1/session", presented);
        if (attempt !== operation) return;
        if (denied(session)) {
          reset("This session is invalid, expired, or not permitted for this panel.");
          return;
        }
        if (!session.ok) throw new Error("session service unavailable");
        profile = await session.json();
        if (attempt !== operation) return;
        if (!profile || (profile.role !== "TenantOwner" && profile.role !== "TenantViewer")
            || typeof profile.tenant_id !== "string" || !profile.tenant_id) {
          throw new Error("unrecognized tenant session");
        }
      }
      const result = await request("/v1/" + selector, presented);
      if (attempt !== operation) return;
      if (denied(result)) {
        reset("This session is invalid, expired, or not permitted for this panel.");
        return;
      }
      if (!result.ok) throw new Error("inventory service unavailable");
      const body = await result.json();
      if (attempt !== operation) return;
      if (!Array.isArray(body[selector])) throw new Error("unexpected response");
      active = { token: presented, demo: demoViewer, owner: profile?.role === "TenantOwner" };
      if (operations) {
        sessionSummary.hidden = false;
        const expiry = profile && displayTime(profile.expires);
        const role = demoViewer ? "Demo viewer" : active.owner ? "Tenant owner" : "Tenant viewer";
        accountSummary = role + (profile ? " · Tenant " + profile.tenant_id : "")
          + (expiry ? " · Session expires " + expiry : "");
        sessionSummary.textContent = accountSummary;
        overviewAccess.textContent = accountSummary;
        settingsAccess.textContent = accountSummary;
        inventoryRecords = body[selector].filter(record => record && typeof record.id === "string" && record.id);
        overviewInventory.textContent = String(inventoryRecords.length) + " records";
        renderInventory();
        tools.hidden = !active.owner;
        registerButton.disabled = false;
        if (active.owner) {
          revokeSession.hidden = false;
          invoiceLoad.disabled = false;
          showHealthOptions(inventoryRecords);
          enrollmentButton.disabled = false;
          fileOpen.disabled = false;
          auditLoad.disabled = false;
          jobsLoad.disabled = false;
        }
        setWorkspaceView(currentView);
        workspace.hidden = false;
      } else showRecords(body[selector]);
      refresh.disabled = false;
      status(message);
    } catch {
      if (attempt === operation) reset("The panel could not load records. Sign in to retry.");
    }
  }

  if (operations) {
    registration.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!active?.owner || registerButton.disabled) return;
      const input = byId("server-name");
      const name = input.value.trim();
      if (!name || new TextEncoder().encode(name).length > 80) {
        registerStatus.textContent = "Enter a name between 1 and 80 UTF-8 bytes.";
        return;
      }
      const attempt = operation;
      const { token } = active;
      registerButton.disabled = true;
      refresh.disabled = true;
      registerStatus.textContent = "Registering server…";
      try {
        const result = await request("/v1/user/servers", token, "POST", { name });
        if (attempt !== operation) return;
        if (denied(result)) {
          reset("Your current session cannot register servers. Sign in again to continue.");
          return;
        }
        if (!result.ok) {
          registerStatus.textContent = result.status === 400 || result.status === 422
            ? "The server registration was rejected. Check the name and try again."
            : "Registration was not confirmed. Refresh inventory before retrying.";
          return;
        }
        const created = await result.json();
        if (attempt !== operation) return;
        if (typeof created.id !== "string" || !created.id || created.name !== name) {
          throw new Error("unrecognized registration response");
        }
        registration.reset();
        registerStatus.textContent = "";
        void load(token, false, "Registered server: " + name);
      } catch {
        if (attempt === operation) {
          registerStatus.textContent = "Registration was not confirmed. Refresh inventory before retrying.";
        }
      } finally {
        if (attempt === operation) {
          registerButton.disabled = false;
          refresh.disabled = false;
        }
      }
    });
  }

  if (operations) {
    fileOpen.addEventListener("click", () => { void browseFiles(""); });
    byId("restore-file").addEventListener("submit", event => {
      event.preventDefault();
      void restoreFromReceipt();
    });
    byId("copy-trash-receipt").addEventListener("click", async () => {
      if (!active?.owner || !trashReceipt.value) return;
      const attempt = operation;
      const value = trashReceipt.value;
      try {
        await navigator.clipboard.writeText(value);
        if (attempt === operation && trashReceipt.value === value) trashStatus.textContent = "Recovery receipt copied.";
      } catch {
        if (attempt === operation && trashReceipt.value === value) {
          trashReceipt.focus();
          trashReceipt.select();
          trashStatus.textContent = "Clipboard access is unavailable. Copy the selected receipt or download it.";
        }
      }
    });
    byId("download-trash-receipt").addEventListener("click", () => {
      if (!active?.owner || !trashReceipt.value) return;
      const blob = new Blob([trashReceipt.value], { type: "application/json" });
      const objectURL = URL.createObjectURL(blob);
      const download = document.createElement("a");
      download.href = objectURL;
      download.download = "arcum-trash-receipt.json";
      download.click();
      setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
      trashStatus.textContent = "Receipt download requested.";
    });
    byId("clear-trash-receipt").addEventListener("click", () => {
      clearTrashReceipt();
      trashStatus.textContent = "Receipt cleared from this panel. This does not change files in trash.";
    });
    byId("refresh-files").addEventListener("click", () => {
      if (fileFolderLoaded) void browseFiles(filePath);
    });
    fileCreateForm.addEventListener("submit", event => {
      event.preventDefault();
      if (fileUpload.files.length === 1) void createEntry(fileUpload.files[0]);
    });
    folderCreateForm.addEventListener("submit", event => {
      event.preventDefault();
      void createEntry(null);
    });
    invoiceLoad.addEventListener("click", () => { void browseInvoices(); });
    revokeSession.addEventListener("click", async () => {
      if (!active?.owner || active.demo || revokeSession.disabled) return;
      if (!window.confirm("Revoke this session? Anyone using this session token will lose access. This is different from disconnecting this browser.")) return;
      const attempt = operation;
      revokeSession.disabled = true;
      refresh.disabled = true;
      status("Requesting session revocation…");
      try {
        const reply = await request("/v1/user/session/revoke", active.token, "POST");
        if (attempt !== operation) return;
        if (reply.status === 401) {
          reset("This session is unavailable. The panel disconnected.");
          return;
        }
        const body = reply.ok ? await reply.json() : null;
        if (attempt !== operation) return;
        if (body?.revoked === true) {
          reset(body.audit_recorded === true ? "Session revoked and recorded in tenant audit."
            : "Session revoked. Audit recording was not confirmed.");
          return;
        }
        status(reply.status === 403 ? "This session cannot be revoked here."
          : reply.status === 409 ? "The session changed before revocation. Revocation was not confirmed."
          : "Session revocation was not confirmed.");
      } catch {
        if (attempt === operation) status("Session revocation was not confirmed.");
      } finally {
        if (attempt === operation) {
          revokeSession.disabled = false;
          refresh.disabled = false;
        }
      }
    });
    fileParent.addEventListener("click", () => {
      if (filePath) void browseFiles(filePath.split("/").slice(0, -1).join("/"));
    });
    healthServer.addEventListener("change", resetHealth);
    serverRevoke.addEventListener("click", async () => {
      const choice = healthServer.selectedOptions[0];
      if (!active?.owner || !choice?.value || choice.dataset.revocable !== "true" || serverRevoke.disabled) return;
      if (!window.confirm("Revoke server " + choice.textContent + " (" + choice.value + ")? This revokes its Terminal authorization. It does not stop or change the remote host.")) return;
      const id = choice.value;
      const attempt = operation;
      const generation = ++healthGeneration;
      serverRevoke.disabled = true;
      healthServer.disabled = true;
      healthButton.disabled = true;
      refresh.disabled = true;
      healthDetails.hidden = true;
      healthStatus.textContent = "";
      serverRevokeStatus.textContent = "Requesting server revocation…";
      const current = () => attempt === operation && generation === healthGeneration;
      try {
        const reply = await request("/v1/user/servers/revoke", active.token, "POST", { id });
        if (!current()) return;
        if (!reply.ok) {
          serverRevokeStatus.textContent = denied(reply) ? "This session cannot revoke the selected server."
            : reply.status === 409 ? "The selected server changed. Refresh inventory before trying again."
            : "Server revocation was not confirmed. Refresh inventory before trying again.";
          if (!denied(reply)) choice.dataset.revocable = "unknown";
          return;
        }
        const body = await reply.json();
        if (!current()) return;
        if (!body || body.id !== id || body.revoked !== true) throw new Error("unexpected revocation response");
        choice.dataset.revocable = "false";
        const row = Array.from(rows.children).find(record => record.dataset.serverId === id);
        if (row?.children[1]) row.children[1].textContent = "Revoked";
        inventoryRecords = inventoryRecords.map(record => record.id === id ? { ...record, revoked: true } : record);
        syncSelectedServer();
        serverRevokeStatus.textContent = body.already_revoked === true ? "This server was already revoked."
          : body.audit_recorded === true ? "Server authorization revoked and recorded in tenant audit."
          : "Server authorization revoked. Audit recording was not confirmed.";
      } catch {
        if (current()) {
          choice.dataset.revocable = "unknown";
          serverRevokeStatus.textContent = "Server revocation was not confirmed. Refresh inventory before trying again.";
        }
      } finally {
        if (current()) {
          healthServer.disabled = false;
          healthButton.disabled = !healthServer.value;
          serverRevoke.disabled = choice.dataset.revocable !== "true";
          refresh.disabled = false;
        }
      }
    });
    healthForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!active?.owner || healthButton.disabled || !healthServer.value) return;
      const selected = healthServer.value;
      const attempt = operation;
      const generation = ++healthGeneration;
      const current = () => attempt === operation && generation === healthGeneration;
      healthButton.disabled = true;
      healthDetails.hidden = true;
      healthStatus.textContent = "Checking connector activity…";
      try {
        const reply = await request("/v1/user/servers/" + encodeURIComponent(selected) + "/health", active.token);
        if (!current()) return;
        if (!reply.ok) {
          healthStatus.textContent = denied(reply) ? "This session is not permitted to check activity."
            : reply.status === 404 ? "This server is not available in your tenant inventory."
            : "Connector activity could not be checked.";
          return;
        }
        const server = await reply.json();
        if (!current()) return;
        if (!server || server.id !== selected) throw new Error("unexpected health response");
        const heartbeat = displayTime(server.last_seen);
        byId("health-state").textContent = describeHealth(server.status, heartbeat);
        byId("health-heartbeat").textContent = heartbeat || "Not recorded";
        byId("health-metrics").textContent = describeMetrics(server.metrics);
        healthDetails.hidden = false;
        healthStatus.textContent = "";
      } catch {
        if (current()) healthStatus.textContent = "Connector activity could not be checked.";
      } finally {
        if (current()) healthButton.disabled = false;
      }
    });

    enrollmentButton.addEventListener("click", async () => {
      if (!active?.owner || enrollmentButton.disabled) return;
      const attempt = operation;
      clearTicket("Requesting an enrollment ticket…");
      enrollmentButton.disabled = true;
      try {
        const reply = await request("/v1/user/enrollment", active.token, "POST", {});
        if (attempt !== operation) return;
        if (!reply.ok) {
          enrollmentStatus.textContent = denied(reply) ? "This session is not permitted to issue enrollment tickets."
            : "Ticket issuance was not confirmed.";
          return;
        }
        const body = await reply.json();
        if (attempt !== operation) return;
        const expiration = body && displayTime(body.expires);
        if (!body || typeof body.token !== "string" || !body.token || body.token.length > 4096
            || !expiration || body.expires * 1000 <= Date.now()) {
          throw new Error("invalid or expired enrollment ticket");
        }
        enrollmentInput.value = body.token;
        ticketExpiry = body.expires * 1000;
        byId("enrollment-expiry").textContent = "Expires " + expiration;
        enrollmentDetails.hidden = false;
        enrollmentStatus.textContent = "Ticket ready. Store it securely before refreshing or closing this panel.";
        const expire = () => {
          const left = ticketExpiry - Date.now();
          if (left <= 0) clearTicket("The enrollment ticket expired.");
          else ticketTimer = setTimeout(expire, Math.min(left, 2147483647));
        };
        expire();
      } catch {
        if (attempt === operation) clearTicket("Ticket issuance was not confirmed.");
      } finally {
        if (attempt === operation) enrollmentButton.disabled = false;
      }
    });

    function validTicket() {
      if (ticketExpiry <= Date.now() || !active?.owner || !enrollmentInput.value) return false;
      return true;
    }

    enrollmentToggle.addEventListener("click", () => {
      if (!validTicket()) return;
      const reveal = enrollmentInput.type === "password";
      enrollmentInput.type = reveal ? "text" : "password";
      enrollmentToggle.textContent = reveal ? "Hide ticket" : "Reveal ticket";
      enrollmentToggle.setAttribute("aria-pressed", String(reveal));
    });
    byId("copy-enrollment").addEventListener("click", async () => {
      if (!validTicket()) return;
      const attempt = operation;
      const ticket = enrollmentInput.value;
      try {
        await navigator.clipboard.writeText(ticket);
        if (attempt === operation && enrollmentInput.value === ticket) {
          enrollmentStatus.textContent = "Ticket copied to clipboard.";
        }
      } catch {
        if (attempt === operation && enrollmentInput.value === ticket) {
          enrollmentStatus.textContent = "Clipboard access is unavailable. Reveal the ticket to copy it manually.";
        }
      }
    });
    byId("clear-enrollment").addEventListener("click", () => {
      clearTicket("Ticket cleared from this panel. This does not revoke it.");
    });
  }

  byId("session-login").addEventListener("submit", (event) => {
    event.preventDefault();
    const input = byId("bearer");
    const presented = input.value.trim();
    input.value = "";
    if (presented) void load(presented);
  });

  const demo = byId("demo-login");
  if (operations && demo) {
    demo.addEventListener("submit", async (event) => {
      event.preventDefault();
      const attempt = ++operation;
      const input = byId("demo-password");
      const data = JSON.stringify({ username: byId("demo-username").value, password: input.value });
      input.value = "";
      status("Signing in…");
      try {
        const result = await fetch("/v1/demo/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: data,
          credentials: "omit",
          cache: "no-store",
          redirect: "error"
        });
        if (attempt !== operation) return;
        if (result.status === 404 || result.status === 503) {
          reset("Demo sign-in is not enabled on this deployment. Use a valid session token instead.");
          return;
        }
        if (result.status === 429) {
          reset("Too many sign-in attempts. Wait a minute before trying again.");
          return;
        }
        if (!result.ok) {
          reset("Demo sign-in was not accepted.");
          return;
        }
        const body = await result.json();
        if (attempt !== operation) return;
        if (typeof body.token !== "string" || !body.token || body.token.length > 256) {
          throw new Error("missing session");
        }
        await load(body.token, true);
      } catch {
        if (attempt === operation) reset("Demo sign-in is unavailable.");
      }
    });
  }

  refresh.addEventListener("click", () => {
    if (active) void load(active.token, active.demo);
  });
  window.addEventListener("pagehide", () => reset(""));
  byId("disconnect").addEventListener("click", () => {
    reset("Disconnected. The token was removed from this panel.");
  });
})();
