const state = { alerts: [], incidents: [] };

const el = (id) => document.getElementById(id);
const fmt = (value) => new Date(value).toLocaleString();
const label = (value) => String(value || "").replaceAll("_", " ");

async function requestJson(url, options = {}) {
  const response = await fetch(url, options);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed with ${response.status}`);
  }
  return response.json();
}

function params(base, values) {
  const query = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value) query.set(key, value);
  });
  const text = query.toString();
  return text ? `${base}?${text}` : base;
}

async function loadData() {
  el("alertState").textContent = "Loading";
  el("incidentState").textContent = "Loading";
  const search = el("searchInput").value.trim();
  const severity = el("severityFilter").value;
  const status = el("statusFilter").value;
  try {
    const [alerts, incidents] = await Promise.all([
      requestJson(params("/api/alerts", { search, severity })),
      requestJson(params("/api/incidents", { search, severity, status })),
    ]);
    state.alerts = alerts;
    state.incidents = incidents;
    render();
  } catch (error) {
    el("alertState").textContent = error.message;
    el("incidentState").textContent = error.message;
  }
}

function pill(value) {
  return `<span class="pill ${value}">${label(value)}</span>`;
}

function renderSummary() {
  el("openCount").textContent = state.incidents.filter((item) => item.status === "open").length;
  el("alertCount").textContent = state.alerts.length;
  el("highCount").textContent = state.alerts.filter((item) => ["high", "critical"].includes(item.severity)).length;
  el("sourceCount").textContent = new Set(state.alerts.map((item) => item.source_ip)).size;
}

function renderAlerts() {
  const rows = el("alertRows");
  rows.innerHTML = "";
  if (!state.alerts.length) {
    rows.innerHTML = `<tr><td colspan="5" class="empty-row">No alerts match the current filters.</td></tr>`;
    el("alertState").textContent = "Empty";
    return;
  }
  state.alerts.forEach((alert) => {
    const row = document.createElement("tr");
    row.tabIndex = 0;
    row.innerHTML = `
      <td>${pill(alert.severity)}</td>
      <td>${label(alert.alert_type)}</td>
      <td>${alert.source_ip}</td>
      <td>${alert.affected_usernames.join(", ") || "Unknown"}</td>
      <td>${fmt(alert.last_seen)}</td>`;
    row.addEventListener("click", () => showAlert(alert.id));
    rows.appendChild(row);
  });
  el("alertState").textContent = `${state.alerts.length} shown`;
}

function renderIncidents() {
  const rows = el("incidentRows");
  rows.innerHTML = "";
  if (!state.incidents.length) {
    rows.innerHTML = `<tr><td colspan="5" class="empty-row">No incidents match the current filters.</td></tr>`;
    el("incidentState").textContent = "Empty";
    return;
  }
  state.incidents.forEach((incident) => {
    const row = document.createElement("tr");
    row.tabIndex = 0;
    row.innerHTML = `
      <td>${pill(incident.status)}</td>
      <td>${pill(incident.severity)}</td>
      <td>${incident.title}</td>
      <td>${incident.source_ip || "Unknown"}</td>
      <td>${fmt(incident.updated_at)}</td>`;
    row.addEventListener("click", () => showIncident(incident.id));
    rows.appendChild(row);
  });
  el("incidentState").textContent = `${state.incidents.length} shown`;
}

function showAlert(id) {
  const alert = state.alerts.find((item) => item.id === id);
  if (!alert) return;
  el("alertDetails").classList.remove("empty");
  el("alertDetails").innerHTML = `
    <h3>${label(alert.alert_type)} ${pill(alert.severity)}</h3>
    <p>${alert.explanation}</p>
    <dl>
      <dt>Confidence</dt><dd>${Math.round(alert.confidence * 100)}%</dd>
      <dt>Source IP</dt><dd>${alert.source_ip}</dd>
      <dt>Target host</dt><dd>${alert.target_hostname || "Unknown"}</dd>
      <dt>Window</dt><dd>${fmt(alert.first_seen)} to ${fmt(alert.last_seen)}</dd>
      <dt>Events</dt><dd>${alert.event_count}</dd>
    </dl>
    <h4>Evidence</h4>
    <pre>${JSON.stringify(alert.evidence, null, 2)}</pre>`;
}

function showIncident(id) {
  const incident = state.incidents.find((item) => item.id === id);
  if (!incident) return;
  const history = incident.status_history.map((item) => `<li>${fmt(item.created_at)}: ${label(item.from_status || "new")} to ${label(item.to_status)} by ${item.changed_by}</li>`).join("");
  const notes = incident.notes.map((item) => `<li><strong>${item.author}</strong> ${fmt(item.created_at)}<br>${item.note}</li>`).join("");
  el("incidentDetails").classList.remove("empty");
  el("incidentDetails").innerHTML = `
    <h3>${incident.title} ${pill(incident.status)}</h3>
    <p>${incident.summary}</p>
    <dl>
      <dt>Severity</dt><dd>${pill(incident.severity)}</dd>
      <dt>Users</dt><dd>${incident.affected_usernames.join(", ") || "Unknown"}</dd>
      <dt>Alerts</dt><dd>${incident.alert_ids.join(", ") || "None"}</dd>
    </dl>
    <form class="note-form" data-id="${incident.id}">
      <select name="status">
        <option value="open">Open</option>
        <option value="investigating">Investigating</option>
        <option value="resolved">Resolved</option>
        <option value="false_positive">False positive</option>
      </select>
      <textarea name="note" rows="3" placeholder="Analyst note"></textarea>
      <button type="submit">Save update</button>
    </form>
    <h4>Status history</h4><ul class="timeline">${history || "<li>No history recorded.</li>"}</ul>
    <h4>Notes</h4><ul class="timeline">${notes || "<li>No notes yet.</li>"}</ul>`;
  el("incidentDetails").querySelector("select").value = incident.status;
}

function render() {
  renderSummary();
  renderAlerts();
  renderIncidents();
}

async function submitText() {
  const logText = el("logText").value;
  el("ingestStatus").textContent = "Submitting";
  try {
    const body = await requestJson("/api/ingest/text", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ log_text: logText }),
    });
    el("ingestStatus").textContent = `${body.parsed_events} events parsed, ${body.alerts_created} alerts created`;
    await loadData();
  } catch (error) {
    el("ingestStatus").textContent = error.message;
  }
}

async function uploadFile(event) {
  event.preventDefault();
  const file = el("fileInput").files[0];
  if (!file) return;
  const form = new FormData();
  form.append("file", file);
  el("ingestStatus").textContent = "Uploading";
  try {
    const body = await requestJson("/api/ingest/upload", { method: "POST", body: form });
    el("ingestStatus").textContent = `${body.parsed_events} events parsed, ${body.alerts_created} alerts created`;
    await loadData();
  } catch (error) {
    el("ingestStatus").textContent = error.message;
  }
}

document.addEventListener("submit", async (event) => {
  if (event.target.matches(".note-form")) {
    event.preventDefault();
    const id = event.target.dataset.id;
    const status = event.target.status.value;
    const note = event.target.note.value.trim();
    await requestJson(`/api/incidents/${id}/status`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status, changed_by: "analyst" }),
    });
    if (note) {
      await requestJson(`/api/incidents/${id}/notes`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ author: "analyst", note }),
      });
    }
    await loadData();
  }
});

el("refreshButton").addEventListener("click", loadData);
el("submitText").addEventListener("click", submitText);
el("uploadForm").addEventListener("submit", uploadFile);
["searchInput", "severityFilter", "statusFilter"].forEach((id) => el(id).addEventListener("change", loadData));
loadData();
