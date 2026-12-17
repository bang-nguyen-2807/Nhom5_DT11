const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const apiBaseInput = document.querySelector("#api-base-url");
const connectButton = document.querySelector("#connect-button");
const toast = document.querySelector("#toast");
const documentInput = document.querySelector("#document-content");

let apiBaseUrl = localStorage.getItem("ecdsaApiBaseUrl") || DEFAULT_API_BASE;
let savedDocumentContent = null;
let toastTimeout;

apiBaseInput.value = apiBaseUrl;

async function requestApi(path, options = {}) {
  const { timeoutMs = 30000, ...fetchOptions } = options;
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
  let response;

  try {
    response = await fetch(`${apiBaseUrl.replace(/\/+$/, "")}${path}`, {
      ...fetchOptions,
      signal: controller.signal,
      headers: {
        ...(fetchOptions.body ? { "Content-Type": "application/json" } : {}),
        ...fetchOptions.headers,
      },
    });
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error(`Yêu cầu quá thời gian chờ (${Math.ceil(timeoutMs / 1000)} giây).`);
    }
    throw new Error(`Không kết nối được API tại ${apiBaseUrl}. Hãy kiểm tra máy chủ FastAPI. Chi tiết: ${error.message}`);
  } finally {
    window.clearTimeout(timeoutId);
  }

  const responseText = await response.text();
  let data = {};

  if (responseText) {
    try {
      data = JSON.parse(responseText);
    } catch {
      data = { detail: responseText };
    }
  }

  if (!response.ok) {
    const detail = typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`;
    throw new Error(detail);
  }

  return data;
}

function setApiStatus(state, message, detail = "") {
  const statusLight = document.querySelector("#sidebar-status-light");
  const statusLabel = document.querySelector("#sidebar-status-label");
  const statusDetail = document.querySelector("#sidebar-status-detail");
  const overviewStatus = document.querySelector("#overview-api-status");
  const overviewCaption = document.querySelector("#overview-api-caption");

  statusLight.classList.toggle("is-online", state === "online");
  statusLight.classList.toggle("is-error", state === "error");
  statusLabel.textContent = message;
  statusDetail.textContent = detail || apiBaseUrl;
  overviewStatus.textContent = state === "online" ? "Đã kết nối" : state === "error" ? "Mất kết nối" : "Đang chờ";
  overviewCaption.textContent = apiBaseUrl.replace(/^https?:\/\//, "");
}

function showToast(message, isError = false) {
  window.clearTimeout(toastTimeout);
  toast.textContent = message;
  toast.classList.toggle("is-error", isError);
  toast.classList.add("is-visible");
  toastTimeout = window.setTimeout(() => toast.classList.remove("is-visible"), 3600);
}

function setBusy(button, busy, busyText = "Đang xử lý...") {
  if (busy) {
    button.dataset.originalText = button.textContent.trim();
    button.textContent = busyText;
    button.disabled = true;
    return;
  }

  button.textContent = button.dataset.originalText || button.textContent;
  button.disabled = false;
}

function navigateTo(viewName) {
  document.querySelectorAll("[data-view]").forEach((button) => {
    const active = button.dataset.view === viewName;
    button.classList.toggle("is-active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  document.querySelectorAll("[data-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.panel !== viewName;
  });
  window.scrollTo({ top: 0, behavior: "smooth" });

}

async function connectApi() {
  apiBaseUrl = apiBaseInput.value.trim().replace(/\/+$/, "");
  if (!apiBaseUrl) {
    setApiStatus("error", "Thiếu địa chỉ API", "Nhập URL máy chủ FastAPI");
    showToast("Vui lòng nhập địa chỉ API.", true);
    return;
  }

  localStorage.setItem("ecdsaApiBaseUrl", apiBaseUrl);
  connectButton.disabled = true;
  connectButton.textContent = "Đang kiểm tra...";
  setApiStatus("checking", "Đang kết nối", apiBaseUrl);

  try {
    const data = await requestApi("/openapi.json");
    const apiTitle = data.info?.title || "FastAPI";
    setApiStatus("online", "API đã kết nối", apiTitle);
    showToast(`Đã kết nối API · ${apiTitle}.`);
  } catch (error) {
    setApiStatus("error", "Không kết nối được", error.message);
    showToast(`Không kết nối được API: ${error.message}`, true);
  } finally {
    connectButton.disabled = false;
    connectButton.textContent = "Kiểm tra API";
  }
}

function makeDocumentActionPayload(content) {
  return JSON.stringify({ content });
}

async function createKeypair() {
  const button = document.querySelector("#create-key-button");
  if (!window.confirm("Tạo khóa mới sẽ ghi đè private.pem và public.pem hiện tại trên máy chủ. Tiếp tục?")) return;

  setBusy(button, true, "Đang tạo khóa...");
  const result = document.querySelector("#key-result");
  result.hidden = false;
  result.classList.remove("is-error");
  result.textContent = "Đang tạo cặp khóa ECDSA P-256...";

  try {
    const data = await requestApi("/api/keys/createKeyPair", { method: "POST" });
    document.querySelector("#key-state").textContent = "Đã tạo cặp khóa demo trên máy chủ";
    result.textContent = `${data.message} Khóa riêng: ${data.private_key}. Khóa công khai: ${data.public_key}. ${data.warning}`;
    showToast("Đã tạo cặp khóa demo.");
  } catch (error) {
    result.classList.add("is-error");
    result.textContent = `Không tạo được khóa: ${error.message}`;
    showToast(error.message, true);
  } finally {
    setBusy(button, false);
  }
}

async function saveDocument() {
  const button = document.querySelector("#save-document-button");
  const content = documentInput.value;
  if (!content.trim()) {
    showToast("Văn bản không được để trống.", true);
    documentInput.focus();
    return;
  }

  setBusy(button, true, "Đang lưu...");
  try {
    const data = await requestApi("/api/documents/sample", {
      method: "PUT",
      body: makeDocumentActionPayload(content),
    });
    savedDocumentContent = content;
    updateDocumentState();
    showToast(`${data.message} ${data.filename} · ${data.characters} ký tự.`);
  } catch (error) {
    showToast(`Không lưu được văn bản: ${error.message}`, true);
  } finally {
    setBusy(button, false);
  }
}

function updateDocumentState() {
  const count = Array.from(documentInput.value).length;
  document.querySelector("#character-count").textContent = count.toLocaleString("vi-VN");
  const status = document.querySelector("#document-save-state");
  const isSaved = savedDocumentContent !== null && savedDocumentContent === documentInput.value;
  status.textContent = isSaved ? "Đã lưu" : documentInput.value ? "Có thay đổi chưa lưu" : "Chưa lưu";
  status.classList.toggle("is-saved", isSaved);
  status.classList.toggle("is-dirty", !isSaved && Boolean(documentInput.value));
}

function showSignatureResult({ title, detail, meta = "", isError = false }) {
  const result = document.querySelector("#signature-result");
  result.classList.toggle("is-error", isError);
  result.querySelector(".result-mark").textContent = isError ? "×" : "✓";
  result.querySelector("strong").textContent = title;
  result.querySelector("small").textContent = detail;
  document.querySelector("#signature-meta").textContent = meta;
}

function updateOperationResult(element, { title, detail, isError = false }) {
  element.classList.toggle("is-error", isError);
  element.classList.toggle("is-success", !isError);
  element.querySelector(".result-mark").textContent = isError ? "×" : "✓";
  element.querySelector("strong").textContent = title;
  element.querySelector("small").textContent = detail;
}

function appendDetail(container, label, value) {
  const item = document.createElement("div");
  item.className = "detail-item";
  const caption = document.createElement("span");
  caption.textContent = label;
  const content = document.createElement("strong");
  content.textContent = value;
  item.append(caption, content);
  container.append(item);
}

function showVerificationDialog({ title, message, isError = false, details = [] }) {
  const dialog = document.querySelector("#verification-dialog");
  const mark = document.querySelector("#verification-dialog-mark");
  const detailGrid = document.querySelector("#verification-dialog-details");

  dialog.classList.toggle("is-error", isError);
  mark.textContent = isError ? "×" : "✓";
  document.querySelector("#verification-dialog-title").textContent = title;
  document.querySelector("#verification-dialog-message").textContent = message;
  detailGrid.replaceChildren();
  details.forEach(([label, value]) => appendDetail(detailGrid, label, value));
  detailGrid.hidden = details.length === 0;
  if (!dialog.open) dialog.showModal();
}

async function verifySignature() {
  const button = document.querySelector("#verify-button");
  const result = document.querySelector("#verification-result");
  const details = document.querySelector("#verification-details");
  details.replaceChildren();
  details.hidden = true;
  result.classList.remove("is-error", "is-success");
  result.querySelector(".result-mark").textContent = "…";
  result.querySelector("strong").textContent = "Đang xác minh chữ ký...";
  result.querySelector("small").textContent = "Đang gửi yêu cầu đến máy chủ FastAPI.";
  setBusy(button, true, "Đang xác minh...");

  try {
    const data = await requestApi("/api/signatures/verify-sample", { method: "POST" });
    const isError = !data.valid;
    const title = data.valid ? "Chữ ký hợp lệ" : "Chữ ký không hợp lệ";
    const message = data.message || title;
    const resultDetails = [
      ["VĂN BẢN", data.filename],
      ["CHỮ KÝ", data.signature_filename],
      ["KHÓA CÔNG KHAI", data.public_key_filename],
      ["KÍCH THƯỚC", `${data.document_bytes} bytes · chữ ký ${data.signature_bytes} bytes`],
    ].filter(([, value]) => value !== undefined && value !== null);

    updateOperationResult(result, {
      title,
      detail: message,
      isError,
    });
    resultDetails.forEach(([label, value]) => appendDetail(details, label, String(value)));
    details.hidden = resultDetails.length === 0;
    showVerificationDialog({ title, message, isError, details: resultDetails });
    showToast(message, isError);
  } catch (error) {
    updateOperationResult(result, { title: "Không thể xác minh", detail: error.message, isError: true });
    showVerificationDialog({
      title: "Lỗi xác minh",
      message: error.message,
      isError: true,
    });
    showToast(`Xác minh thất bại: ${error.message}`, true);
  } finally {
    setBusy(button, false);
  }
}

function renderNonceRecords(records) {
  const container = document.querySelector("#nonce-records");
  container.replaceChildren();
  records.forEach((record, index) => {
    const card = document.createElement("article");
    card.className = "record-card";
    const heading = document.createElement("span");
    heading.className = "eyebrow";
    heading.textContent = `BẢN GHI 0${index + 1}`;
    const documentName = document.createElement("h2");
    documentName.textContent = record.document;
    const rValue = document.createElement("p");
    rValue.append("r = ");
    const rCode = document.createElement("code");
    rCode.textContent = String(record.r);
    rValue.append(rCode);
    const sValue = document.createElement("p");
    sValue.append("s = ");
    const sCode = document.createElement("code");
    sCode.textContent = String(record.s);
    sValue.append(sCode);
    card.append(heading, documentName, rValue, sValue);
    container.append(card);
  });
}

async function simulateNonce() {
  const button = document.querySelector("#simulate-nonce-button");
  const result = document.querySelector("#nonce-result");
  setBusy(button, true, "Đang mô phỏng...");

  try {
    const data = await requestApi("/api/nonce/simulate", {
      method: "POST",
      body: JSON.stringify({ scenario: document.querySelector("#nonce-scenario").value }),
    });
    updateOperationResult(result, {
      title: data.nonce_reuse_alert ? "Phát hiện dấu hiệu tái dùng nonce" : "Không phát hiện cảnh báo nonce",
      detail: data.message,
      isError: data.nonce_reuse_alert,
    });
    renderNonceRecords(data.records);
    showToast(data.message, data.nonce_reuse_alert);
  } catch (error) {
    updateOperationResult(result, { title: "Không chạy được mô phỏng", detail: error.message, isError: true });
    showToast(`Mô phỏng thất bại: ${error.message}`, true);
  } finally {
    setBusy(button, false);
  }
}

function renderTestResults(container, rows) {
  container.replaceChildren();
  if (!rows || rows.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "Không có kết quả kiểm thử để hiển thị.";
    container.append(empty);
    return;
  }

  const table = document.createElement("table");
  const header = document.createElement("thead");
  const headerRow = document.createElement("tr");
  ["MÃ CA", "NHÓM", "KỊCH BẢN", "MONG ĐỢI", "THỰC TẾ", "TRẠNG THÁI"].forEach((label) => {
    const cell = document.createElement("th");
    cell.textContent = label;
    headerRow.append(cell);
  });
  header.append(headerRow);
  const body = document.createElement("tbody");
  rows.forEach((row) => {
    const tableRow = document.createElement("tr");
    const values = [
      row.test_id,
      row.group_name || row.group_code || "—",
      row.scenario || "—",
      row.expected || "—",
      row.actual || "—",
      row.status || "—",
    ];
    values.forEach((value, index) => {
      const cell = document.createElement("td");
      cell.textContent = value;
      if (index === 5) {
        const status = String(value).toUpperCase();
        cell.className = status === "PASS" ? "status-pass" : status === "FAIL" ? "status-fail" : "";
      }
      tableRow.append(cell);
    });
    body.append(tableRow);
  });
  table.append(header, body);
  const wrapper = document.createElement("div");
  wrapper.className = "table-scroll";
  wrapper.append(table);
  container.append(wrapper);
}

function updateSuiteSummary(element, data) {
  element.hidden = false;
  element.classList.toggle("is-error", !data.all_passed);
  element.replaceChildren();
  const title = document.createElement("strong");
  title.textContent = data.message || `Hoàn tất: ${data.passed}/${data.total} ca đạt.`;
  const detail = document.createElement("span");
  const duration = Number.isFinite(Number(data.duration_seconds))
    ? ` · ${Number(data.duration_seconds).toFixed(2)} giây`
    : "";
  detail.textContent = `${data.passed} đạt · ${data.failed} thất bại${duration}`;
  element.append(title, detail);
}

function renderTestCases(testCases) {
  const list = document.querySelector("#test-case-list");
  list.replaceChildren();
  if (!testCases.length) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "Nhóm này không có ca kiểm thử.";
    list.append(empty);
    return;
  }

  testCases.forEach((testCase) => {
    const label = document.createElement("label");
    label.className = "test-case";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.value = testCase.test_id;
    checkbox.checked = selectedTestIds.has(testCase.test_id);
    const copy = document.createElement("span");
    copy.className = "test-case-copy";
    const heading = document.createElement("strong");
    heading.textContent = `${testCase.test_id} · ${testCase.group_name}`;
    const description = document.createElement("small");
    description.textContent = testCase.description;
    copy.append(heading, description);
    label.append(checkbox, copy);
    list.append(label);
  });
}

let selectedTestIds = new Set();
let hasLoadedTestGroups = false;

async function loadTestCases() {
  const button = document.querySelector("#load-tests-button");
  const groupSelect = document.querySelector("#test-group");
  const list = document.querySelector("#test-case-list");
  setBusy(button, true, "Đang tải...");

  try {
    const group = groupSelect.value;
    const query = group ? `?group=${encodeURIComponent(group)}` : "";
    const data = await requestApi(`/api/tests${query}`);
    if (!hasLoadedTestGroups) {
      data.groups.forEach((item) => {
        const option = document.createElement("option");
        option.value = item.group_code;
        option.textContent = `${item.group_code} · ${item.group_name}`;
        groupSelect.append(option);
      });
      hasLoadedTestGroups = true;
    }
    renderTestCases(data.test_cases);
    showToast(data.message);
  } catch (error) {
    list.replaceChildren();
    const message = document.createElement("p");
    message.className = "empty-state is-error";
    message.textContent = `Không tải được danh sách: ${error.message}`;
    list.append(message);
    showToast(`Không tải được danh sách kiểm thử: ${error.message}`, true);
  } finally {
    setBusy(button, false);
  }
}

async function runTests({ group = "", testIds = null, button, summary, results }) {
  setBusy(button, true, "Đang chạy...");
  summary.hidden = true;
  results.replaceChildren();

  try {
    const payload = {};
    if (group) payload.group = group;
    if (testIds && testIds.length) payload.test_ids = testIds;
    const data = await requestApi("/api/tests/run", {
      method: "POST",
      body: JSON.stringify(payload),
      timeoutMs: 75000,
    });
    updateSuiteSummary(summary, data);
    renderTestResults(results, data.results);
    showToast(data.message, !data.all_passed);
    return data;
  } catch (error) {
    summary.hidden = false;
    summary.classList.add("is-error");
    summary.replaceChildren();
    const message = document.createElement("strong");
    message.textContent = `Không chạy được kiểm thử: ${error.message}`;
    summary.append(message);
    showToast(`Chạy kiểm thử thất bại: ${error.message}`, true);
    return null;
  } finally {
    setBusy(button, false);
  }
}

async function recoverPrivateKey() {
  const button = document.querySelector("#recover-key-button");
  await runTests({
    group: "NHOM_4",
    button,
    summary: document.querySelector("#recovery-summary"),
    results: document.querySelector("#recovery-results"),
  });
}

async function loadLatestResults() {
  const button = document.querySelector("#load-latest-results-button");
  const summary = document.querySelector("#test-summary");
  const results = document.querySelector("#test-results");
  setBusy(button, true, "Đang tải...");

  try {
    const data = await requestApi("/api/tests/results");
    updateSuiteSummary(summary, data);
    renderTestResults(results, data.results);
    showToast(data.message, !data.all_passed);
  } catch (error) {
    summary.hidden = false;
    summary.classList.add("is-error");
    summary.replaceChildren();
    const message = document.createElement("strong");
    message.textContent = `Không tải được kết quả: ${error.message}`;
    summary.append(message);
    results.replaceChildren();
    showToast(`Không tải được kết quả gần nhất: ${error.message}`, true);
  } finally {
    setBusy(button, false);
  }
}

async function signDocument() {
  if (savedDocumentContent === null || savedDocumentContent !== documentInput.value) {
    showToast("Hãy lưu phiên bản hiện tại trước khi ký.", true);
    document.querySelector("#save-document-button").focus();
    return;
  }

  const button = document.querySelector("#sign-button");
  setBusy(button, true, "Đang ký...");
  try {
    const data = await requestApi("/api/signatures/sign-sample", { method: "POST" });
    showSignatureResult({
      title: "Đã tạo chữ ký",
      detail: data.message,
      meta: `${data.signature_filename} · ${data.signature_bytes} bytes · ${data.algorithm}`,
    });
    showToast("Văn bản đã được ký.");
  } catch (error) {
    showSignatureResult({ title: "Không ký được", detail: error.message, isError: true });
    showToast(error.message, true);
  } finally {
    setBusy(button, false);
  }
}

document.querySelectorAll("[data-view]").forEach((button) => {
  button.addEventListener("click", () => navigateTo(button.dataset.view));
});
document.querySelector(".brand").addEventListener("click", (event) => {
  event.preventDefault();
  navigateTo("overview");
});
document.querySelectorAll("[data-go]").forEach((button) => {
  button.addEventListener("click", () => navigateTo(button.dataset.go));
});
document.querySelector("#api-connect-form").addEventListener("submit", (event) => {
  event.preventDefault();
  connectApi();
});
document.querySelector("#create-key-button").addEventListener("click", createKeypair);
document.querySelector("#save-document-button").addEventListener("click", saveDocument);
document.querySelector("#sign-button").addEventListener("click", signDocument);
document.querySelector("#verify-button").addEventListener("click", verifySignature);
document.querySelector("#verification-dialog-close").addEventListener("click", () => {
  document.querySelector("#verification-dialog").close();
});
document.querySelector("#verification-dialog-ok").addEventListener("click", () => {
  document.querySelector("#verification-dialog").close();
});
document.querySelector("#verification-dialog").addEventListener("click", (event) => {
  if (event.target === event.currentTarget) event.currentTarget.close();
});
document.querySelector("#simulate-nonce-button").addEventListener("click", simulateNonce);
document.querySelector("#recover-key-button").addEventListener("click", recoverPrivateKey);
document.querySelector("#load-tests-button").addEventListener("click", loadTestCases);
document.querySelector("#load-latest-results-button").addEventListener("click", loadLatestResults);
document.querySelector("#test-group").addEventListener("change", loadTestCases);
document.querySelector("#test-case-list").addEventListener("change", (event) => {
  if (event.target.matches('input[type="checkbox"]')) {
    if (event.target.checked) selectedTestIds.add(event.target.value);
    else selectedTestIds.delete(event.target.value);
  }
});
document.querySelector("#run-tests-button").addEventListener("click", () => {
  const group = document.querySelector("#test-group").value;
  const selectedIds = selectedTestIds.size ? Array.from(selectedTestIds) : null;
  runTests({
    group: selectedIds ? "" : group,
    testIds: selectedIds,
    button: document.querySelector("#run-tests-button"),
    summary: document.querySelector("#test-summary"),
    results: document.querySelector("#test-results"),
  });
});
documentInput.addEventListener("input", updateDocumentState);

connectApi();