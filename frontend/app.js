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
  const response = await fetch(`${apiBaseUrl.replace(/\/+$/, "")}${path}`, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });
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
documentInput.addEventListener("input", updateDocumentState);

connectApi();