/**
 * MalGuard Extension - Background Service Worker (Manifest V3)
 * Intercepts browser navigation for real-time ML scoring and tracks download provenance.
 */

const CONFIG = {
  API_BASE_URL: "http://127.0.0.1:8000/api/v1",
  CLASSIFY_ENDPOINT: "http://127.0.0.1:8000/api/v1/classify",
  TELEMETRY_ENDPOINT: "http://127.0.0.1:8000/api/v1/telemetry/web-event",
  DEFAULT_THRESHOLD: 0.70,
  CACHE_TTL_MS: 60000, // 1 minute
};

// In-memory prediction cache
const urlCache = new Map();

// Helper: Check if protection is enabled
async function isProtectionEnabled() {
  const data = await chrome.storage.local.get({ protectionEnabled: true });
  return data.protectionEnabled;
}

// Helper: Check if URL is internal or exempt
function isExemptUrl(url) {
  if (!url) return true;
  const lower = url.toLowerCase();
  return (
    lower.startsWith("chrome://") ||
    lower.startsWith("chrome-extension://") ||
    lower.startsWith("about:") ||
    lower.startsWith("edge://") ||
    lower.startsWith("file://") ||
    lower.includes("127.0.0.1:8000") ||
    lower.includes("localhost:8000")
  );
}

// Update Extension Badge
function updateBadge(threatType) {
  if (threatType && threatType !== "benign") {
    chrome.action.setBadgeBackgroundColor({ color: "#EF4444" });
    chrome.action.setBadgeText({ text: "!" });
  } else {
    chrome.action.setBadgeText({ text: "" });
  }
}

// 1. Intercept Navigation
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only inspect top-level frame navigations (frameId 0)
  if (details.frameId !== 0) return;

  const targetUrl = details.url;
  if (isExemptUrl(targetUrl)) return;

  const enabled = await isProtectionEnabled();
  if (!enabled) return;

  // Check cache
  const cached = urlCache.get(targetUrl);
  if (cached && Date.now() - cached.timestamp < CONFIG.CACHE_TTL_MS) {
    if (cached.data.is_malicious && cached.data.confidence >= CONFIG.DEFAULT_THRESHOLD) {
      redirectBlocked(details.tabId, targetUrl, cached.data);
    }
    return;
  }

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 1200); // 1.2s timeout

    const response = await fetch(CONFIG.CLASSIFY_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (response.ok) {
      const data = await response.json();
      urlCache.set(targetUrl, { data, timestamp: Date.now() });

      if (data.is_malicious && data.confidence >= CONFIG.DEFAULT_THRESHOLD) {
        console.warn(`[MalGuard] Blocked malicious link (${data.threat_type}): ${targetUrl}`);
        // Increment blocked count in storage
        const stats = await chrome.storage.local.get({ blockedCount: 0 });
        chrome.storage.local.set({ blockedCount: stats.blockedCount + 1 });
        updateBadge(data.threat_type);
        redirectBlocked(details.tabId, targetUrl, data);
      } else {
        updateBadge("benign");
      }
    }
  } catch (err) {
    // If backend is unreachable or timed out, fail-open to preserve browsing
    console.debug("[MalGuard] Classification bypass or timeout:", err.message);
  }
});

function redirectBlocked(tabId, targetUrl, threatData) {
  const blockPageUrl =
    chrome.runtime.getURL("pages/blocked.html") +
    `?url=${encodeURIComponent(targetUrl)}` +
    `&type=${encodeURIComponent(threatData.threat_type)}` +
    `&conf=${encodeURIComponent(Math.round(threatData.confidence * 100))}` +
    `&entropy=${encodeURIComponent(threatData.lexical_features?.shannon_entropy?.toFixed(2) || "N/A")}`;

  chrome.tabs.update(tabId, { url: blockPageUrl });
}

// 2. Intercept Download Initiation (Cross-Layer Threat Correlation)
chrome.downloads.onCreated.addListener(async (downloadItem) => {
  try {
    const rawFilename = downloadItem.filename ? downloadItem.filename.split(/[\\/]/).pop() : "";
    const payload = {
      event_type: "DOWNLOAD_TRIGGER",
      url: downloadItem.url,
      download_filename: rawFilename,
      referrer: downloadItem.referrer || "",
      timestamp: new Date().toISOString().replace("T", " ").substring(0, 19),
    };

    console.info("[MalGuard] Download intercepted for correlation:", payload);

    await fetch(CONFIG.TELEMETRY_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch (err) {
    console.debug("[MalGuard] Download telemetry send failed:", err.message);
  }
});

// Listener for messages from popup or blocked page
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "getStats") {
    chrome.storage.local.get({ blockedCount: 0, protectionEnabled: true }, (res) => {
      sendResponse(res);
    });
    return true;
  }
  if (message.action === "bypassUrl") {
    // Whitelist specific URL for 5 minutes
    if (message.url) {
      urlCache.set(message.url, {
        data: { is_malicious: false, threat_type: "benign", confidence: 1.0 },
        timestamp: Date.now() + 300000,
      });
      if (sender.tab?.id) {
        chrome.tabs.update(sender.tab.id, { url: message.url });
      }
    }
  }
});
