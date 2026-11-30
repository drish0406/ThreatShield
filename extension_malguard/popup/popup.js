/**
 * MalGuard Popup Controller
 */

document.addEventListener("DOMContentLoaded", async () => {
  const toggle = document.getElementById("protectionToggle");
  const blockedEl = document.getElementById("blockedCount");
  const dot = document.getElementById("apiStatusDot");
  const backendText = document.getElementById("backendStatusText");
  const openDashBtn = document.getElementById("openDashboardBtn");

  // Load initial settings
  const stored = await chrome.storage.local.get({
    protectionEnabled: true,
    blockedCount: 0,
  });

  toggle.checked = stored.protectionEnabled;
  blockedEl.textContent = stored.blockedCount;

  // Check Backend Health
  try {
    const res = await fetch("http://127.0.0.1:8000/health", { method: "GET" });
    if (res.ok) {
      const data = await res.json();
      dot.className = "status-dot online";
      dot.title = "Connected to Defense API";
      backendText.textContent = `Backend: Online (${data.signatures_count} signatures)`;
    } else {
      throw new Error();
    }
  } catch (err) {
    dot.className = "status-dot offline";
    dot.title = "Backend Service Disconnected";
    backendText.textContent = "Backend: Offline (Check port 8000)";
  }

  // Toggle Listener
  toggle.addEventListener("change", (e) => {
    chrome.storage.local.set({ protectionEnabled: e.target.checked });
  });

  // Open Dashboard
  openDashBtn.addEventListener("click", () => {
    chrome.tabs.create({ url: "http://127.0.0.1:8000/dashboard/" });
  });
});
