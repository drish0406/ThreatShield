/**
 * MalGuard Blocked Warning Interstitial Handler
 */

document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get("url") || "Unknown Destination";
  const threatType = params.get("type") || "malware";
  const confidence = params.get("conf") || "95";
  const entropy = params.get("entropy") || "3.85";

  // Populate UI
  document.getElementById("targetUrl").textContent = targetUrl;
  document.getElementById("targetUrl").title = targetUrl;
  document.getElementById("threatType").textContent = threatType.toUpperCase();
  document.getElementById("threatBadge").textContent = `${threatType.toUpperCase()} ATTACK PREVENTED`;

  const confVal = parseInt(confidence, 10) || 90;
  document.getElementById("confText").textContent = `${confVal}%`;
  document.getElementById("confBar").style.setProperty("--conf-percent", `${confVal}%`);
  document.getElementById("entropyVal").textContent = entropy;

  // Actions
  document.getElementById("goBackBtn").addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = "https://www.google.com";
    }
  });

  const advancedBtn = document.getElementById("advancedBtn");
  const drawer = document.getElementById("forensicDrawer");
  advancedBtn.addEventListener("click", () => {
    drawer.classList.toggle("hidden");
    advancedBtn.textContent = drawer.classList.contains("hidden")
      ? "Advanced Forensic Info"
      : "Hide Forensic Info";
  });

  document.getElementById("proceedBtn").addEventListener("click", () => {
    if (confirm("WARNING: Proceeding may expose your system to malicious credential harvesting, drive-by downloads, or exploit payloads. Are you certain?")) {
      chrome.runtime.sendMessage({
        action: "bypassUrl",
        url: targetUrl,
      });
    }
  });
});
