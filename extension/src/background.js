// Built-in sites come from the manifest so there is a single list to maintain.
const { matches: BUILT_IN_MATCHES, js: MANIFEST_JS, css: MANIFEST_CSS } =
  chrome.runtime.getManifest().content_scripts[0];
const BUILT_IN_HOSTS = BUILT_IN_MATCHES.map((m) => new URL(m).hostname);
// Firefox's getManifest() returns absolute moz-extension:// URLs, but registerContentScripts only accepts relative paths.
const toRelativePath = (p) => new URL(p, chrome.runtime.getURL("/")).pathname.slice(1);
const CONTENT_JS = MANIFEST_JS.map(toRelativePath);
const CONTENT_CSS = MANIFEST_CSS.map(toRelativePath);
const CUSTOM_SCRIPT_ID = "privatiser-custom-sites";

// Custom sites are the exact https hosts the user granted via optional_host_permissions.
// Wildcard grants (e.g. "https://*/*" from the browser's site-access menu) are ignored on purpose.
function customHostFromPattern(pattern) {
  const m = /^https:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)\/\*$/.exec(pattern);
  return m && !BUILT_IN_HOSTS.includes(m[1]) ? m[1] : null;
}

async function getCustomHosts() {
  const { origins = [] } = await chrome.permissions.getAll();
  return origins.map(customHostFromPattern).filter(Boolean);
}

async function isAllowedSender(sender) {
  if (!sender.tab || !sender.tab.url) return false;
  const url = new URL(sender.tab.url);
  if (url.protocol !== "https:") return false;
  return BUILT_IN_HOSTS.includes(url.hostname) || (await getCustomHosts()).includes(url.hostname);
}

// Serialized so overlapping permission events cannot race on the same script ID.
let customSitesSync = Promise.resolve();
function syncCustomSites() {
  customSitesSync = customSitesSync
    .then(async () => {
      const hosts = await getCustomHosts();
      const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [CUSTOM_SCRIPT_ID] });
      if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: [CUSTOM_SCRIPT_ID] });
      if (!hosts.length) return;
      await chrome.scripting.registerContentScripts([{
        id: CUSTOM_SCRIPT_ID,
        matches: hosts.map((h) => `https://${h}/*`),
        js: CONTENT_JS,
        css: CONTENT_CSS,
      }]);
    })
    .catch((err) => console.error("Privatiser: failed to register custom sites", err));
}

chrome.runtime.onStartup.addListener(syncCustomSites);
chrome.permissions.onAdded.addListener(syncCustomSites);
chrome.permissions.onRemoved.addListener(syncCustomSites);

// === Context Menu ===
chrome.runtime.onInstalled.addListener(() => {
  syncCustomSites();

  chrome.contextMenus.create({
    id: "privatiser-anonymize",
    title: "Anonymize with Privatiser",
    contexts: ["selection"],
  });

  chrome.contextMenus.create({
    id: "privatiser-anonymize-paste",
    title: "Anonymize & Copy to Clipboard",
    contexts: ["selection"],
  });

  chrome.contextMenus.create({
    id: "privatiser-deanonymize",
    title: "Deanonymize with Privatiser",
    contexts: ["selection"],
  });

  // Set default settings
  chrome.storage.local.get(
    ["auto-intercept", "auto-deanonymize-copy", "show-badge", "store-mapping"],
    (data) => {
      if (data["auto-intercept"] === undefined) chrome.storage.local.set({ "auto-intercept": true });
      if (data["auto-deanonymize-copy"] === undefined) chrome.storage.local.set({ "auto-deanonymize-copy": true });
      if (data["show-badge"] === undefined) chrome.storage.local.set({ "show-badge": true });
      if (data["store-mapping"] === undefined) chrome.storage.local.set({ "store-mapping": false });
    }
  );
});

// Handle context menu clicks
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!info.selectionText) return;

  if (info.menuItemId === "privatiser-anonymize" || info.menuItemId === "privatiser-anonymize-paste") {
    chrome.tabs.sendMessage(tab.id, {
      type: "anonymize-selection",
      text: info.selectionText,
    });
  }

  if (info.menuItemId === "privatiser-deanonymize") {
    chrome.tabs.sendMessage(tab.id, {
      type: "deanonymize-selection",
      text: info.selectionText,
    });
  }
});

// Listen for messages from content scripts
chrome.runtime.onMessage.addListener((msg, sender) => {
  // Validate sender is from a built-in or user-added AI chat site
  isAllowedSender(sender).then((allowed) => {
    if (allowed) handleMessage(msg, sender);
  });
});

function handleMessage(msg, sender) {
  if (msg.type === "update-badge") {
    chrome.storage.local.get("show-badge", (data) => {
      if (data["show-badge"]) {
        const count = msg.count;
        chrome.action.setBadgeText({ text: count > 0 ? String(count) : "", tabId: sender.tab.id });
        chrome.action.setBadgeBackgroundColor({ color: "#3b82f6", tabId: sender.tab.id });
      }
    });
  }

  if (msg.type === "store-mapping") {
    chrome.storage.local.get("store-mapping", (data) => {
      if (data["store-mapping"]) {
        try {
          if (chrome.storage.session) {
            chrome.storage.session.set({ lastMapping: msg.mapping });
          }
        } catch {}
      }
    });
  }
}
