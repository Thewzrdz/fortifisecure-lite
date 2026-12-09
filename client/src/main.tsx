import "./index.css";
import { createRoot } from "react-dom/client";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";

const PRELOAD_RELOAD_KEY = "fortifisecure.preload-reload";

function cleanupLegacyServiceWorkers(): void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return;
  void navigator.serviceWorker
    .getRegistrations()
    .then(registrations => Promise.all(registrations.map(registration => registration.unregister())))
    .catch(() => {
      // Ignore browser restrictions (e.g. private browsing).
    });
}

function installPreloadRecovery(): void {
  window.addEventListener("vite:preloadError", event => {
    try {
      if (sessionStorage.getItem(PRELOAD_RELOAD_KEY)) return;
      sessionStorage.setItem(PRELOAD_RELOAD_KEY, "1");
    } catch {
      // If sessionStorage is blocked, avoid an infinite reload loop.
      return;
    }
    event.preventDefault();
    window.location.reload();
  });
}

function renderStartupFallback(container: HTMLElement): void {
  container.replaceChildren();
  const wrapper = document.createElement("div");
  wrapper.setAttribute("role", "alert");
  wrapper.style.cssText =
    "max-width:34rem;margin:4rem auto;padding:1.5rem;border:1px solid #293245;background:#141a26;color:#e4ebf5;font-family:system-ui,-apple-system,sans-serif;line-height:1.5";

  const heading = document.createElement("h1");
  heading.textContent = "FortifiSecure could not finish loading";
  heading.style.cssText = "margin:0 0 .5rem;font-size:1.125rem;font-weight:600";

  const body = document.createElement("p");
  body.textContent =
    "A browser error or outdated cached file prevented the console from starting. Reload this page to try again.";
  body.style.cssText = "margin:0 0 1rem;color:#9aa6bd;font-size:.875rem";

  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Reload page";
  button.style.cssText =
    "padding:.6rem 1rem;border:1px solid #22c593;background:#22c593;color:#0d111c;font-size:.75rem;font-weight:600;cursor:pointer";
  button.addEventListener("click", () => window.location.reload());

  wrapper.append(heading, body, button);
  container.append(wrapper);
}

cleanupLegacyServiceWorkers();
installPreloadRecovery();

const root = document.getElementById("root") ?? document.body;
try {
  createRoot(root).render(
    <ErrorBoundary>
      <App />
    </ErrorBoundary>,
  );
  try {
    sessionStorage.removeItem(PRELOAD_RELOAD_KEY);
  } catch {
    // Ignore restricted storage.
  }
} catch (error) {
  console.error("FortifiSecure startup failure:", error);
  renderStartupFallback(root);
}
