import { Component, type ErrorInfo, type ReactNode } from "react";
import { clearHistory } from "../lib/scan-history";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

async function clearBrowserCachesAndReload(): Promise<void> {
  clearHistory();
  try {
    if ("serviceWorker" in navigator) {
      const registrations = await navigator.serviceWorker.getRegistrations();
      await Promise.all(registrations.map(registration => registration.unregister()));
    }
  } catch {
    // Ignore storage/service-worker restrictions in private browsing modes.
  }
  try {
    if ("caches" in window) {
      const keys = await window.caches.keys();
      await Promise.all(keys.map(key => window.caches.delete(key)));
    }
  } catch {
    // Ignore cache storage errors.
  }
  window.location.reload();
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("FortifiSecure UI error:", error.message, info.componentStack);
  }

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="min-h-[100dvh] bg-background text-foreground flex items-center justify-center px-4 py-12">
        <div role="alert" className="panel w-full max-w-lg p-6 sm:p-8">
          <p className="eyebrow mb-3 text-destructive">startup recovery</p>
          <h1 className="text-xl font-semibold tracking-tight">
            FortifiSecure could not finish loading
          </h1>
          <p className="mt-3 text-sm leading-6 text-muted-foreground">
            A browser error or outdated cached file interrupted the console. Reload the page to try again, or clear local site data if the problem persists.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="border border-primary bg-primary px-4 py-2.5 text-xs font-semibold uppercase tracking-wider text-primary-foreground transition hover:bg-primary/85 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              Reload page
            </button>
            <button
              type="button"
              onClick={() => void clearBrowserCachesAndReload()}
              className="border border-border px-4 py-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground transition hover:border-primary hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              Reset local cache &amp; reload
            </button>
          </div>
        </div>
      </div>
    );
  }
}
