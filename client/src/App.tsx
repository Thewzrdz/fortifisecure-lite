import { Switch, Route, Link, useLocation } from "wouter";
import Home from "@/pages/Home";
import ScanResult from "@/pages/ScanResult";
import NotFound from "@/pages/not-found";
import { ShieldCheck, Activity } from "lucide-react";

function Shell() {
  const [location] = useLocation();
  return <div className="min-h-[100dvh] bg-background">
    <header className="border-b border-border/70 bg-background/95">
      <div className="mx-auto flex max-w-[1400px] items-center justify-between px-4 py-4 sm:px-7">
        <Link href="/" className="flex items-center gap-3 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded">
          <span className="grid h-8 w-8 place-items-center border border-primary/40 bg-primary/10 text-primary"><ShieldCheck size={18}/></span>
          <span><strong className="block text-sm tracking-wide">FORTIFI<span className="text-primary">SECURE</span></strong><span className="mono block text-[9px] uppercase tracking-[.2em] text-muted-foreground">triage console</span></span>
        </Link>
        <div className="flex items-center gap-3 text-[11px] text-muted-foreground"><Activity size={14} className="text-primary"/><span className="hidden sm:inline">NO ACCOUNT REQUIRED</span><span className="h-1.5 w-1.5 rounded-full bg-primary"/></div>
      </div>
    </header>
    <main className="mx-auto max-w-[1400px] px-4 py-8 sm:px-7 sm:py-10">
      <Switch location={location}>
        <Route path="/" component={Home}/>
        <Route path="/results/:id" component={ScanResult}/>
        <Route path="/scan/:id" component={ScanResult}/>
        <Route component={NotFound}/>
      </Switch>
    </main>
    <footer className="mx-auto max-w-[1400px] px-4 pb-8 sm:px-7"><p className="mono text-[10px] uppercase tracking-[.12em] text-muted-foreground/60">FortifiSecure // local triage history only // provider results expire after 30 minutes</p></footer>
  </div>;
}
export default function App() { return <Shell/>; }