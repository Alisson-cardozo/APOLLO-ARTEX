"use client";

import { type ReactNode, useEffect, useState } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { BookOpen, HelpCircle, Plus, X } from "lucide-react";

import { ApolloPwaInstallButton } from "@/components/apollo-pwa-install";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { cn } from "@/lib/utils";

import { ApolloMobileBottomNav } from "./apollo-mobile-nav";
import { ApolloHelpSheet, ApolloPageGuideBanner, useApolloGuideVisibility } from "./apollo-tool-guide";
import { SearchDialog } from "./sidebar/search-dialog";
import { TargetGatePostureBanner } from "./target-gate-posture-banner";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

const RELEASES_URL = "https://github.com/Alisson-cardozo/APOLLO-ARTEX/releases";
const UPDATE_DISMISSED_KEY = "artex-update-dismissed";

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  // Only set when the backend has the opt-in update check on (ARTEX_UPDATE_CHECK) and found a newer release.
  const [latest, setLatest] = useState("");
  // Set when the server started with agent isolation degraded (server/isolation.go): the self-test failure.
  const [degraded, setDegraded] = useState<string | null>(null);
  const [manualOpen, setManualOpen] = useState(false);
  const { guide, open: guideOpen, setOpen: setGuideOpen, toggle: toggleGuide } = useApolloGuideVisibility(pathname);

  useEffect(() => {
    api
      .health()
      .then((h) => {
        const l = h.latest_version ?? "";
        setLatest(l && getLocalStorageValue(UPDATE_DISMISSED_KEY) !== l ? l : "");
        setDegraded(h.isolation?.mode === "degraded" ? (h.isolation.reason ?? "") : null);
      })
      .catch(() => undefined);
  }, []);

  // Not dismissible: it stays as long as the server runs without agent isolation.
  const isolationBanner =
    degraded !== null ? (
      <div
        role="alert"
        title={degraded}
        className="flex shrink-0 items-center justify-center gap-2 border-b border-destructive/40 bg-destructive/10 px-4 py-1 text-destructive text-xs"
      >
        {t(
          "Agent isolation is degraded: agent shells, tools and file tools run with the server's identity and may read its keys, config and database credentials.",
        )}
      </div>
    ) : null;

  const updateBanner = latest ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-muted/50 px-4 py-1 text-xs">
      <a href={RELEASES_URL} target="_blank" rel="noreferrer" className="underline-offset-2 hover:underline">
        {t("ARTEX {version} is available. See the release notes.", { version: latest })}
      </a>
      <button
        type="button"
        aria-label={t("Dismiss update notice")}
        className="text-muted-foreground hover:text-foreground"
        onClick={() => {
          setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
          setLatest("");
        }}
      >
        <X className="size-3.5" />
      </button>
    </div>
  ) : null;

  if (isFullBleed(pathname)) {
    return (
      <>
        {isolationBanner}
        <TargetGatePostureBanner />
        {updateBanner}
        <div className="min-h-0 flex-1 pb-20 md:pb-0">{children}</div>
        <ApolloMobileBottomNav />
        <ApolloHelpSheet open={manualOpen} onOpenChange={setManualOpen} />
      </>
    );
  }

  return (
    <>
      {isolationBanner}
      <TargetGatePostureBanner />
      {updateBanner}
      <header
        className={cn(
          "flex h-14 shrink-0 items-center gap-2 border-b border-primary/20 bg-background/80 transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-14",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:backdrop-blur-xl",
        )}
      >
        <div className="flex w-full items-center justify-between gap-3 px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-2">
            <SidebarTrigger className="-ms-1 text-primary hover:bg-primary/10" />
            <Separator
              orientation="vertical"
              className="mx-1 data-[orientation=vertical]:h-5 data-[orientation=vertical]:self-center"
            />
            <div className="hidden min-w-0 flex-col md:flex">
              <span className="truncate font-semibold text-sm leading-tight text-foreground">{guide.title}</span>
              <span className="truncate font-mono text-[10px] tracking-wider text-primary/75">{guide.badge}</span>
            </div>
            <div className="ms-1">
              <SearchDialog />
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <span className="hidden items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-1 font-mono text-[10px] font-semibold tracking-wider text-primary xl:inline-flex">
              <span className="size-1.5 animate-pulse rounded-full bg-primary" />
              APOLLO ONLINE
            </span>

            <ApolloPwaInstallButton compact />

            <Button
              type="button"
              variant={guideOpen ? "secondary" : "outline"}
              size="sm"
              onClick={toggleGuide}
              className="h-8 gap-1.5 border-primary/25 text-xs"
            >
              <HelpCircle className="size-3.5 text-primary" />
              <span className="hidden sm:inline">{guideOpen ? "Ocultar Guia" : "Guia da Tela"}</span>
            </Button>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setManualOpen(true)}
              className="h-8 gap-1.5 border-primary/25 text-xs hover:border-primary/50 hover:bg-primary/10"
            >
              <BookOpen className="size-3.5 text-primary" />
              <span className="hidden md:inline">Ferramentas</span>
            </Button>

            <Button asChild size="sm" className="h-8 gap-1.5 font-semibold text-xs shadow-sm shadow-primary/20">
              <Link prefetch={false} href="/function/tasks">
                <Plus className="size-3.5" />
                <span className="hidden sm:inline">Nova Tarefa</span>
              </Link>
            </Button>
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-3 pb-24 has-data-[content-padding=false]:p-0 md:p-6 md:pb-6 md:has-data-[content-padding=false]:p-0">
        <ApolloPageGuideBanner open={guideOpen} onOpenChange={setGuideOpen} onOpenManual={() => setManualOpen(true)} />
        {children}
      </div>
      <ApolloMobileBottomNav />
      <ApolloHelpSheet open={manualOpen} onOpenChange={setManualOpen} />
    </>
  );
}
