"use client";

import { Suspense, useEffect } from "react";

import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";

import { useShallow } from "zustand/react/shallow";

import { ApolloLogo } from "@/components/apollo-logo";
import { ApolloPwaInstallButton } from "@/components/apollo-pwa-install";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { CompanySwitcher } from "./company-switcher";
import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

// Reading search parameters needs a Suspense boundary during static export.
export function AppSidebar(props: React.ComponentProps<typeof Sidebar>) {
  return (
    <Suspense fallback={null}>
      <AppSidebarInner {...props} />
    </Suspense>
  );
}

function AppSidebarInner(props: React.ComponentProps<typeof Sidebar>) {
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { setOpenMobile } = useSidebar();
  // The shared layout keeps the sheet mounted even when only the conversation changes.
  useEffect(() => {
    if (pathname && searchParams) setOpenMobile(false);
  }, [pathname, searchParams, setOpenMobile]);

  const currentUser = useCurrentUser();
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible} className="border-r border-primary/15">
      <SidebarHeader className="gap-3 border-b border-primary/15 pb-3">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              asChild
              size="lg"
              className="h-12 rounded-xl border border-primary/20 bg-primary/5 px-2.5 transition hover:border-primary/45 hover:bg-primary/10"
            >
              <Link prefetch={false} href="/dashboard">
                <ApolloLogo className="size-8" />
                <div className="grid flex-1 text-start leading-tight">
                  <span className="apollo-glow-text truncate font-mono font-bold text-sm tracking-wide text-primary">
                    {APP_CONFIG.name}
                  </span>
                  <span className="truncate font-mono text-[10px] tracking-widest text-muted-foreground">
                    {APP_CONFIG.tagline}
                  </span>
                </div>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
        <CompanySwitcher />
      </SidebarHeader>
      <SidebarContent className="px-1 py-2">
        <NavMain items={sidebarItems} />
      </SidebarContent>
      <SidebarFooter className="gap-2 border-t border-primary/15 pt-2">
        <ApolloPwaInstallButton variant="sidebar" />
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
