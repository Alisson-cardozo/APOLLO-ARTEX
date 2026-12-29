"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { Brain, Bug, LayoutDashboard, MessageSquare, Target } from "lucide-react";

import { cn } from "@/lib/utils";

const MOBILE_TABS = [
  { href: "/dashboard", label: "Início", icon: LayoutDashboard },
  { href: "/function/tasks", label: "Tarefas", icon: Target },
  { href: "/function/findings", label: "Achados", icon: Bug },
  { href: "/chat", label: "Chat", icon: MessageSquare },
  { href: "/system/llm", label: "IA / LLM", icon: Brain },
] as const;

export function ApolloMobileBottomNav() {
  const rawPathname = usePathname() || "/";
  const pathname = rawPathname.replace(/\/+$/, "") || "/";

  return (
    <nav
      aria-label="Navegação rápida mobile"
      className="fixed inset-x-0 bottom-0 z-50 border-t border-primary/25 bg-[#040906]/95 pb-[env(safe-area-inset-bottom)] backdrop-blur-xl md:hidden"
    >
      <div className="grid grid-cols-5">
        {MOBILE_TABS.map((tab) => {
          const Icon = tab.icon;
          const active = pathname === tab.href || pathname.startsWith(`${tab.href}/`);
          return (
            <Link
              key={tab.href}
              prefetch={false}
              href={tab.href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "relative flex min-h-14 flex-col items-center justify-center gap-1 px-1 py-2 text-[10px] font-medium transition-colors",
                active ? "text-primary" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {active && (
                <span className="absolute top-0 h-0.5 w-8 rounded-full bg-primary shadow-[0_0_8px_rgba(0,255,102,0.85)]" />
              )}
              <Icon className={cn("size-4.5", active && "drop-shadow-[0_0_6px_rgba(0,255,102,0.5)]")} />
              <span className="truncate">{tab.label}</span>
            </Link>
          );
        })}
      </div>
    </nav>
  );
}
