"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  BookOpen,
  Bot,
  ChevronDown,
  ChevronUp,
  Compass,
  Lightbulb,
  Search,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wrench,
  X,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  AGENTS_ROLE_GUIDE,
  BUILTIN_TOOLS_CATALOG,
  PAGE_GUIDES,
  resolvePageGuide,
} from "@/config/apollo-guides";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { cn } from "@/lib/utils";

const GUIDE_COLLAPSED_PREFIX = "apollo-guide-collapsed:";

export function ApolloPageGuideBanner({
  open,
  onOpenChange,
  onOpenManual,
}: {
  readonly open: boolean;
  readonly onOpenChange: (next: boolean) => void;
  readonly onOpenManual: () => void;
}) {
  const pathname = usePathname();
  const guide = React.useMemo(() => resolvePageGuide(pathname), [pathname]);
  const [showDetails, setShowDetails] = React.useState(false);

  React.useEffect(() => {
    setShowDetails(false);
  }, [guide.prefix]);

  if (!open) return null;

  return (
    <section
      aria-label={`Guia de uso: ${guide.title}`}
      className="relative mb-5 overflow-hidden rounded-xl border border-primary/25 bg-card/90 p-4 shadow-sm backdrop-blur-sm"
    >
      <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-primary/70 to-transparent" />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant="outline"
              className="border-primary/40 bg-primary/10 font-mono text-[10px] tracking-wider text-primary"
            >
              {guide.badge}
            </Badge>
            <h2 className="font-semibold text-base tracking-tight text-foreground">{guide.title}</h2>
            <span className="hidden text-muted-foreground text-xs sm:inline">— {guide.subtitle}</span>
          </div>
          <p className="max-w-4xl text-muted-foreground text-sm leading-relaxed">{guide.summary}</p>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setShowDetails((prev) => !prev)}
            className="h-8 border-primary/25 bg-primary/5 text-xs hover:bg-primary/15"
          >
            {showDetails ? (
              <>
                <ChevronUp className="size-3.5" />
                Recolher passos
              </>
            ) : (
              <>
                <ChevronDown className="size-3.5" />
                Como usar
              </>
            )}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onOpenManual}
            className="h-8 text-xs text-primary hover:bg-primary/10 hover:text-primary"
          >
            <BookOpen className="size-3.5" />
            Manual Completo
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="Ocultar guia desta tela"
            onClick={() => {
              setLocalStorageValue(`${GUIDE_COLLAPSED_PREFIX}${guide.prefix}`, "1");
              onOpenChange(false);
            }}
            className="size-8 text-muted-foreground hover:text-foreground"
          >
            <X className="size-4" />
          </Button>
        </div>
      </div>

      {guide.showQuickstart && (
        <div className="mt-4 grid gap-2.5 sm:grid-cols-3">
          <Link
            prefetch={false}
            href="/system/llm"
            className="group flex items-center gap-3 rounded-lg border border-primary/20 bg-background/60 p-3 transition hover:border-primary/50 hover:bg-primary/5"
          >
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary/15 font-mono text-xs font-bold text-primary">
              01
            </span>
            <div className="min-w-0">
              <div className="font-medium text-sm text-foreground group-hover:text-primary">Conectar IA (LLM)</div>
              <div className="truncate text-muted-foreground text-xs">Cadastre ou troque sua chave de API</div>
            </div>
          </Link>
          <Link
            prefetch={false}
            href="/function/tasks"
            className="group flex items-center gap-3 rounded-lg border border-primary/20 bg-background/60 p-3 transition hover:border-primary/50 hover:bg-primary/5"
          >
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary/15 font-mono text-xs font-bold text-primary">
              02
            </span>
            <div className="min-w-0">
              <div className="font-medium text-sm text-foreground group-hover:text-primary">Iniciar Auditoria</div>
              <div className="truncate text-muted-foreground text-xs">Defina escopo autorizado e objetivo</div>
            </div>
          </Link>
          <Link
            prefetch={false}
            href="/function/findings"
            className="group flex items-center gap-3 rounded-lg border border-primary/20 bg-background/60 p-3 transition hover:border-primary/50 hover:bg-primary/5"
          >
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary/15 font-mono text-xs font-bold text-primary">
              03
            </span>
            <div className="min-w-0">
              <div className="font-medium text-sm text-foreground group-hover:text-primary">Analisar Achados</div>
              <div className="truncate text-muted-foreground text-xs">Veja provas reais e exporte relatórios</div>
            </div>
          </Link>
        </div>
      )}

      {showDetails && (
        <div className="mt-4 space-y-4 border-t border-primary/15 pt-4">
          <div className="grid gap-2.5 md:grid-cols-3">
            {guide.steps.map((step, index) => (
              <div
                key={step}
                className="flex items-start gap-2.5 rounded-lg border border-border/70 bg-background/50 p-3"
              >
                <span className="flex size-5 shrink-0 items-center justify-center rounded bg-primary/15 font-mono text-[11px] font-bold text-primary">
                  {index + 1}
                </span>
                <p className="text-xs leading-relaxed text-foreground/90">{step}</p>
              </div>
            ))}
          </div>

          <div className="flex items-start gap-2 rounded-lg border border-primary/20 bg-primary/5 px-3 py-2 text-xs text-foreground/90">
            <Lightbulb className="mt-0.5 size-4 shrink-0 text-primary" />
            <span>
              <strong className="text-primary">Dica prática:</strong> {guide.tip}
            </span>
          </div>

          {guide.showAgentRoles && (
            <div className="space-y-2">
              <div className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-primary">
                <Bot className="size-3.5" />
                Papel de cada agente da equipe
              </div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {AGENTS_ROLE_GUIDE.map((agent) => (
                  <div
                    key={agent.name}
                    className="rounded-lg border border-border/70 bg-background/60 p-2.5 text-xs"
                  >
                    <div className="font-semibold text-foreground">{agent.name}</div>
                    <div className="font-mono text-[10px] text-primary">{agent.role}</div>
                    <p className="mt-1 text-muted-foreground leading-snug">{agent.description}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {guide.showToolCatalog && (
            <div className="space-y-2">
              <div className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-primary">
                <Wrench className="size-3.5" />
                Ferramentas embutidas no sandbox Apollo ARTEX
              </div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {BUILTIN_TOOLS_CATALOG.map((tool) => (
                  <div
                    key={tool.name}
                    className="rounded-lg border border-border/70 bg-background/60 p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">{tool.name}</span>
                      <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary">
                        {tool.category}
                      </span>
                    </div>
                    <p className="mt-1 text-muted-foreground leading-snug">{tool.summary}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export function useApolloGuideVisibility(pathname: string) {
  const guide = React.useMemo(() => resolvePageGuide(pathname), [pathname]);
  const [open, setOpen] = React.useState(true);

  React.useEffect(() => {
    const collapsed = getLocalStorageValue(`${GUIDE_COLLAPSED_PREFIX}${guide.prefix}`);
    setOpen(collapsed !== "1");
  }, [guide.prefix]);

  const toggle = React.useCallback(() => {
    setOpen((prev) => {
      const next = !prev;
      setLocalStorageValue(`${GUIDE_COLLAPSED_PREFIX}${guide.prefix}`, next ? "0" : "1");
      return next;
    });
  }, [guide.prefix]);

  return { guide, open, setOpen, toggle };
}

export function ApolloHelpSheet({
  open,
  onOpenChange,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
}) {
  const [query, setQuery] = React.useState("");
  const normalizedQuery = query.trim().toLowerCase();

  const filteredTools = React.useMemo(() => {
    if (!normalizedQuery) return BUILTIN_TOOLS_CATALOG;
    return BUILTIN_TOOLS_CATALOG.filter(
      (item) =>
        item.name.toLowerCase().includes(normalizedQuery) ||
        item.category.toLowerCase().includes(normalizedQuery) ||
        item.summary.toLowerCase().includes(normalizedQuery) ||
        item.whenUsed.toLowerCase().includes(normalizedQuery),
    );
  }, [normalizedQuery]);

  const filteredModules = React.useMemo(() => {
    if (!normalizedQuery) return PAGE_GUIDES;
    return PAGE_GUIDES.filter(
      (item) =>
        item.title.toLowerCase().includes(normalizedQuery) ||
        item.badge.toLowerCase().includes(normalizedQuery) ||
        item.summary.toLowerCase().includes(normalizedQuery),
    );
  }, [normalizedQuery]);

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="flex w-full flex-col border-l border-primary/25 bg-background/95 p-0 backdrop-blur-xl sm:max-w-xl"
      >
        <SheetHeader className="border-b border-primary/15 px-5 py-4">
          <div className="flex items-center gap-2">
            <span className="flex size-8 items-center justify-center rounded-lg border border-primary/30 bg-primary/10 text-primary">
              <Compass className="size-4" />
            </span>
            <div>
              <SheetTitle className="font-semibold text-base text-foreground">
                Manual do Cliente — Apollo ARTEX
              </SheetTitle>
              <SheetDescription className="text-xs text-muted-foreground">
                Guia completo de todas as ferramentas, agentes e módulos do console.
              </SheetDescription>
            </div>
          </div>
          <div className="relative mt-3">
            <Search className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Buscar ferramenta (ex.: Nmap, Nuclei, LLM, Proxy, Retest)..."
              className="pl-9 text-xs"
            />
          </div>
        </SheetHeader>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
          <Tabs defaultValue="tools" className="space-y-4">
            <TabsList className="grid w-full grid-cols-3 bg-muted/60">
              <TabsTrigger value="tools" className="gap-1.5 text-xs">
                <Terminal className="size-3.5" />
                Ferramentas ({filteredTools.length})
              </TabsTrigger>
              <TabsTrigger value="modules" className="gap-1.5 text-xs">
                <Sparkles className="size-3.5" />
                Módulos ({filteredModules.length})
              </TabsTrigger>
              <TabsTrigger value="agents" className="gap-1.5 text-xs">
                <Bot className="size-3.5" />
                Agentes ({AGENTS_ROLE_GUIDE.length})
              </TabsTrigger>
            </TabsList>

            <TabsContent value="tools" className="space-y-2.5">
              {filteredTools.map((tool) => (
                <div
                  key={tool.name}
                  className="rounded-lg border border-primary/15 bg-card/80 p-3.5 transition hover:border-primary/40"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-sm text-primary">{tool.name}</span>
                    <Badge
                      variant="outline"
                      className="border-primary/30 bg-primary/10 font-mono text-[10px] text-primary"
                    >
                      {tool.category}
                    </Badge>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-foreground/90">{tool.summary}</p>
                  <p className="mt-1 text-[11px] text-muted-foreground">
                    <strong className="text-foreground/80">Quando atua:</strong> {tool.whenUsed}
                  </p>
                </div>
              ))}
            </TabsContent>

            <TabsContent value="modules" className="space-y-2.5">
              {filteredModules.map((mod) => (
                <Link
                  key={mod.prefix}
                  prefetch={false}
                  href={mod.prefix}
                  onClick={() => onOpenChange(false)}
                  className="block rounded-lg border border-primary/15 bg-card/80 p-3.5 transition hover:border-primary/45 hover:bg-primary/5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm text-foreground">{mod.title}</span>
                    <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary">
                      {mod.badge}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground leading-relaxed">{mod.summary}</p>
                </Link>
              ))}
            </TabsContent>

            <TabsContent value="agents" className="space-y-2.5">
              {AGENTS_ROLE_GUIDE.map((agent) => (
                <div
                  key={agent.name}
                  className="rounded-lg border border-primary/15 bg-card/80 p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm text-foreground">{agent.name}</span>
                    <span className="font-mono text-[11px] text-primary">{agent.role}</span>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground leading-relaxed">{agent.description}</p>
                </div>
              ))}
            </TabsContent>
          </Tabs>

          <div
            className={cn(
              "mt-5 flex items-start gap-2.5 rounded-lg border border-primary/25 bg-primary/5 p-3 text-xs text-muted-foreground",
            )}
          >
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" />
            <p className="leading-relaxed">
              <strong className="text-foreground">Uso responsável:</strong> execute auditorias no Apollo ARTEX
              exclusivamente em sistemas próprios, laboratórios locais ou ambientes com autorização formal por escrito.
            </p>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
