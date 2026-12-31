"use client";

import * as React from "react";

import {
  CheckCircle2,
  Clock,
  Cpu,
  Link2,
  Loader2,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { apiFetch } from "@/lib/api-fetch";
import { cn } from "@/lib/utils";

interface CentralTool {
  key: string;
  name: string;
  version: string;
  category: string;
  status: string;
  available: boolean;
  auto_runnable: boolean;
  asset_types: string[];
  supported_params: string[];
  dependencies: string;
  compatibility: string;
  required_permissions: string;
}

interface HubTask {
  id: number;
  title: string;
  mode: string;
  objective: string;
  asset_type: string;
  asset_value: string;
  authorized_by: string;
  authorization_ref: string;
  selected_tools: string[];
  ai_plan: string;
  ai_summary: string;
  status: string;
  progress_pct: number;
  current_tool: string;
  logs: { time: string; tool: string; level: string; message: string }[];
  results: { tool: string; status: string; duration_ms: number; summary: string; error?: string }[];
  findings_count: number;
  duration_ms: number;
  created_at: string;
}

const ASSET_TYPE_META: Record<string, { label: string; placeholder: string }> = {
  url: { label: "URL", placeholder: "http://127.0.0.1:8787 ou https://meu-sistema-autorizado.com" },
  domain: { label: "Domínio", placeholder: "homologacao.minhaempresa.com.br" },
  ip: { label: "Endereço IP", placeholder: "127.0.0.1 ou 192.168.1.10" },
  mac: { label: "Endereço MAC", placeholder: "AA:BB:CC:DD:EE:01" },
  machine_id: { label: "Identificador da Máquina", placeholder: "SRV-LINUX-01 ou WORKSTATION-WIN11" },
  ssid: { label: "SSID (Rede Wi-Fi)", placeholder: "Corp-WiFi-Autorizada" },
  bssid: { label: "BSSID (AP Wi-Fi)", placeholder: "AA:BB:CC:DD:EE:01" },
  device: { label: "Dispositivo Autorizado", placeholder: "192.168.1.50 ou device-uid" },
  app: { label: "Aplicativo / Marca", placeholder: "com.minhaempresa.app ou username_marca" },
  file: { label: "Arquivo / Artefato", placeholder: "captura.pcap, eve.json ou app.apk" },
  repository: { label: "Repositório Autorizado", placeholder: "https://github.com/minha-org/meu-repo" },
  lab_env: { label: "Ambiente de Laboratório", placeholder: "http://127.0.0.1:3001 (OWASP Juice Shop)" },
};

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const text = await r.text();
  let data: (T & { error?: string }) | null = null;
  try {
    data = JSON.parse(text) as T & { error?: string };
  } catch {
    throw new Error(text.slice(0, 180) || `HTTP ${r.status}`);
  }
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function CentralTarefasPage() {
  const [tools, setTools] = React.useState<CentralTool[]>([]);
  const [tasks, setTasks] = React.useState<HubTask[]>([]);
  const [selectedTaskId, setSelectedTaskId] = React.useState<number | null>(null);
  const [loading, setLoading] = React.useState(true);

  // Unified form state
  const [mode, setMode] = React.useState<"manual" | "smart" | "custom">("manual");
  const [title, setTitle] = React.useState("");
  const [assetType, setAssetType] = React.useState("url");
  const [assetValue, setAssetValue] = React.useState("");
  const [objective, setObjective] = React.useState("");
  const [selectedTools, setSelectedTools] = React.useState<string[]>(["httpx", "nmap"]);
  const [nmapProfile, setNmapProfile] = React.useState("quick_top100");
  const [tlsPort, setTlsPort] = React.useState("443");
  const [osintUser, setOsintUser] = React.useState("");

  // Inline authorization (no commercial CRM required!)
  const [authorizedBy, setAuthorizedBy] = React.useState("Administrador");
  const [authorizationRef, setAuthorizationRef] = React.useState("");
  const [purpose, setPurpose] = React.useState("Auditoria técnica defensiva autorizada");
  const [authConfirmed, setAuthConfirmed] = React.useState(false);

  const [aiPlan, setAiPlan] = React.useState("");
  const [planning, setPlanning] = React.useState(false);
  const [starting, setStarting] = React.useState(false);
  const [summarizingId, setSummarizingId] = React.useState<number | null>(null);

  const loadAll = React.useCallback(async () => {
    try {
      const [tr, tsk] = await Promise.all([
        fetchJSON<{ tools: CentralTool[] }>("/hub/tools"),
        fetchJSON<{ tasks: HubTask[] }>("/hub/tasks"),
      ]);
      setTools(tr.tools ?? []);
      const list = tsk.tasks ?? [];
      setTasks(list);
      setSelectedTaskId((prev) => prev ?? list[0]?.id ?? null);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Real-time polling while any task is running/queued
  React.useEffect(() => {
    const hasActive = tasks.some((t) => t.status === "running" || t.status === "queued");
    if (!hasActive) return;
    const id = window.setInterval(() => void loadAll(), 2500);
    return () => window.clearInterval(id);
  }, [tasks, loadAll]);

  function toggleTool(key: string) {
    setSelectedTools((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]));
  }

  async function handlePlanWithAI() {
    if (!assetValue.trim() || !objective.trim()) {
      toast.error("Informe o ativo autorizado e o objetivo para a IA organizar as ferramentas.");
      return;
    }
    setPlanning(true);
    try {
      const res = await fetchJSON<{ recommended_tools: string[]; workflow_markdown: string; model: string }>("/hub/tasks/plan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode,
          asset_type: assetType,
          asset_value: assetValue,
          objective,
          selected_tools: selectedTools,
        }),
      });
      setAiPlan(res.workflow_markdown);
      if (res.recommended_tools?.length > 0) {
        setSelectedTools(res.recommended_tools);
      }
      toast.success(`Fluxo organizado pela IA (${res.model}) com ${res.recommended_tools?.length ?? 0} ferramenta(s) compatível(is).`);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setPlanning(false);
    }
  }

  async function handleStartTask(e: React.FormEvent) {
    e.preventDefault();
    if (!authConfirmed || !authorizedBy.trim()) {
      toast.error("Confirme a autorização formal do ativo diretamente no formulário antes de iniciar.");
      return;
    }
    if (!assetValue.trim() || selectedTools.length === 0) {
      toast.error("Informe o ativo e selecione ao menos uma ferramenta registrada.");
      return;
    }
    setStarting(true);
    try {
      const res = await fetchJSON<{ id: number }>("/hub/tasks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: title.trim() || `Auditoria ${ASSET_TYPE_META[assetType]?.label ?? assetType} — ${assetValue}`,
          mode,
          objective,
          asset_type: assetType,
          asset_value: assetValue.trim(),
          authorized_by: authorizedBy.trim(),
          authorization_ref: authorizationRef.trim(),
          purpose: purpose.trim(),
          selected_tools: selectedTools,
          tool_params: {
            nmap_profile: nmapProfile,
            tls_port: tlsPort,
            username: osintUser.trim() || assetValue.trim(),
          },
          ai_plan: aiPlan,
          authorization_confirmed: authConfirmed,
        }),
      });
      toast.success(`Tarefa #${res.id} iniciada em tempo real!`);
      setSelectedTaskId(res.id);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setStarting(false);
    }
  }

  async function handleCancel(id: number) {
    try {
      await fetchJSON(`/hub/tasks/${id}/cancel`, { method: "POST" });
      toast.warning(`Tarefa #${id} cancelada.`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleSummarizeAI(id: number) {
    setSummarizingId(id);
    try {
      await fetchJSON(`/hub/tasks/${id}/ai-summary`, { method: "POST" });
      toast.success("Análise e recomendações geradas pela IA sobre os resultados reais.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSummarizingId(null);
    }
  }

  async function handleShareTaskLink(task: HubTask) {
    try {
      const res = await fetchJSON<{ share_url: string }>("/hub/links", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          link_type: "audit_result",
          title: `Resultado — ${task.title}`,
          target_ref: String(task.id),
          expires_hours: 24,
        }),
      });
      const full = `${window.location.origin}${res.share_url}`;
      await navigator.clipboard?.writeText(full).catch(() => undefined);
      toast.success(`Link de acompanhamento criado (24h): ${full}`);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  const activeTask = tasks.find((t) => t.id === selectedTaskId) ?? tasks[0] ?? null;
  const availableTools = tools.filter((t) => t.available);
  const meta = ASSET_TYPE_META[assetType] ?? ASSET_TYPE_META.url;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Terminal className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Central de Tarefas &amp; Operações — Olho de Zeus
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Crie auditorias manuais, inteligentes ou personalizadas com todas as ferramentas integradas e validação direta de autorização — sem cadastros comerciais obrigatórios.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
          <RefreshCw className={cn("size-3.5", loading && "animate-spin")} /> Atualizar
        </Button>
      </div>

      <div className="grid gap-5 xl:grid-cols-12">
        {/* Left: Unified Task Builder */}
        <Card className="xl:col-span-6">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Nova Tarefa Operacional</CardTitle>
            <CardDescription className="text-xs">
              Escolha a modalidade, informe o ativo autorizado e selecione as ferramentas (ou deixe a IA organizar o fluxo).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleStartTask} className="space-y-4">
              {/* 3 Modes */}
              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    { id: "manual", label: "Manual", desc: "Você escolhe ferramentas" },
                    { id: "smart", label: "Inteligente (IA)", desc: "IA escolhe compatíveis" },
                    { id: "custom", label: "Personalizada", desc: "Você escolhe + IA ordena" },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => setMode(m.id)}
                    className={cn(
                      "rounded-xl border p-2.5 text-left transition",
                      mode === m.id
                        ? "border-primary bg-primary/15 text-foreground"
                        : "border-border/70 bg-background/60 text-muted-foreground hover:border-primary/40",
                    )}
                  >
                    <div className="font-mono text-xs font-bold text-primary">{m.label}</div>
                    <div className="mt-0.5 text-[10px]">{m.desc}</div>
                  </button>
                ))}
              </div>

              {/* Dynamic Asset Selection */}
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <Label className="text-xs">Tipo de Ativo *</Label>
                  <Select value={assetType} onValueChange={setAssetType}>
                    <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {Object.entries(ASSET_TYPE_META).map(([k, v]) => (
                        <SelectItem key={k} value={k}>{v.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <Label className="text-xs">{meta.label} Autorizado *</Label>
                  <Input
                    required
                    value={assetValue}
                    onChange={(e) => setAssetValue(e.target.value)}
                    placeholder={meta.placeholder}
                    className="font-mono text-xs"
                  />
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label className="text-xs">Título da Tarefa (opcional)</Label>
                  <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Ex.: Auditoria Homologação" className="text-xs" />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Objetivo da Auditoria</Label>
                  <Input
                    value={objective}
                    onChange={(e) => setObjective(e.target.value)}
                    placeholder="Ex.: Verificar portas abertas, cabeçalhos HTTP e TLS"
                    className="text-xs"
                  />
                </div>
              </div>

              {/* AI Organize Button for Smart / Custom */}
              {(mode === "smart" || mode === "custom") && (
                <div className="space-y-2 rounded-xl border border-primary/30 bg-primary/5 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-primary">
                      {mode === "smart"
                        ? "A IA analisará o registro central e selecionará as ferramentas compatíveis."
                        : "A IA organizará o fluxo autorizado das ferramentas selecionadas."}
                    </span>
                    <Button type="button" size="sm" variant="outline" disabled={planning} onClick={() => void handlePlanWithAI()} className="h-7 gap-1.5 text-xs">
                      {planning ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5 text-primary" />}
                      Organizar com IA
                    </Button>
                  </div>
                  {aiPlan && (
                    <pre className="max-h-36 overflow-auto whitespace-pre-wrap rounded border border-border/70 bg-background/80 p-2 font-sans text-[11px]">
                      {aiPlan}
                    </pre>
                  )}
                </div>
              )}

              {/* Central Tool Picker */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label className="flex items-center gap-1.5 text-xs">
                    <Wrench className="size-3.5 text-primary" />
                    Ferramentas do Registro Central ({availableTools.length} disponíveis / {tools.length} registradas)
                  </Label>
                  <span className="font-mono text-[10px] text-primary">{selectedTools.length} selecionada(s)</span>
                </div>
                <div className="grid max-h-52 gap-1.5 overflow-y-auto rounded-xl border border-border/70 bg-background/50 p-2.5 sm:grid-cols-2">
                  {tools.map((tool) => {
                    const checked = selectedTools.includes(tool.key);
                    return (
                      <label
                        key={tool.key}
                        className={cn(
                          "flex cursor-pointer items-start gap-2 rounded-lg border p-2 text-xs transition",
                          checked ? "border-primary/60 bg-primary/10" : "border-border/50 bg-card/60 hover:border-primary/30",
                          !tool.available && "opacity-60",
                        )}
                      >
                        <Checkbox checked={checked} onCheckedChange={() => toggleTool(tool.key)} className="mt-0.5" />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center justify-between gap-1">
                            <span className="truncate font-semibold text-foreground">{tool.name}</span>
                            <Badge variant="outline" className={cn("font-mono text-[9px]", tool.available ? "border-primary/40 text-primary" : "text-amber-300")}>
                              {tool.available ? "pronta" : tool.status}
                            </Badge>
                          </div>
                          <div className="truncate text-[10px] text-muted-foreground">{tool.category} · {tool.version || "externa"}</div>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>

              {/* Dynamic Safe Tool Parameters */}
              <div className="grid gap-2.5 sm:grid-cols-3">
                {selectedTools.includes("nmap") && (
                  <div className="space-y-1">
                    <Label className="text-[11px]">Perfil Nmap</Label>
                    <Select value={nmapProfile} onValueChange={setNmapProfile}>
                      <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="quick_top100">Top 100 portas (rápido)</SelectItem>
                        <SelectItem value="service_versions">Versões de serviço (-sV)</SelectItem>
                        <SelectItem value="host_discovery">Descoberta de hosts (-sn)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}
                {selectedTools.includes("tls_native") && (
                  <div className="space-y-1">
                    <Label className="text-[11px]">Porta TLS</Label>
                    <Input value={tlsPort} onChange={(e) => setTlsPort(e.target.value)} className="h-8 font-mono text-xs" />
                  </div>
                )}
                {(selectedTools.includes("sherlock") || selectedTools.includes("maigret")) && (
                  <div className="space-y-1">
                    <Label className="text-[11px]">Username OSINT</Label>
                    <Input value={osintUser} onChange={(e) => setOsintUser(e.target.value)} placeholder="Opcional (usa o ativo)" className="h-8 font-mono text-xs" />
                  </div>
                )}
              </div>

              {/* Direct Inline Authorization (replaces commercial Clients/Contracts) */}
              <div className="space-y-2.5 rounded-xl border border-primary/25 bg-card/80 p-3">
                <div className="flex items-center gap-1.5 font-mono text-[11px] font-semibold text-primary">
                  <ShieldCheck className="size-3.5" /> Validação Direta de Autorização do Ativo
                </div>
                <div className="grid gap-2 sm:grid-cols-3">
                  <Input value={authorizedBy} onChange={(e) => setAuthorizedBy(e.target.value)} placeholder="Responsável *" className="h-8 text-xs" required />
                  <Input value={authorizationRef} onChange={(e) => setAuthorizationRef(e.target.value)} placeholder="Ref. / Chamado (opcional)" className="h-8 text-xs" />
                  <Input value={purpose} onChange={(e) => setPurpose(e.target.value)} placeholder="Finalidade" className="h-8 text-xs" />
                </div>
                <div className="flex items-start gap-2">
                  <Checkbox id="inline-auth-ok" checked={authConfirmed} onCheckedChange={(v) => setAuthConfirmed(v === true)} className="mt-0.5" />
                  <Label htmlFor="inline-auth-ok" className="text-[11px] leading-snug text-muted-foreground">
                    Declaro que este ativo é de minha propriedade, ambiente de laboratório ou possui autorização formal para verificação não destrutiva (registro imutável em logs).
                  </Label>
                </div>
              </div>

              <Button type="submit" disabled={starting} className="w-full gap-2 text-xs">
                {starting ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}
                Iniciar Tarefa Autorizada
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Right: Real-Time Execution Panel + Task History */}
        <div className="space-y-4 xl:col-span-6">
          <Card>
            <CardHeader className="pb-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-sm">Painel de Execução em Tempo Real</CardTitle>
                  <CardDescription className="text-xs">
                    {activeTask ? `Tarefa #${activeTask.id} · ${activeTask.title}` : "Inicie uma tarefa ao lado para acompanhar progresso, logs e resultados reais."}
                  </CardDescription>
                </div>
                {activeTask && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono text-[10px] text-primary">{activeTask.status} · {activeTask.progress_pct}%</Badge>
                    {(activeTask.status === "running" || activeTask.status === "queued") && (
                      <Button size="sm" variant="destructive" onClick={() => void handleCancel(activeTask.id)} className="h-7 gap-1 text-xs">
                        <Square className="size-3" /> Cancelar
                      </Button>
                    )}
                    {activeTask.status === "completed" && (
                      <>
                        <Button size="sm" variant="outline" disabled={summarizingId === activeTask.id} onClick={() => void handleSummarizeAI(activeTask.id)} className="h-7 gap-1 text-xs">
                          {summarizingId === activeTask.id ? <Loader2 className="size-3 animate-spin" /> : <Sparkles className="size-3 text-primary" />}
                          Analisar IA
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void handleShareTaskLink(activeTask)} className="h-7 gap-1 text-xs">
                          <Link2 className="size-3 text-primary" /> Gerar Link
                        </Button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {activeTask ? (
                <>
                  {/* Progress bar & real timing */}
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                      <span className="font-mono text-primary">{activeTask.asset_value} ({activeTask.mode})</span>
                      <span className="inline-flex items-center gap-1 font-mono">
                        <Clock className="size-3" /> {(activeTask.duration_ms / 1000).toFixed(1)}s · {activeTask.findings_count} achado(s)
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                      <div className="h-full bg-primary transition-all duration-300" style={{ width: `${activeTask.progress_pct}%` }} />
                    </div>
                    {activeTask.current_tool && activeTask.status === "running" && (
                      <div className="flex items-center gap-1.5 font-mono text-[11px] text-primary">
                        <Cpu className="size-3 animate-pulse" /> Executando adaptador: {activeTask.current_tool}
                      </div>
                    )}
                  </div>

                  {/* Real tool results */}
                  {activeTask.results?.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="font-mono text-[11px] font-semibold text-primary">Resultados Reais por Ferramenta</div>
                      {activeTask.results.map((r, i) => (
                        <div key={i} className="rounded-lg border border-primary/20 bg-background/70 p-2.5 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-foreground">{r.tool}</span>
                            <span className="font-mono text-[10px] text-muted-foreground">{r.status} · {r.duration_ms}ms</span>
                          </div>
                          <p className="mt-1 text-[11px] text-muted-foreground">{r.error || r.summary}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Real Logs */}
                  <div className="space-y-1">
                    <div className="font-mono text-[11px] font-semibold text-muted-foreground">Logs de Execução</div>
                    <div className="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-border/70 bg-black/70 p-2.5 font-mono text-[11px]">
                      {(activeTask.logs ?? []).map((l, idx) => (
                        <div key={idx} className={l.level === "warn" ? "text-amber-300" : "text-primary/90"}>
                          [{l.tool}] {l.message}
                        </div>
                      ))}
                    </div>
                  </div>

                  {activeTask.ai_summary && (
                    <div className="space-y-1">
                      <div className="font-mono text-[11px] font-semibold text-primary">Interpretação &amp; Recomendações da IA</div>
                      <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-lg border border-primary/30 bg-card p-3 font-sans text-xs leading-relaxed">
                        {activeTask.ai_summary}
                      </pre>
                    </div>
                  )}
                </>
              ) : (
                <div className="py-6 text-center text-xs text-muted-foreground">Nenhuma tarefa operacional executada ainda.</div>
              )}
            </CardContent>
          </Card>

          {/* Previous Tasks List */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">Histórico de Tarefas ({tasks.length})</CardTitle>
            </CardHeader>
            <CardContent className="max-h-64 space-y-1.5 overflow-y-auto">
              {tasks.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setSelectedTaskId(t.id)}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 rounded-lg border p-2.5 text-left text-xs transition",
                    activeTask?.id === t.id ? "border-primary bg-primary/10" : "border-border/60 bg-background/60 hover:border-primary/40",
                  )}
                >
                  <div className="min-w-0">
                    <div className="truncate font-semibold text-foreground">#{t.id} · {t.title}</div>
                    <div className="truncate font-mono text-[10px] text-muted-foreground">
                      {t.asset_value} · {(t.selected_tools ?? []).join(", ")}
                    </div>
                  </div>
                  <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                    {t.status === "completed" && <CheckCircle2 className="mr-1 size-3 text-primary" />}
                    {t.status}
                  </Badge>
                </button>
              ))}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
