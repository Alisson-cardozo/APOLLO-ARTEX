"use client";

import * as React from "react";

import {
  Activity,
  AlertTriangle,
  Archive,
  Coins,
  Cpu,
  Database,
  HardDrive,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiFetch } from "@/lib/api-fetch";

interface CostsData {
  today: { input_tokens: number; output_tokens: number; requests: number };
  month: { input_tokens: number; output_tokens: number; requests: number };
  estimated_total_usd: number | null;
  cost_disclaimer: string;
  by_model: {
    profile_name: string;
    model: string;
    requests: number;
    input_tokens: number;
    output_tokens: number;
    estimated_usd: number | null;
    pricing_source: string;
  }[];
  budgets: {
    id: number;
    client_name: string;
    scope_label: string;
    daily_token_limit: number;
    monthly_token_limit: number;
    block_on_exceed: boolean;
  }[];
}
interface MonitorData {
  hostname: string;
  os: string;
  arch: string;
  num_cpu: number;
  load_avg_1m: number;
  mem_total_mb: number;
  mem_available_mb: number;
  mem_used_pct: number;
  go_heap_alloc_mb: number;
  go_goroutines: number;
  disk_total_gb: number;
  disk_free_gb: number;
  disk_used_pct: number;
  db_connected: boolean;
  db_open_conns: number;
  active_scans: number;
  max_concurrent: number;
  tools_available: number;
  tools_total: number;
  alerts: { level: string; code: string; message: string }[];
  source_notes: string;
}
interface BackupItem {
  id: number;
  backup_type: string;
  file_path: string;
  size_bytes: number;
  sha256: string;
  encrypted: boolean;
  verified: boolean;
  status: string;
  created_at: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function OperationsPage() {
  const [costs, setCosts] = React.useState<CostsData | null>(null);
  const [monitor, setMonitor] = React.useState<MonitorData | null>(null);
  const [backups, setBackups] = React.useState<BackupItem[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [bForm, setBForm] = React.useState({
    scope_label: "Orçamento Global Diário/Mensal",
    daily_token_limit: 500000,
    monthly_token_limit: 10000000,
    block_on_exceed: false,
  });

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [c, m, b] = await Promise.all([
        fetchJSON<CostsData>("/api/pro/costs"),
        fetchJSON<MonitorData>("/api/pro/monitor"),
        fetchJSON<{ backups: BackupItem[] }>("/api/pro/backups"),
      ]);
      setCosts(c);
      setMonitor(m);
      setBackups(b.backups ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function saveBudget(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/pro/budgets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bForm),
      });
      toast.success("Limite de orçamento de IA salvo.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Activity className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Operações, Custos IA, Monitoramento &amp; Backups
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Métricas reais de infraestrutura, consumo de tokens diretamente de llm_usage (sem preços inventados) e trilha verificada de backups.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
          <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} /> Atualizar
        </Button>
      </div>

      <Tabs defaultValue="monitor" className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1 bg-muted/50 p-1">
          <TabsTrigger value="monitor" className="gap-1.5 text-xs"><Cpu className="size-3.5" />Infraestrutura Real</TabsTrigger>
          <TabsTrigger value="costs" className="gap-1.5 text-xs"><Coins className="size-3.5" />Consumo &amp; Custos IA</TabsTrigger>
          <TabsTrigger value="backups" className="gap-1.5 text-xs"><Archive className="size-3.5" />Backups &amp; Recuperação</TabsTrigger>
        </TabsList>

        <TabsContent value="monitor" className="space-y-4">
          {monitor && (
            <>
              {monitor.alerts.length > 0 && (
                <div className="space-y-2">
                  {monitor.alerts.map((al) => (
                    <div key={al.code} className="flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                      <AlertTriangle className="size-4 shrink-0" /> [{al.code}] {al.message}
                    </div>
                  ))}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Card>
                  <CardHeader className="pb-1">
                    <CardDescription className="text-[11px]">CPU &amp; Carga (1m)</CardDescription>
                    <CardTitle className="font-mono text-2xl text-primary">{monitor.load_avg_1m.toFixed(2)}</CardTitle>
                  </CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">{monitor.num_cpu} vCPUs ({monitor.os}/{monitor.arch})</CardContent>
                </Card>
                <Card>
                  <CardHeader className="pb-1">
                    <CardDescription className="text-[11px]">Memória RAM</CardDescription>
                    <CardTitle className="font-mono text-2xl">{monitor.mem_used_pct}%</CardTitle>
                  </CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">{monitor.mem_available_mb} MB livres de {monitor.mem_total_mb} MB</CardContent>
                </Card>
                <Card>
                  <CardHeader className="pb-1">
                    <CardDescription className="text-[11px]">Armazenamento (/)</CardDescription>
                    <CardTitle className="font-mono text-2xl">{monitor.disk_used_pct}%</CardTitle>
                  </CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">{monitor.disk_free_gb} GB livres de {monitor.disk_total_gb} GB</CardContent>
                </Card>
                <Card>
                  <CardHeader className="pb-1">
                    <CardDescription className="text-[11px]">PostgreSQL &amp; Motor</CardDescription>
                    <CardTitle className="font-mono text-2xl text-primary">{monitor.db_connected ? "ONLINE" : "OFFLINE"}</CardTitle>
                  </CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">
                    Conexões DB: {monitor.db_open_conns} · Scans ativos: {monitor.active_scans}/{monitor.max_concurrent} · Goroutines: {monitor.go_goroutines}
                  </CardContent>
                </Card>
              </div>
              <p className="text-[11px] text-muted-foreground">{monitor.source_notes}</p>
            </>
          )}
        </TabsContent>

        <TabsContent value="costs" className="space-y-4">
          {costs && (
            <>
              <div className="grid gap-3 sm:grid-cols-3">
                <Card>
                  <CardHeader className="pb-1"><CardDescription className="text-[11px]">Tokens Hoje</CardDescription><CardTitle className="font-mono text-2xl text-primary">{(costs.today.input_tokens + costs.today.output_tokens).toLocaleString("pt-BR")}</CardTitle></CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">{costs.today.requests} requisições · In: {costs.today.input_tokens} · Out: {costs.today.output_tokens}</CardContent>
                </Card>
                <Card>
                  <CardHeader className="pb-1"><CardDescription className="text-[11px]">Tokens no Mês</CardDescription><CardTitle className="font-mono text-2xl">{(costs.month.input_tokens + costs.month.output_tokens).toLocaleString("pt-BR")}</CardTitle></CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">{costs.month.requests} requisições · In: {costs.month.input_tokens} · Out: {costs.month.output_tokens}</CardContent>
                </Card>
                <Card>
                  <CardHeader className="pb-1"><CardDescription className="text-[11px]">Custo Estimado (USD)</CardDescription><CardTitle className="font-mono text-2xl">{costs.estimated_total_usd !== null ? `$${costs.estimated_total_usd}` : "Não configurado"}</CardTitle></CardHeader>
                  <CardContent className="text-[11px] text-muted-foreground">{costs.cost_disclaimer}</CardContent>
                </Card>
              </div>

              <div className="grid gap-4 lg:grid-cols-5">
                <Card className="lg:col-span-3">
                  <CardHeader><CardTitle className="text-sm">Consumo Real por Modelo / Provedor</CardTitle></CardHeader>
                  <CardContent className="space-y-2">
                    {costs.by_model.length === 0 && <p className="text-xs text-muted-foreground">Nenhuma chamada registrada em llm_usage ainda.</p>}
                    {costs.by_model.map((m, idx) => (
                      <div key={idx} className="rounded-lg border border-primary/20 bg-background/60 p-3 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-foreground">{m.profile_name || "default"} / {m.model}</span>
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {m.estimated_usd !== null ? `Est. $${m.estimated_usd}` : "Sem preço"}
                          </Badge>
                        </div>
                        <div className="mt-1 text-[11px] text-muted-foreground">
                          {m.requests} reqs · Entrada: {m.input_tokens.toLocaleString("pt-BR")} · Saída: {m.output_tokens.toLocaleString("pt-BR")} · {m.pricing_source}
                        </div>
                      </div>
                    ))}
                  </CardContent>
                </Card>

                <Card className="lg:col-span-2">
                  <CardHeader><CardTitle className="text-sm">Definir Limite de Orçamento</CardTitle></CardHeader>
                  <CardContent>
                    <form onSubmit={saveBudget} className="space-y-2.5">
                      <div className="space-y-1"><Label className="text-xs">Rótulo</Label><Input value={bForm.scope_label} onChange={(e) => setBForm({ ...bForm, scope_label: e.target.value })} className="text-xs" /></div>
                      <div className="space-y-1"><Label className="text-xs">Limite Diário (tokens)</Label><Input type="number" value={bForm.daily_token_limit} onChange={(e) => setBForm({ ...bForm, daily_token_limit: Number(e.target.value) })} className="text-xs" /></div>
                      <div className="space-y-1"><Label className="text-xs">Limite Mensal (tokens)</Label><Input type="number" value={bForm.monthly_token_limit} onChange={(e) => setBForm({ ...bForm, monthly_token_limit: Number(e.target.value) })} className="text-xs" /></div>
                      <div className="flex items-center gap-2 pt-1">
                        <Checkbox id="block-exceed" checked={bForm.block_on_exceed} onCheckedChange={(v) => setBForm({ ...bForm, block_on_exceed: v === true })} />
                        <Label htmlFor="block-exceed" className="text-xs">Bloquear novas chamadas IA ao exceder</Label>
                      </div>
                      <Button type="submit" className="w-full text-xs">Salvar Orçamento</Button>
                    </form>
                  </CardContent>
                </Card>
              </div>
            </>
          )}
        </TabsContent>

        <TabsContent value="backups" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm"><Database className="size-4 text-primary" /> Scripts Oficiais de Backup &amp; Restauração</CardTitle>
              <CardDescription className="text-xs">Execute no host Windows/Linux para gerar dump verificado por SHA-256 (com suporte a criptografia).</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <pre className="overflow-x-auto rounded-lg border border-primary/20 bg-background/80 p-3 font-mono text-[11px] text-primary">
{`powershell -ExecutionPolicy Bypass -File scripts\\backup-olho-de-zeus.ps1
powershell -ExecutionPolicy Bypass -File scripts\\restore-olho-de-zeus.ps1 -BackupFile backups\\<arquivo>.sql`}
              </pre>
              <div className="pt-2 space-y-2">
                {backups.length === 0 && <p className="text-xs text-muted-foreground">Nenhum backup registrado no banco ainda.</p>}
                {backups.map((bk) => (
                  <div key={bk.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/20 bg-background/60 p-3">
                    <div>
                      <div className="font-mono font-semibold text-foreground">{bk.file_path}</div>
                      <div className="font-mono text-[10px] text-muted-foreground">SHA-256: {bk.sha256} · {(bk.size_bytes / 1024).toFixed(1)} KB</div>
                    </div>
                    <Badge variant="outline" className="font-mono text-[10px] text-primary">
                      <ShieldCheck className="mr-1 size-3" /> {bk.status}
                    </Badge>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
