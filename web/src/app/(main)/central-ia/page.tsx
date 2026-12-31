"use client";

import * as React from "react";

import {
  Bot,
  CheckCircle2,
  Loader2,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  Square,
  Wrench,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { apiFetch } from "@/lib/api-fetch";

interface ClientItem {
  id: number;
  name: string;
}
interface AssetItem {
  id: number;
  client_id: number;
  name: string;
  address: string;
  environment: string;
  status: string;
}
interface AuditPlan {
  id: number;
  client_name: string;
  asset_address: string;
  category: string;
  objective: string;
  llm_profile_name: string;
  llm_model: string;
  recommended_tools: string[];
  plan_markdown: string;
  status: string;
  created_at: string;
}
interface ChatMsg {
  id: number;
  role: string;
  content: string;
  llm_model: string;
  input_tokens: number;
  output_tokens: number;
  created_at: string;
}
interface VulnItem {
  id: number;
  module: string;
  title: string;
  severity: string;
  status: string;
  description: string;
  recommendation: string;
  ai_remediation_plan?: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function CentralIAPage() {
  const [clients, setClients] = React.useState<ClientItem[]>([]);
  const [assets, setAssets] = React.useState<AssetItem[]>([]);
  const [plans, setPlans] = React.useState<AuditPlan[]>([]);
  const [vulns, setVulns] = React.useState<VulnItem[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [planForm, setPlanForm] = React.useState({
    client_id: "",
    asset_id: "",
    category: "webapp",
    objective: "",
  });
  const [generatingPlan, setGeneratingPlan] = React.useState(false);

  const [chatClientId, setChatClientId] = React.useState("");
  const [chatMsgs, setChatMsgs] = React.useState<ChatMsg[]>([]);
  const [chatInput, setChatInput] = React.useState("");
  const [sendingChat, setSendingChat] = React.useState(false);

  const [remediatingId, setRemediatingId] = React.useState<number | null>(null);
  const [remediationMap, setRemediationMap] = React.useState<Record<number, string>>({});

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [cRes, aRes, pRes, vRes] = await Promise.all([
        fetchJSON<{ clients: ClientItem[] }>("/api/pro/clients"),
        fetchJSON<{ assets: AssetItem[] }>("/api/pro/assets"),
        fetchJSON<{ plans: AuditPlan[] }>("/api/pro/audit-plans"),
        fetchJSON<{ vulnerabilities: VulnItem[] }>("/api/security-center/vulnerabilities"),
      ]);
      setClients(cRes.clients ?? []);
      setAssets(aRes.assets ?? []);
      setPlans(pRes.plans ?? []);
      setVulns(vRes.vulnerabilities ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const loadChat = React.useCallback(async (cid: string) => {
    if (!cid) {
      setChatMsgs([]);
      return;
    }
    try {
      const res = await fetchJSON<{ messages: ChatMsg[] }>(`/api/pro/ai/chat?client_id=${encodeURIComponent(cid)}`);
      setChatMsgs(res.messages ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }, []);

  React.useEffect(() => {
    void loadChat(chatClientId);
  }, [chatClientId, loadChat]);

  async function handleGeneratePlan(e: React.FormEvent) {
    e.preventDefault();
    if (!planForm.objective.trim()) {
      toast.error("Descreva o objetivo da auditoria.");
      return;
    }
    setGeneratingPlan(true);
    try {
      await fetchJSON("/api/pro/audit-plans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: Number(planForm.client_id) || 0,
          asset_id: Number(planForm.asset_id) || 0,
          category: planForm.category,
          objective: planForm.objective,
        }),
      });
      toast.success("Plano de auditoria gerado pela IA real e aguardando sua aprovação.");
      setPlanForm((p) => ({ ...p, objective: "" }));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setGeneratingPlan(false);
    }
  }

  async function handlePlanAction(id: number, action: "approve" | "stop") {
    try {
      await fetchJSON(`/api/pro/audit-plans/${id}/${action}`, { method: "POST" });
      toast.success(action === "approve" ? "Plano aprovado pelo operador." : "Plano interrompido.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleSendChat(e: React.FormEvent) {
    e.preventDefault();
    if (!chatClientId || !chatInput.trim()) {
      toast.error("Selecione um cliente isolado e escreva sua pergunta.");
      return;
    }
    setSendingChat(true);
    try {
      await fetchJSON("/api/pro/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_id: Number(chatClientId), message: chatInput }),
      });
      setChatInput("");
      await loadChat(chatClientId);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSendingChat(false);
    }
  }

  async function handleRemediate(vulnId: number) {
    setRemediatingId(vulnId);
    try {
      const res = await fetchJSON<{ ai_remediation_plan: string }>(`/api/pro/vulns/${vulnId}/remediate`, {
        method: "POST",
      });
      setRemediationMap((prev) => ({ ...prev, [vulnId]: res.ai_remediation_plan }));
      toast.success("Plano de correção gerado pela IA (somente recomendação — aprovação humana obrigatória).");
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setRemediatingId(null);
    }
  }

  const filteredAssets = planForm.client_id
    ? assets.filter((a) => String(a.client_id) === planForm.client_id)
    : assets;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Sparkles className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Central de Auditoria Inteligente — Olho de Zeus
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Planejamento com IA real baseada nos ativos autorizados, chat isolado por cliente e assistente técnico de correções (sempre com aprovação humana).
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
          <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
          Atualizar
        </Button>
      </div>

      <Tabs defaultValue="planner" className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1 bg-muted/50 p-1">
          <TabsTrigger value="planner" className="gap-1.5 text-xs">
            <ShieldCheck className="size-3.5" />
            Planejador de Auditoria IA
          </TabsTrigger>
          <TabsTrigger value="chat" className="gap-1.5 text-xs">
            <MessageSquare className="size-3.5" />
            Chat Isolado por Cliente
          </TabsTrigger>
          <TabsTrigger value="remediation" className="gap-1.5 text-xs">
            <Wrench className="size-3.5" />
            Assistente de Correções
          </TabsTrigger>
        </TabsList>

        <TabsContent value="planner" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Solicitar Plano de Auditoria</CardTitle>
              <CardDescription className="text-xs">
                A IA consulta os ativos autorizados e o estado real das ferramentas para propor apenas verificações não destrutivas.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleGeneratePlan} className="space-y-3">
                <div className="space-y-1">
                  <Label className="text-xs">Cliente</Label>
                  <Select value={planForm.client_id} onValueChange={(v) => setPlanForm({ ...planForm, client_id: v, asset_id: "" })}>
                    <SelectTrigger className="text-xs"><SelectValue placeholder="Selecione um cliente (opcional)" /></SelectTrigger>
                    <SelectContent>
                      {clients.map((c) => (
                        <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Ativo Autorizado</Label>
                  <Select value={planForm.asset_id} onValueChange={(v) => setPlanForm({ ...planForm, asset_id: v })}>
                    <SelectTrigger className="text-xs"><SelectValue placeholder="Selecione um ativo cadastrado" /></SelectTrigger>
                    <SelectContent>
                      {filteredAssets.map((a) => (
                        <SelectItem key={a.id} value={String(a.id)}>{a.name} ({a.address})</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Categoria da Auditoria</Label>
                  <Select value={planForm.category} onValueChange={(v) => setPlanForm({ ...planForm, category: v })}>
                    <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="webapp">Aplicações Web</SelectItem>
                      <SelectItem value="api">APIs REST / GraphQL</SelectItem>
                      <SelectItem value="code">Código-Fonte (SAST / Segredos)</SelectItem>
                      <SelectItem value="infra">Infraestrutura &amp; Portas</SelectItem>
                      <SelectItem value="containers">Containers &amp; Imagens Docker</SelectItem>
                      <SelectItem value="dependencies">Dependências &amp; Bibliotecas (SCA)</SelectItem>
                      <SelectItem value="tls">Certificados Digitais &amp; TLS</SelectItem>
                      <SelectItem value="monitoring">Monitoramento de Segurança</SelectItem>
                      <SelectItem value="comprehensive">Auditoria Abrangente no Escopo</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Objetivo da Auditoria</Label>
                  <Textarea
                    rows={4}
                    placeholder="Ex.: Validar cabeçalhos HTTP, TLS e exposição de serviços no ambiente de homologação antes da publicação."
                    value={planForm.objective}
                    onChange={(e) => setPlanForm({ ...planForm, objective: e.target.value })}
                    className="text-xs"
                  />
                </div>
                <Button type="submit" disabled={generatingPlan} className="w-full gap-1.5 text-xs">
                  {generatingPlan ? <Loader2 className="size-3.5 animate-spin" /> : <Bot className="size-3.5" />}
                  Gerar Plano com IA Real
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-sm">Planos Gerados &amp; Aprovações ({plans.length})</CardTitle>
              <CardDescription className="text-xs">Nenhum plano executa sem sua aprovação explícita.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 max-h-[640px] overflow-y-auto">
              {plans.length === 0 && (
                <p className="text-xs text-muted-foreground">Nenhum plano gerado ainda. Configure um perfil LLM em Sistema → LLM e solicite um plano ao lado.</p>
              )}
              {plans.map((p) => (
                <div key={p.id} className="space-y-2 rounded-xl border border-primary/20 bg-background/60 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs font-semibold text-foreground">
                      Plano #{p.id} · {p.category} {p.client_name ? `· ${p.client_name}` : ""}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Badge variant="outline" className="font-mono text-[10px]">{p.llm_model || "LLM"}</Badge>
                      <Badge variant="outline" className="font-mono text-[10px] text-primary">{p.status}</Badge>
                    </div>
                  </div>
                  {p.asset_address && <div className="font-mono text-[11px] text-primary">{p.asset_address}</div>}
                  <p className="text-xs text-muted-foreground">{p.objective}</p>
                  <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded-lg border border-border/60 bg-card/80 p-3 font-sans text-xs leading-relaxed text-foreground/90">
                    {p.plan_markdown}
                  </pre>
                  <div className="flex flex-wrap gap-2">
                    {p.status === "pending_approval" && (
                      <Button size="sm" onClick={() => void handlePlanAction(p.id, "approve")} className="h-7 gap-1 text-xs">
                        <CheckCircle2 className="size-3.5" /> Aprovar Plano
                      </Button>
                    )}
                    {p.status !== "stopped" && (
                      <Button size="sm" variant="destructive" onClick={() => void handlePlanAction(p.id, "stop")} className="h-7 gap-1 text-xs">
                        <Square className="size-3" /> Interromper
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="chat">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle className="text-sm">Conversa Contextual Isolada por Cliente</CardTitle>
                  <CardDescription className="text-xs">
                    Isolamento estrito: a IA recebe apenas os ativos e achados reais do cliente selecionado.
                  </CardDescription>
                </div>
                <div className="w-64">
                  <Select value={chatClientId} onValueChange={setChatClientId}>
                    <SelectTrigger className="text-xs"><SelectValue placeholder="Selecione o cliente..." /></SelectTrigger>
                    <SelectContent>
                      {clients.map((c) => (
                        <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="max-h-[420px] space-y-2.5 overflow-y-auto rounded-xl border border-primary/20 bg-background/60 p-4">
                {!chatClientId && <p className="text-xs text-muted-foreground">Selecione um cliente acima (ou cadastre em Clientes &amp; Contratos) para iniciar uma conversa isolada.</p>}
                {chatClientId && chatMsgs.length === 0 && (
                  <p className="text-xs text-muted-foreground">
                    Nenhuma mensagem ainda. Exemplos: &quot;Quais são os riscos prioritários deste cliente?&quot;, &quot;Recomende correções para as falhas confirmadas&quot; ou &quot;Elabore um resumo executivo&quot;.
                  </p>
                )}
                {chatMsgs.map((m) => (
                  <div
                    key={m.id}
                    className={
                      m.role === "user"
                        ? "ml-auto max-w-2xl rounded-xl border border-primary/35 bg-primary/10 p-3 text-xs text-foreground"
                        : "mr-auto max-w-3xl rounded-xl border border-border bg-card p-3 text-xs text-foreground"
                    }
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
                      <span>{m.role === "user" ? "Operador" : `Olho de Zeus IA (${m.llm_model})`}</span>
                      {m.output_tokens > 0 && <span>{m.input_tokens + m.output_tokens} tokens</span>}
                    </div>
                    <div className="whitespace-pre-wrap leading-relaxed">{m.content}</div>
                  </div>
                ))}
              </div>

              <form onSubmit={handleSendChat} className="flex gap-2">
                <Input
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Pergunte sobre vulnerabilidades, prioridades, plano de auditoria ou correções deste cliente..."
                  className="text-xs"
                  disabled={!chatClientId || sendingChat}
                />
                <Button type="submit" disabled={!chatClientId || sendingChat} className="gap-1.5 text-xs">
                  {sendingChat ? <Loader2 className="size-3.5 animate-spin" /> : <Send className="size-3.5" />}
                  Enviar
                </Button>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="remediation">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Assistente de Correções com IA ({vulns.length} vulnerabilidades)</CardTitle>
              <CardDescription className="text-xs">
                Explica causa raiz, impacto, sugestões Antes/Depois e testes de regressão — nunca altera produção automaticamente.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {vulns.length === 0 && (
                <p className="text-xs text-muted-foreground">Nenhuma vulnerabilidade registrada ainda. Execute uma auditoria autorizada no Security Center primeiro.</p>
              )}
              {vulns.map((v) => {
                const plan = remediationMap[v.id] || v.ai_remediation_plan;
                return (
                  <div key={v.id} className="space-y-2 rounded-xl border border-primary/20 bg-background/60 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono text-xs font-semibold text-foreground">#{v.id} · {v.title}</span>
                        <div className="text-[11px] text-muted-foreground">{v.module} · severidade: {v.severity} · status: {v.status}</div>
                      </div>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={remediatingId === v.id}
                        onClick={() => void handleRemediate(v.id)}
                        className="h-7 gap-1.5 text-xs"
                      >
                        {remediatingId === v.id ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5 text-primary" />}
                        Gerar Guia de Correção IA
                      </Button>
                    </div>
                    <p className="text-xs text-muted-foreground">{v.description}</p>
                    {plan && (
                      <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-lg border border-primary/25 bg-card p-3 font-sans text-xs leading-relaxed text-foreground">
                        {plan}
                      </pre>
                    )}
                  </div>
                );
              })}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
