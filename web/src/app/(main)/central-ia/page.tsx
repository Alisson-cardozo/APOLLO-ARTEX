"use client";

import * as React from "react";

import { Bot, Loader2, MessageSquare, RefreshCw, Send, Sparkles, Wrench } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiFetch } from "@/lib/api-fetch";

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

interface LocalMsg {
  role: "user" | "assistant";
  content: string;
  meta?: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function CentralIAPage() {
  const [vulns, setVulns] = React.useState<VulnItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [messages, setMessages] = React.useState<LocalMsg[]>([]);
  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [remediatingId, setRemediatingId] = React.useState<number | null>(null);
  const [remMap, setRemMap] = React.useState<Record<number, string>>({});

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const vRes = await fetchJSON<{ vulnerabilities: VulnItem[] }>("/security-center/vulnerabilities");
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

  async function sendChat(e: React.FormEvent) {
    e.preventDefault();
    if (!input.trim()) return;
    const text = input.trim();
    setMessages((prev) => [...prev, { role: "user", content: text }]);
    setInput("");
    setSending(true);
    try {
      const res = await fetchJSON<{ reply: string; model: string; tokens: number }>("/hub/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text }),
      });
      setMessages((prev) => [...prev, { role: "assistant", content: res.reply, meta: `${res.model} · ${res.tokens} tokens` }]);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSending(false);
    }
  }

  async function handleRemediate(vulnId: number) {
    setRemediatingId(vulnId);
    try {
      const res = await fetchJSON<{ ai_remediation_plan: string }>(`/pro/vulns/${vulnId}/remediate`, { method: "POST" });
      setRemMap((prev) => ({ ...prev, [vulnId]: res.ai_remediation_plan }));
      toast.success("Plano de correção gerado pela IA real.");
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setRemediatingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Sparkles className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Inteligência Artificial — Cérebro Operacional Olho de Zeus
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Converse diretamente com a IA conectada ao registro real de ferramentas, tarefas em andamento e vulnerabilidades — sem exigir cadastros comerciais.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
          <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} /> Atualizar
        </Button>
      </div>

      <Tabs defaultValue="chat" className="space-y-4">
        <TabsList className="bg-muted/50 p-1">
          <TabsTrigger value="chat" className="gap-1.5 text-xs"><MessageSquare className="size-3.5" />Assistente Operacional IA</TabsTrigger>
          <TabsTrigger value="remediation" className="gap-1.5 text-xs"><Wrench className="size-3.5" />Assistente de Correções ({vulns.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="chat">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm"><Bot className="size-4 text-primary" /> Conversa com Contexto Real das Ferramentas e Tarefas</CardTitle>
              <CardDescription className="text-xs">
                A IA conhece todas as ferramentas registradas, interpreta resultados reais, recomenda fluxos autorizados e gera relatórios sem executar comandos arbitrários.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="max-h-[430px] space-y-2.5 overflow-y-auto rounded-xl border border-primary/20 bg-background/60 p-4">
                {messages.length === 0 && (
                  <p className="text-xs text-muted-foreground">
                    Exemplos: &quot;Quais ferramentas estão disponíveis agora?&quot;, &quot;Monte um plano de auditoria web não destrutivo para meu ambiente de homologação&quot; ou &quot;Resuma as vulnerabilidades críticas abertas e recomende correções&quot;.
                  </p>
                )}
                {messages.map((m, idx) => (
                  <div
                    key={idx}
                    className={
                      m.role === "user"
                        ? "ml-auto max-w-2xl rounded-xl border border-primary/35 bg-primary/10 p-3 text-xs text-foreground"
                        : "mr-auto max-w-3xl rounded-xl border border-border bg-card p-3 text-xs text-foreground"
                    }
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
                      <span>{m.role === "user" ? "Operador" : "Olho de Zeus IA"}</span>
                      {m.meta && <span>{m.meta}</span>}
                    </div>
                    <div className="whitespace-pre-wrap leading-relaxed">{m.content}</div>
                  </div>
                ))}
              </div>
              <form onSubmit={sendChat} className="flex gap-2">
                <Input
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="Converse em português com a IA sobre suas auditorias, ferramentas e achados..."
                  className="text-xs"
                  disabled={sending}
                />
                <Button type="submit" disabled={sending} className="gap-1.5 text-xs">
                  {sending ? <Loader2 className="size-3.5 animate-spin" /> : <Send className="size-3.5" />}
                  Enviar
                </Button>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="remediation">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Assistente de Correções ({vulns.length})</CardTitle>
              <CardDescription className="text-xs">Gera causa raiz, exemplo Antes/Depois e checklist de regressão sem modificar produção automaticamente.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {vulns.length === 0 && <p className="text-xs text-muted-foreground">Nenhuma vulnerabilidade registrada ainda.</p>}
              {vulns.map((v) => {
                const plan = remMap[v.id] || v.ai_remediation_plan;
                return (
                  <div key={v.id} className="space-y-2 rounded-xl border border-primary/20 bg-background/60 p-3.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono font-semibold text-foreground">#{v.id} · {v.title}</span>
                        <div className="text-[11px] text-muted-foreground">{v.module} · {v.severity} · {v.status}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant="outline" className="font-mono text-[10px]">{v.severity}</Badge>
                        <Button size="sm" variant="outline" disabled={remediatingId === v.id} onClick={() => void handleRemediate(v.id)} className="h-7 gap-1 text-xs">
                          {remediatingId === v.id ? <Loader2 className="size-3 animate-spin" /> : <Sparkles className="size-3 text-primary" />}
                          Gerar Correção IA
                        </Button>
                      </div>
                    </div>
                    <p className="text-muted-foreground">{v.description}</p>
                    {plan && (
                      <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded border border-primary/25 bg-card p-3 font-sans text-xs">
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
