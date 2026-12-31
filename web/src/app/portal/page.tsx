"use client";

import * as React from "react";
import { Suspense } from "react";

import { useSearchParams } from "next/navigation";

import { CheckCircle2, Download, KeyRound, Loader2, RotateCcw, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { ApolloLogo } from "@/components/apollo-logo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

interface PortalData {
  client: { id: number; name: string };
  assets: { id: number; name: string; asset_type: string; address: string; environment: string; status: string }[];
  contracts: { id: number; title: string; contract_ref: string; responsible_name: string; status: string; expires_at: string }[];
  vulns: {
    id: number;
    module: string;
    title: string;
    severity: string;
    status: string;
    description: string;
    recommendation: string;
    evidence_ref: string;
    ai_remediation_plan: string;
  }[];
  reports: { id: number; title: string; format: string; content: string; created_at: string }[];
  retests: { id: number; vulnerability_id: number; vuln_title: string; status: string; comparison_summary: string }[];
}

function ClientPortalInner() {
  const params = useSearchParams();
  const [token, setToken] = React.useState(params.get("token") ?? "");
  const [data, setData] = React.useState<PortalData | null>(null);
  const [loading, setLoading] = React.useState(false);

  const loadPortal = React.useCallback(async (tok: string) => {
    if (!tok.trim()) return;
    setLoading(true);
    try {
      const r = await fetch("/api/client-portal/overview", {
        headers: { "X-Portal-Token": tok.trim() },
      });
      const json = (await r.json()) as PortalData & { error?: string };
      if (!r.ok) throw new Error(json.error || "Token inválido");
      setData(json);
    } catch (e) {
      toast.error((e as Error).message);
      setData(null);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    const initial = params.get("token");
    if (initial) {
      setToken(initial);
      void loadPortal(initial);
    }
  }, [params, loadPortal]);

  async function requestRetest(vulnId: number) {
    try {
      const r = await fetch("/api/client-portal/retest", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Portal-Token": token.trim() },
        body: JSON.stringify({ vulnerability_id: vulnId, notes: "Solicitado via Portal do Cliente" }),
      });
      const json = (await r.json()) as { error?: string };
      if (!r.ok) throw new Error(json.error || "Falha ao solicitar reteste");
      toast.success("Reteste solicitado! A equipe Olho de Zeus validará a correção.");
      await loadPortal(token);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function downloadReport(rep: PortalData["reports"][number]) {
    const mime = rep.format === "html" ? "text/html" : rep.format === "json" || rep.format === "sarif" ? "application/json" : rep.format === "csv" ? "text/csv" : "text/markdown";
    const ext = rep.format === "markdown" ? "md" : rep.format === "sarif" ? "sarif.json" : rep.format;
    const blob = new Blob([rep.content], { type: `${mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `relatorio-olho-de-zeus-${rep.id}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="apollo-matrix-grid min-h-dvh bg-background p-4 md:p-8">
      <div className="mx-auto max-w-5xl space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-primary/25 bg-card/90 p-5">
          <div className="flex items-center gap-3">
            <ApolloLogo className="size-12" />
            <div>
              <div className="apollo-glow-text font-mono text-lg font-bold text-primary">OLHO DE ZEUS — PORTAL DO CLIENTE</div>
              <p className="text-xs text-muted-foreground">
                Ambiente exclusivo e isolado para acompanhamento de auditorias, evidências sanitizadas, correções e retestes.
              </p>
            </div>
          </div>
          {data && (
            <Badge variant="outline" className="border-primary/40 bg-primary/10 font-mono text-xs text-primary">
              <ShieldCheck className="mr-1.5 size-3.5" /> {data.client.name}
            </Badge>
          )}
        </header>

        {!data ? (
          <Card className="mx-auto max-w-md border-primary/25">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <KeyRound className="size-4 text-primary" /> Acesso Seguro do Cliente
              </CardTitle>
              <CardDescription className="text-xs">
                Cole o token exclusivo fornecido pela equipe Olho de Zeus para acessar apenas os dados da sua empresa.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Input
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="ozp_..."
                className="font-mono text-xs"
              />
              <Button onClick={() => void loadPortal(token)} disabled={loading || !token.trim()} className="w-full gap-1.5 text-xs">
                {loading && <Loader2 className="size-3.5 animate-spin" />}
                Entrar no Portal Isolado
              </Button>
            </CardContent>
          </Card>
        ) : (
          <div className="space-y-6">
            <div className="grid gap-3 sm:grid-cols-4">
              <Card><CardHeader className="pb-1"><CardDescription className="text-[11px]">Ativos Autorizados</CardDescription><CardTitle className="font-mono text-2xl text-primary">{data.assets.length}</CardTitle></CardHeader></Card>
              <Card><CardHeader className="pb-1"><CardDescription className="text-[11px]">Contratos</CardDescription><CardTitle className="font-mono text-2xl">{data.contracts.length}</CardTitle></CardHeader></Card>
              <Card><CardHeader className="pb-1"><CardDescription className="text-[11px]">Vulnerabilidades</CardDescription><CardTitle className="font-mono text-2xl text-amber-300">{data.vulns.length}</CardTitle></CardHeader></Card>
              <Card><CardHeader className="pb-1"><CardDescription className="text-[11px]">Relatórios</CardDescription><CardTitle className="font-mono text-2xl">{data.reports.length}</CardTitle></CardHeader></Card>
            </div>

            <Card>
              <CardHeader><CardTitle className="text-sm">Vulnerabilidades Confirmadas &amp; Solicitação de Reteste</CardTitle></CardHeader>
              <CardContent className="space-y-3">
                {data.vulns.length === 0 && <p className="text-xs text-muted-foreground">Nenhuma vulnerabilidade vinculada a este cliente até o momento.</p>}
                {data.vulns.map((v) => (
                  <div key={v.id} className="space-y-2 rounded-xl border border-primary/20 bg-background/60 p-3.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">[{v.severity.toUpperCase()}] {v.title}</span>
                      <div className="flex items-center gap-2">
                        <Badge variant="outline" className="font-mono text-[10px]">{v.status}</Badge>
                        {v.status !== "fixed" && v.status !== "awaiting_retest" && (
                          <Button size="sm" variant="outline" onClick={() => void requestRetest(v.id)} className="h-7 gap-1 text-xs">
                            <RotateCcw className="size-3" /> Solicitar Reteste
                          </Button>
                        )}
                      </div>
                    </div>
                    <p className="text-muted-foreground">{v.description}</p>
                    <p><strong className="text-primary">Recomendação:</strong> {v.recommendation}</p>
                    {v.ai_remediation_plan && (
                      <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded border border-border bg-card p-2.5 font-sans text-[11px]">
                        {v.ai_remediation_plan}
                      </pre>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle className="text-sm">Relatórios Disponíveis para Download</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {data.reports.length === 0 && <p className="text-xs text-muted-foreground">Nenhum relatório publicado para este cliente ainda.</p>}
                {data.reports.map((rep) => (
                  <div key={rep.id} className="flex items-center justify-between gap-2 rounded-lg border border-primary/20 bg-background/60 p-3 text-xs">
                    <div>
                      <div className="font-semibold text-foreground">{rep.title}</div>
                      <div className="font-mono text-[10px] text-muted-foreground uppercase">{rep.format}</div>
                    </div>
                    <Button size="sm" onClick={() => downloadReport(rep)} className="h-7 gap-1.5 text-xs">
                      <Download className="size-3.5" /> Baixar
                    </Button>
                  </div>
                ))}
              </CardContent>
            </Card>

            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <CheckCircle2 className="size-4 text-primary" /> Isolamento multi-tenant ativo: este token acessa exclusivamente registros do cliente #{data.client.id}.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default function ClientPortalPage() {
  return (
    <Suspense fallback={null}>
      <ClientPortalInner />
    </Suspense>
  );
}
