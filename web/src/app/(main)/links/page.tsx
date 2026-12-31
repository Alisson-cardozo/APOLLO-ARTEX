"use client";

import * as React from "react";

import { ExternalLink, Link2, PowerOff, RefreshCw, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { apiFetch } from "@/lib/api-fetch";

interface SharedLinkItem {
  id: number;
  link_type: string;
  title: string;
  target_ref: string;
  token_prefix: string;
  status: string;
  expires_at: string;
  access_count: number;
  created_at: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function LinksManagerPage() {
  const [links, setLinks] = React.useState<SharedLinkItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [lastCreated, setLastCreated] = React.useState("");
  const [form, setForm] = React.useState({
    link_type: "report",
    title: "",
    target_ref: "",
    expires_hours: 24,
  });

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchJSON<{ links: SharedLinkItem[] }>("/hub/links");
      setLinks(res.links ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function createLink(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await fetchJSON<{ share_url: string }>("/hub/links", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });
      const full = `${window.location.origin}${res.share_url}`;
      setLastCreated(full);
      toast.success("Link temporário criado com controle de expiração!");
      setForm({ link_type: "report", title: "", target_ref: "", expires_hours: 24 });
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function revokeLink(id: number) {
    try {
      await fetchJSON(`/hub/links/${id}/revoke`, { method: "POST" });
      toast.success("Link revogado imediatamente.");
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
            <Link2 className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Gerenciamento de Links — Relatórios, Auditorias &amp; Aplicações
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Gere links temporários com expiração e revogação para relatórios, resultados de auditorias, ambientes de laboratório e painéis de acompanhamento. Para túneis HTTPS públicos via ngrok oficial, use também o gerenciador ngrok.
          </p>
        </div>
        <div className="flex gap-2">
          <Button asChild size="sm" variant="outline" className="gap-1.5 text-xs">
            <Link prefetch={false} href="/osint-ngrok">
              <ExternalLink className="size-3.5 text-primary" /> Abrir Túneis ngrok
            </Link>
          </Button>
          <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
            <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} /> Atualizar
          </Button>
        </div>
      </div>

      {lastCreated && (
        <div className="rounded-xl border border-primary/40 bg-primary/10 p-3.5 text-xs">
          <div className="flex items-center gap-1.5 font-semibold text-primary">
            <ShieldCheck className="size-4" /> Link gerado (exibido apenas uma vez):
          </div>
          <code className="mt-1 block break-all rounded bg-background/80 p-2 font-mono text-[11px]">{lastCreated}</code>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-sm">Gerar Novo Link Controlado</CardTitle>
            <CardDescription className="text-xs">Somente para relatórios, resultados, painéis ou ambientes legítimos autorizados.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={createLink} className="space-y-3">
              <div className="space-y-1">
                <Label className="text-xs">Finalidade do Link</Label>
                <Select value={form.link_type} onValueChange={(v) => setForm({ ...form, link_type: v })}>
                  <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="report">Relatório Técnico / Executivo (ID do relatório)</SelectItem>
                    <SelectItem value="audit_result">Resultado de Auditoria (ID da tarefa)</SelectItem>
                    <SelectItem value="approved_app">Aplicação Legítima Aprovada</SelectItem>
                    <SelectItem value="lab_env">Ambiente de Testes Autorizado</SelectItem>
                    <SelectItem value="tracking_panel">Painel de Acompanhamento</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Título *</Label>
                <Input required value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="Ex.: Relatório Web Homologação" className="text-xs" />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">ID do Relatório / Tarefa ou Referência *</Label>
                <Input required value={form.target_ref} onChange={(e) => setForm({ ...form, target_ref: e.target.value })} placeholder="Ex.: 1 ou http://127.0.0.1:8787" className="font-mono text-xs" />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Expiração (horas)</Label>
                <Input type="number" min={1} max={720} value={form.expires_hours} onChange={(e) => setForm({ ...form, expires_hours: Number(e.target.value) })} className="text-xs" />
              </div>
              <Button type="submit" className="w-full gap-1.5 text-xs">
                <Link2 className="size-3.5" /> Gerar Link Temporário
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader><CardTitle className="text-sm">Links Registrados ({links.length})</CardTitle></CardHeader>
          <CardContent className="space-y-2.5">
            {links.length === 0 && <p className="text-xs text-muted-foreground">Nenhum link gerado ainda.</p>}
            {links.map((lk) => (
              <div key={lk.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                <div>
                  <div className="font-semibold text-foreground">{lk.title}</div>
                  <div className="font-mono text-[10px] text-muted-foreground">
                    {lk.link_type} · ref: {lk.target_ref} · prefixo: {lk.token_prefix}… · acessos: {lk.access_count}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="font-mono text-[10px]">{lk.status}</Badge>
                  {lk.status === "active" && (
                    <Button size="sm" variant="destructive" onClick={() => void revokeLink(lk.id)} className="h-7 gap-1 text-xs">
                      <PowerOff className="size-3" /> Revogar
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
