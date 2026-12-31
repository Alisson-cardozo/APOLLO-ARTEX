"use client";

import * as React from "react";

import {
  AlertOctagon,
  Building2,
  Download,
  FileSignature,
  KeyRound,
  Link2,
  RefreshCw,
  RotateCcw,
  Server,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiFetch } from "@/lib/api-fetch";

interface ClientItem {
  id: number;
  name: string;
  legal_name: string;
  contact_name: string;
  contact_email: string;
  retention_days: number;
  status: string;
  assets_count: number;
  active_contracts: number;
  open_vulns: number;
}
interface ContractItem {
  id: number;
  client_id: number;
  client_name: string;
  title: string;
  contract_ref: string;
  responsible_name: string;
  emergency_contact: string;
  execution_window: string;
  max_requests_per_min: number;
  expires_at: string;
  status: string;
  emergency_reason: string;
}
interface AssetItem {
  id: number;
  client_id: number;
  client_name: string;
  name: string;
  asset_type: string;
  address: string;
  environment: string;
  allowed_tools: string;
  rate_limit_rpm: number;
  status: string;
}
interface RetestItem {
  id: number;
  vulnerability_id: number;
  vuln_title: string;
  vuln_severity: string;
  requested_by: string;
  notes: string;
  status: string;
  comparison_summary: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function ClientsGovernancePage() {
  const [clients, setClients] = React.useState<ClientItem[]>([]);
  const [contracts, setContracts] = React.useState<ContractItem[]>([]);
  const [assets, setAssets] = React.useState<AssetItem[]>([]);
  const [retests, setRetests] = React.useState<RetestItem[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [cForm, setCForm] = React.useState({ name: "", legal_name: "", contact_name: "", contact_email: "", retention_days: 180 });
  const [ctForm, setCtForm] = React.useState({ client_id: "", title: "", contract_ref: "", responsible_name: "", emergency_contact: "", allowed_assets: "", expires_days: 30, max_requests_per_min: 60 });
  const [aForm, setAForm] = React.useState({ client_id: "", contract_id: "", name: "", asset_type: "webapp", address: "", environment: "staging", allowed_tools: "nmap,nuclei,tls_native" });
  const [portalLink, setPortalLink] = React.useState("");
  const [reportFmt, setReportFmt] = React.useState("html");
  const [reportClientId, setReportClientId] = React.useState("");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [c, ct, a, rt] = await Promise.all([
        fetchJSON<{ clients: ClientItem[] }>("/api/pro/clients"),
        fetchJSON<{ contracts: ContractItem[] }>("/api/pro/contracts"),
        fetchJSON<{ assets: AssetItem[] }>("/api/pro/assets"),
        fetchJSON<{ retests: RetestItem[] }>("/api/pro/retests"),
      ]);
      setClients(c.clients ?? []);
      setContracts(ct.contracts ?? []);
      setAssets(a.assets ?? []);
      setRetests(rt.retests ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function createClient(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/pro/clients", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(cForm),
      });
      toast.success("Cliente cadastrado com isolamento multi-tenant.");
      setCForm({ name: "", legal_name: "", contact_name: "", contact_email: "", retention_days: 180 });
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function issuePortalToken(clientId: number) {
    try {
      const res = await fetchJSON<{ portal_url: string; token: string }>(`/api/pro/clients/${clientId}/portal-token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label: "Portal Cliente", expires_days: 30 }),
      });
      const fullUrl = `${window.location.origin}${res.portal_url}`;
      setPortalLink(fullUrl);
      toast.success("Link isolado do Portal do Cliente gerado (exibido apenas uma vez).");
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function createContract(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/pro/contracts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...ctForm, client_id: Number(ctForm.client_id) }),
      });
      toast.success("Contrato e autorização formal registrados.");
      setCtForm({ client_id: "", title: "", contract_ref: "", responsible_name: "", emergency_contact: "", allowed_assets: "", expires_days: 30, max_requests_per_min: 60 });
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function emergencyStop(contractId: number) {
    try {
      const res = await fetchJSON<{ cancelled_scans: number }>(`/api/pro/contracts/${contractId}/emergency-stop`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "Parada emergencial acionada pelo administrador" }),
      });
      toast.warning(`PARADA EMERGENCIAL executada! Contrato bloqueado, ativos pausados e ${res.cancelled_scans} varredura(s) cancelada(s).`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function createAsset(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/pro/assets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...aForm,
          client_id: Number(aForm.client_id),
          contract_id: aForm.contract_id ? Number(aForm.contract_id) : null,
        }),
      });
      toast.success("Ativo autorizado cadastrado.");
      setAForm({ client_id: "", contract_id: "", name: "", asset_type: "webapp", address: "", environment: "staging", allowed_tools: "nmap,nuclei,tls_native" });
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function exportReport() {
    try {
      const res = await fetchJSON<{ content: string; content_type: string; extension: string; id: number }>("/api/pro/reports/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          format: reportFmt,
          client_id: Number(reportClientId) || 0,
        }),
      });
      const blob = new Blob([res.content], { type: res.content_type });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `olho-de-zeus-relatorio-${res.id}.${res.extension}`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Relatório #${res.id} exportado em ${reportFmt.toUpperCase()}. (Para PDF, abra o HTML e clique em Salvar/Imprimir PDF.)`);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function updateRetest(id: number, status: string) {
    try {
      await fetchJSON(`/api/pro/retests/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status,
          comparison_summary: status === "verified_fixed" ? "Correção validada em reteste controlado." : "Vulnerabilidade ainda reproduzível no reteste.",
        }),
      });
      toast.success("Status do reteste atualizado.");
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
            <Building2 className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Clientes, Contratos, Ativos &amp; Relatórios Profissionais
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Governança multi-tenant com contratos formais, botão de parada emergencial, portal isolado por cliente e exportação em HTML/PDF, JSON, CSV e SARIF.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
          <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} /> Atualizar
        </Button>
      </div>

      {portalLink && (
        <div className="rounded-xl border border-primary/40 bg-primary/10 p-3.5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-primary">
            <Link2 className="size-4" /> Link de Acesso Isolado ao Portal do Cliente (copie agora):
          </div>
          <code className="mt-1 block break-all rounded bg-background/80 p-2 font-mono text-[11px] text-foreground">{portalLink}</code>
        </div>
      )}

      <Tabs defaultValue="clients" className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1 bg-muted/50 p-1">
          <TabsTrigger value="clients" className="gap-1.5 text-xs"><Building2 className="size-3.5" />Clientes ({clients.length})</TabsTrigger>
          <TabsTrigger value="contracts" className="gap-1.5 text-xs"><FileSignature className="size-3.5" />Contratos &amp; Parada Emergencial</TabsTrigger>
          <TabsTrigger value="assets" className="gap-1.5 text-xs"><Server className="size-3.5" />Ativos Autorizados ({assets.length})</TabsTrigger>
          <TabsTrigger value="reports" className="gap-1.5 text-xs"><Download className="size-3.5" />Relatórios &amp; Retestes</TabsTrigger>
        </TabsList>

        <TabsContent value="clients" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Cadastrar Novo Cliente</CardTitle>
              <CardDescription className="text-xs">Cada cliente possui dados, chat IA e portal completamente isolados.</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={createClient} className="space-y-2.5">
                <div className="space-y-1"><Label className="text-xs">Nome Fantasia *</Label><Input required value={cForm.name} onChange={(e) => setCForm({ ...cForm, name: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">Razão Social</Label><Input value={cForm.legal_name} onChange={(e) => setCForm({ ...cForm, legal_name: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">Responsável</Label><Input value={cForm.contact_name} onChange={(e) => setCForm({ ...cForm, contact_name: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">E-mail de Contato</Label><Input type="email" value={cForm.contact_email} onChange={(e) => setCForm({ ...cForm, contact_email: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">Retenção LGPD (dias)</Label><Input type="number" min={7} max={3650} value={cForm.retention_days} onChange={(e) => setCForm({ ...cForm, retention_days: Number(e.target.value) })} className="text-xs" /></div>
                <Button type="submit" className="w-full text-xs">Salvar Cliente</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader><CardTitle className="text-sm">Empresas Cadastradas</CardTitle></CardHeader>
            <CardContent className="space-y-2.5">
              {clients.length === 0 && <p className="text-xs text-muted-foreground">Nenhum cliente cadastrado ainda.</p>}
              {clients.map((c) => (
                <div key={c.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                  <div>
                    <div className="font-semibold text-foreground">{c.name} <span className="font-mono text-[10px] text-muted-foreground">#{c.id}</span></div>
                    <div className="text-[11px] text-muted-foreground">
                      {c.contact_name || "Sem contato"} · Ativos: {c.assets_count} · Contratos ativos: {c.active_contracts} · Vulns abertas: {c.open_vulns} · LGPD: {c.retention_days}d
                    </div>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => void issuePortalToken(c.id)} className="h-7 gap-1.5 text-xs">
                    <KeyRound className="size-3.5 text-primary" /> Gerar Link Portal
                  </Button>
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="contracts" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader><CardTitle className="text-sm">Novo Contrato / Autorização Formal</CardTitle></CardHeader>
            <CardContent>
              <form onSubmit={createContract} className="space-y-2.5">
                <div className="space-y-1">
                  <Label className="text-xs">Cliente *</Label>
                  <Select value={ctForm.client_id} onValueChange={(v) => setCtForm({ ...ctForm, client_id: v })}>
                    <SelectTrigger className="text-xs"><SelectValue placeholder="Selecione..." /></SelectTrigger>
                    <SelectContent>{clients.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div className="space-y-1"><Label className="text-xs">Título do Contrato *</Label><Input required value={ctForm.title} onChange={(e) => setCtForm({ ...ctForm, title: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">Nº Documento / Termo</Label><Input value={ctForm.contract_ref} onChange={(e) => setCtForm({ ...ctForm, contract_ref: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">Responsável Autorizador *</Label><Input required value={ctForm.responsible_name} onChange={(e) => setCtForm({ ...ctForm, responsible_name: e.target.value })} className="text-xs" /></div>
                <div className="space-y-1"><Label className="text-xs">Contato de Emergência</Label><Input value={ctForm.emergency_contact} onChange={(e) => setCtForm({ ...ctForm, emergency_contact: e.target.value })} className="text-xs" /></div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="space-y-1"><Label className="text-xs">Validade (dias)</Label><Input type="number" min={1} max={365} value={ctForm.expires_days} onChange={(e) => setCtForm({ ...ctForm, expires_days: Number(e.target.value) })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Limite req/min</Label><Input type="number" min={1} max={600} value={ctForm.max_requests_per_min} onChange={(e) => setCtForm({ ...ctForm, max_requests_per_min: Number(e.target.value) })} className="text-xs" /></div>
                </div>
                <Button type="submit" className="w-full text-xs">Registrar Autorização Formal</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader><CardTitle className="text-sm">Contratos &amp; Botão de Interrupção Emergencial</CardTitle></CardHeader>
            <CardContent className="space-y-2.5">
              {contracts.length === 0 && <p className="text-xs text-muted-foreground">Nenhum contrato cadastrado ainda.</p>}
              {contracts.map((ct) => (
                <div key={ct.id} className="space-y-2 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-foreground">{ct.title}</span>
                      <span className="ml-2 text-muted-foreground">({ct.client_name})</span>
                    </div>
                    <Badge variant="outline" className="font-mono text-[10px]">{ct.status}</Badge>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    Ref: {ct.contract_ref || "N/A"} · Resp.: {ct.responsible_name} · Limite: {ct.max_requests_per_min} req/min · Janela: {ct.execution_window}
                  </div>
                  {ct.status === "active" && (
                    <Button size="sm" variant="destructive" onClick={() => void emergencyStop(ct.id)} className="h-7 gap-1.5 text-xs">
                      <AlertOctagon className="size-3.5" /> PARADA EMERGENCIAL
                    </Button>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="assets" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader><CardTitle className="text-sm">Cadastrar Ativo Autorizado</CardTitle></CardHeader>
            <CardContent>
              <form onSubmit={createAsset} className="space-y-2.5">
                <div className="space-y-1">
                  <Label className="text-xs">Cliente *</Label>
                  <Select value={aForm.client_id} onValueChange={(v) => setAForm({ ...aForm, client_id: v })}>
                    <SelectTrigger className="text-xs"><SelectValue placeholder="Selecione..." /></SelectTrigger>
                    <SelectContent>{clients.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div className="space-y-1"><Label className="text-xs">Nome do Ativo *</Label><Input required placeholder="Ex.: API Pagamentos Homologação" value={aForm.name} onChange={(e) => setAForm({ ...aForm, name: e.target.value })} className="text-xs" /></div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="space-y-1">
                    <Label className="text-xs">Tipo</Label>
                    <Select value={aForm.asset_type} onValueChange={(v) => setAForm({ ...aForm, asset_type: v })}>
                      <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="website">Site</SelectItem>
                        <SelectItem value="webapp">Aplicação Web</SelectItem>
                        <SelectItem value="api">API</SelectItem>
                        <SelectItem value="server">Servidor</SelectItem>
                        <SelectItem value="repository">Repositório</SelectItem>
                        <SelectItem value="container">Container</SelectItem>
                        <SelectItem value="cloud">Nuvem</SelectItem>
                        <SelectItem value="staging">Homologação</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">Ambiente</Label>
                    <Select value={aForm.environment} onValueChange={(v) => setAForm({ ...aForm, environment: v })}>
                      <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="development">Desenvolvimento</SelectItem>
                        <SelectItem value="lab">Laboratório</SelectItem>
                        <SelectItem value="staging">Homologação</SelectItem>
                        <SelectItem value="production">Produção</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className="space-y-1"><Label className="text-xs">Endereço / URL / IP *</Label><Input required placeholder="http://127.0.0.1:3000" value={aForm.address} onChange={(e) => setAForm({ ...aForm, address: e.target.value })} className="font-mono text-xs" /></div>
                <Button type="submit" className="w-full text-xs">Cadastrar Ativo</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader><CardTitle className="text-sm">Inventário de Ativos ({assets.length})</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              {assets.length === 0 && <p className="text-xs text-muted-foreground">Nenhum ativo cadastrado.</p>}
              {assets.map((a) => (
                <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                  <div>
                    <div className="font-semibold text-foreground">{a.name} <span className="text-muted-foreground">({a.client_name})</span></div>
                    <div className="font-mono text-[11px] text-primary">{a.address}</div>
                    <div className="text-[11px] text-muted-foreground">{a.asset_type} · {a.environment} · limite {a.rate_limit_rpm} rpm</div>
                  </div>
                  <Badge variant="outline" className="font-mono text-[10px]">{a.status}</Badge>
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="reports" className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Exportação Multi-Formato (HTML/PDF, JSON, CSV, SARIF)</CardTitle>
              <CardDescription className="text-xs">
                Inclui identidade visual Olho de Zeus, evidências sanitizadas, ferramentas verificadas e aviso formal de limitações.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1">
                <Label className="text-xs">Filtrar por Cliente (opcional)</Label>
                <Select value={reportClientId} onValueChange={setReportClientId}>
                  <SelectTrigger className="text-xs"><SelectValue placeholder="Todos os registros" /></SelectTrigger>
                  <SelectContent>
                    {clients.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.name}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Formato</Label>
                <Select value={reportFmt} onValueChange={setReportFmt}>
                  <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="html">HTML / PDF Profissional (pronto para impressão PDF)</SelectItem>
                    <SelectItem value="sarif">SARIF 2.1.0 (CI/CD e DevSecOps)</SelectItem>
                    <SelectItem value="json">JSON Estruturado</SelectItem>
                    <SelectItem value="csv">CSV (Planilha)</SelectItem>
                    <SelectItem value="markdown">Markdown (.md)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <Button onClick={() => void exportReport()} className="w-full gap-1.5 text-xs">
                <Download className="size-3.5" /> Gerar &amp; Baixar Relatório
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Fila de Retestes ({retests.length})</CardTitle>
              <CardDescription className="text-xs">Valide correções solicitadas por operadores ou pelo Portal do Cliente.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {retests.length === 0 && <p className="text-xs text-muted-foreground">Nenhuma solicitação de reteste pendente.</p>}
              {retests.map((rt) => (
                <div key={rt.id} className="space-y-1.5 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-foreground">#{rt.id} · Vuln #{rt.vulnerability_id}: {rt.vuln_title}</span>
                    <Badge variant="outline" className="font-mono text-[10px]">{rt.status}</Badge>
                  </div>
                  <div className="text-[11px] text-muted-foreground">Solicitado por: {rt.requested_by} {rt.notes ? `· ${rt.notes}` : ""}</div>
                  {rt.status === "pending" && (
                    <div className="flex gap-2 pt-1">
                      <Button size="sm" onClick={() => void updateRetest(rt.id, "verified_fixed")} className="h-7 gap-1 text-xs">
                        <RotateCcw className="size-3" /> Confirmar Corrigida
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => void updateRetest(rt.id, "still_vulnerable")} className="h-7 text-xs">
                        Ainda Vulnerável
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
