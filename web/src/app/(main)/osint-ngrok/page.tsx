"use client";

import * as React from "react";

import {
  CheckCircle2,
  Download,
  ExternalLink,
  Globe,
  KeyRound,
  Link2,
  Loader2,
  PowerOff,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiFetch } from "@/lib/api-fetch";

interface OSINTProfile {
  platform: string;
  url: string;
  status: string;
  tool: string;
}
interface OSINTSearch {
  id: number;
  tool_used: string;
  username: string;
  purpose: string;
  status: string;
  found_count: number;
  results: OSINTProfile[];
  ai_analysis: string;
  error_message: string;
  created_at: string;
}
interface NgrokState {
  config: {
    configured: boolean;
    token_hint: string;
    default_region: string;
    default_ttl_minutes: number;
    last_status: string;
    last_error: string;
    active_live_tunnels: number;
  };
  apps: { id: number; name: string; description: string; local_url: string; access_policy: string; enabled: boolean }[];
  tunnels: {
    id: number;
    app_name: string;
    local_url: string;
    public_url: string;
    status: string;
    expires_at: string;
    error_message: string;
    created_at: string;
  }[];
}
interface OAuthProvider {
  provider: string;
  display_name: string;
  client_id: string;
  secret_hint: string;
  configured: boolean;
  redirect_uri: string;
  scopes: string;
  enabled: boolean;
  official_auth_url: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function OsintNgrokPage() {
  const [loading, setLoading] = React.useState(true);
  const [searches, setSearches] = React.useState<OSINTSearch[]>([]);
  const [ngrok, setNgrok] = React.useState<NgrokState | null>(null);
  const [providers, setProviders] = React.useState<OAuthProvider[]>([]);

  const [osintForm, setOsintForm] = React.useState({ tool: "sherlock", username: "", purpose: "" });
  const [osintBusy, setOsintBusy] = React.useState(false);
  const [analyzingId, setAnalyzingId] = React.useState<number | null>(null);

  const [ngrokCfg, setNgrokCfg] = React.useState({ authtoken: "", default_ttl_minutes: 60 });
  const [ngrokVerifying, setNgrokVerifying] = React.useState(false);
  const [appForm, setAppForm] = React.useState({ name: "", description: "", local_url: "http://127.0.0.1:8787", access_policy: "admin_only" });
  const [startingAppId, setStartingAppId] = React.useState<number | null>(null);

  const [oauthEdit, setOauthEdit] = React.useState<Record<string, { client_id: string; client_secret: string; redirect_uri: string; enabled: boolean }>>({});

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [o, n, oa] = await Promise.all([
        fetchJSON<{ searches: OSINTSearch[] }>("/api/ext/osint/history"),
        fetchJSON<NgrokState>("/api/ext/ngrok/state"),
        fetchJSON<{ providers: OAuthProvider[] }>("/api/ext/oauth/providers"),
      ]);
      setSearches(o.searches ?? []);
      setNgrok(n);
      setProviders(oa.providers ?? []);
      const map: Record<string, { client_id: string; client_secret: string; redirect_uri: string; enabled: boolean }> = {};
      for (const p of oa.providers ?? []) {
        map[p.provider] = {
          client_id: p.client_id || "",
          client_secret: "",
          redirect_uri: p.redirect_uri || `${window.location.origin}/api/ext/oauth/callback/${p.provider}`,
          enabled: p.enabled,
        };
      }
      setOauthEdit(map);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function runOsint(e: React.FormEvent) {
    e.preventDefault();
    setOsintBusy(true);
    try {
      const res = await fetchJSON<{ found_count: number }>("/api/ext/osint/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(osintForm),
      });
      toast.success(`Pesquisa OSINT concluída: ${res.found_count} perfil(is) público(s) encontrado(s).`);
      setOsintForm((p) => ({ ...p, username: "" }));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setOsintBusy(false);
    }
  }

  async function analyzeOsint(id: number) {
    setAnalyzingId(id);
    try {
      await fetchJSON(`/api/ext/osint/${id}/analyze`, { method: "POST" });
      toast.success("Análise IA de exposição e falsos positivos concluída.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setAnalyzingId(null);
    }
  }

  function exportOsintJSON(s: OSINTSearch) {
    const blob = new Blob([JSON.stringify(s, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `olho-de-zeus-osint-${s.username}-${s.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function saveNgrokCfg(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/ext/ngrok/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(ngrokCfg),
      });
      toast.success("Authtoken ngrok salvo com segurança no backend (não exposto ao frontend).");
      setNgrokCfg((p) => ({ ...p, authtoken: "" }));
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function verifyNgrok() {
    setNgrokVerifying(true);
    try {
      await fetchJSON("/api/ext/ngrok/verify", { method: "POST" });
      toast.success("Conexão oficial ngrok verificada com sucesso!");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setNgrokVerifying(false);
    }
  }

  async function createApp(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/ext/ngrok/apps", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(appForm),
      });
      toast.success("Aplicação local aprovada pelo administrador.");
      setAppForm({ name: "", description: "", local_url: "http://127.0.0.1:8787", access_policy: "admin_only" });
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function startTunnel(appId: number) {
    setStartingAppId(appId);
    try {
      const res = await fetchJSON<{ public_url: string }>("/api/ext/ngrok/tunnels/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ app_id: appId, ttl_minutes: ngrok?.config.default_ttl_minutes || 60 }),
      });
      toast.success(`Túnel HTTPS oficial online: ${res.public_url}`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setStartingAppId(null);
    }
  }

  async function stopTunnel(id: number) {
    try {
      await fetchJSON(`/api/ext/ngrok/tunnels/${id}/stop`, { method: "POST" });
      toast.success("Túnel encerrado.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function deleteApp(id: number) {
    try {
      await fetchJSON(`/api/ext/ngrok/apps/${id}`, { method: "DELETE" });
      toast.success("Aplicação removida.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function saveOAuth(provider: string) {
    const form = oauthEdit[provider];
    if (!form) return;
    try {
      await fetchJSON(`/api/ext/oauth/providers/${provider}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });
      toast.success(`Integração OAuth oficial (${provider}) salva.`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function startOAuthConsent(provider: string) {
    try {
      const res = await fetchJSON<{ authorize_url: string }>(`/api/ext/oauth/providers/${provider}/authorize-url`, {
        method: "POST",
      });
      window.open(res.authorize_url, "_blank", "noopener,noreferrer");
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Globe className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Central OSINT, Gerenciador ngrok Oficial &amp; OAuth
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Sherlock &amp; Maigret para exposição digital autorizada de marcas, SDK oficial ngrok-go para aplicações locais pré-aprovadas e OAuth 2.0 oficial com consentimento.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
          <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} /> Atualizar
        </Button>
      </div>

      <Tabs defaultValue="osint" className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1 bg-muted/50 p-1">
          <TabsTrigger value="osint" className="gap-1.5 text-xs"><Search className="size-3.5" />Central OSINT ({searches.length})</TabsTrigger>
          <TabsTrigger value="ngrok" className="gap-1.5 text-xs"><Link2 className="size-3.5" />Gerenciador ngrok Oficial</TabsTrigger>
          <TabsTrigger value="oauth" className="gap-1.5 text-xs"><KeyRound className="size-3.5" />Autenticação OAuth Oficial</TabsTrigger>
        </TabsList>

        {/* 1. CENTRAL OSINT */}
        <TabsContent value="osint" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Pesquisa Autorizada de Exposição Digital</CardTitle>
              <CardDescription className="text-xs">
                Executa Sherlock ou Maigret oficial para localizar perfis públicos de empresas e marcas.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={runOsint} className="space-y-3">
                <div className="space-y-1">
                  <Label className="text-xs">Ferramenta Oficial</Label>
                  <Select value={osintForm.tool} onValueChange={(v) => setOsintForm({ ...osintForm, tool: v })}>
                    <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="sherlock">Sherlock (github.com/sherlock-project/sherlock)</SelectItem>
                      <SelectItem value="maigret">Maigret (github.com/soxoj/maigret)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Username / Marca *</Label>
                  <Input
                    required
                    placeholder="ex.: minha_empresa_oficial"
                    value={osintForm.username}
                    onChange={(e) => setOsintForm({ ...osintForm, username: e.target.value })}
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Finalidade Autorizada *</Label>
                  <Input
                    required
                    placeholder="Ex.: Auditoria de exposição de marca / contas oficiais"
                    value={osintForm.purpose}
                    onChange={(e) => setOsintForm({ ...osintForm, purpose: e.target.value })}
                    className="text-xs"
                  />
                </div>
                <Button type="submit" disabled={osintBusy} className="w-full gap-1.5 text-xs">
                  {osintBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Search className="size-3.5" />}
                  {osintBusy ? "Pesquisando perfis reais..." : "Iniciar Pesquisa OSINT"}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-sm">Histórico de Pesquisas &amp; Perfis Encontrados</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 max-h-[620px] overflow-y-auto">
              {searches.length === 0 && <p className="text-xs text-muted-foreground">Nenhuma pesquisa OSINT registrada ainda.</p>}
              {searches.map((s) => (
                <div key={s.id} className="space-y-2 rounded-xl border border-primary/20 bg-background/60 p-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-mono font-semibold text-primary">@{s.username}</span>
                      <span className="ml-2 text-muted-foreground">via {s.tool_used} · {s.found_count} encontrados</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Badge variant="outline" className="font-mono text-[10px]">{s.status}</Badge>
                      <Button size="sm" variant="outline" onClick={() => exportOsintJSON(s)} className="h-7 gap-1 text-xs">
                        <Download className="size-3" /> JSON
                      </Button>
                      <Button size="sm" variant="outline" disabled={analyzingId === s.id} onClick={() => void analyzeOsint(s.id)} className="h-7 gap-1 text-xs">
                        {analyzingId === s.id ? <Loader2 className="size-3 animate-spin" /> : <Sparkles className="size-3 text-primary" />}
                        Analisar IA
                      </Button>
                    </div>
                  </div>
                  <div className="text-[11px] text-muted-foreground">Finalidade: {s.purpose}</div>
                  {s.error_message && <p className="text-destructive text-[11px]">{s.error_message}</p>}
                  {s.results?.length > 0 && (
                    <div className="grid max-h-40 gap-1 overflow-y-auto sm:grid-cols-2">
                      {s.results.map((p, idx) => (
                        <a key={idx} href={p.url} target="_blank" rel="noopener noreferrer" className="flex items-center justify-between rounded border border-border/60 bg-card/70 px-2 py-1 text-[11px] hover:border-primary/50">
                          <span className="truncate font-medium text-foreground">{p.platform}</span>
                          <ExternalLink className="size-3 shrink-0 text-primary" />
                        </a>
                      ))}
                    </div>
                  )}
                  {s.ai_analysis && (
                    <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-lg border border-primary/25 bg-card p-2.5 font-sans text-[11px] leading-relaxed">
                      {s.ai_analysis}
                    </pre>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 2. GERENCIADOR NGROK OFICIAL */}
        <TabsContent value="ngrok" className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Configuração Segura — SDK Oficial ngrok-go</CardTitle>
                <CardDescription className="text-xs">
                  Status: <strong className="text-primary">{ngrok?.config.last_status ?? "unconfigured"}</strong>
                  {ngrok?.config.token_hint ? ` · Token: ${ngrok.config.token_hint}` : ""}
                  {` · Túneis ativos agora: ${ngrok?.config.active_live_tunnels ?? 0}`}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <form onSubmit={saveNgrokCfg} className="space-y-2.5">
                  <div className="space-y-1">
                    <Label className="text-xs">Authtoken Oficial ngrok (nunca exposto no frontend)</Label>
                    <Input type="password" value={ngrokCfg.authtoken} onChange={(e) => setNgrokCfg({ ...ngrokCfg, authtoken: e.target.value })} placeholder="Cole seu ngrok authtoken..." className="font-mono text-xs" />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">Expiração padrão de túneis (minutos)</Label>
                    <Input type="number" min={5} max={1440} value={ngrokCfg.default_ttl_minutes} onChange={(e) => setNgrokCfg({ ...ngrokCfg, default_ttl_minutes: Number(e.target.value) })} className="text-xs" />
                  </div>
                  <div className="flex gap-2">
                    <Button type="submit" className="flex-1 text-xs">Salvar Token</Button>
                    <Button type="button" variant="outline" disabled={ngrokVerifying} onClick={() => void verifyNgrok()} className="gap-1.5 text-xs">
                      {ngrokVerifying ? <Loader2 className="size-3.5 animate-spin" /> : <CheckCircle2 className="size-3.5 text-primary" />}
                      Verificar Conexão
                    </Button>
                  </div>
                </form>
                {ngrok?.config.last_error && <p className="rounded border border-destructive/40 bg-destructive/10 p-2 text-[11px] text-destructive">{ngrok.config.last_error}</p>}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Aprovar Aplicação Local Legítima</CardTitle>
                <CardDescription className="text-xs">
                  Apenas aplicações locais/internas pré-aprovadas pelo administrador podem receber link HTTPS. Páginas de phishing ou captura de credenciais são bloqueadas.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={createApp} className="space-y-2.5">
                  <div className="space-y-1"><Label className="text-xs">Nome da Aplicação *</Label><Input required placeholder="Ex.: Painel Olho de Zeus (Acesso Celular)" value={appForm.name} onChange={(e) => setAppForm({ ...appForm, name: e.target.value })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Endereço Local Autorizado *</Label><Input required placeholder="http://127.0.0.1:8787" value={appForm.local_url} onChange={(e) => setAppForm({ ...appForm, local_url: e.target.value })} className="font-mono text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Descrição</Label><Input value={appForm.description} onChange={(e) => setAppForm({ ...appForm, description: e.target.value })} className="text-xs" /></div>
                  <Button type="submit" className="w-full text-xs">Aprovar Aplicação</Button>
                </form>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader><CardTitle className="text-sm">Aplicações Autorizadas ({ngrok?.apps.length ?? 0})</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {(ngrok?.apps ?? []).length === 0 && <p className="text-xs text-muted-foreground">Nenhuma aplicação aprovada ainda.</p>}
                {(ngrok?.apps ?? []).map((app) => (
                  <div key={app.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                    <div>
                      <div className="font-semibold text-foreground">{app.name}</div>
                      <div className="font-mono text-[11px] text-primary">{app.local_url}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button size="sm" disabled={startingAppId === app.id} onClick={() => void startTunnel(app.id)} className="h-7 gap-1 text-xs">
                        {startingAppId === app.id ? <Loader2 className="size-3 animate-spin" /> : <Link2 className="size-3" />}
                        Publicar HTTPS
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => void deleteApp(app.id)} className="h-7 w-7 p-0 text-destructive">
                        <Trash2 className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle className="text-sm">Links Ativos &amp; Histórico de Conexões</CardTitle></CardHeader>
              <CardContent className="space-y-2 max-h-96 overflow-y-auto">
                {(ngrok?.tunnels ?? []).length === 0 && <p className="text-xs text-muted-foreground">Nenhum túnel aberto ainda.</p>}
                {(ngrok?.tunnels ?? []).map((t) => (
                  <div key={t.id} className="space-y-1 rounded-xl border border-primary/20 bg-background/60 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">{t.app_name}</span>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className="font-mono text-[10px]">{t.status}</Badge>
                        {t.status === "online" && (
                          <Button size="sm" variant="destructive" onClick={() => void stopTunnel(t.id)} className="h-6 gap-1 px-2 text-[11px]">
                            <PowerOff className="size-3" /> Encerrar
                          </Button>
                        )}
                      </div>
                    </div>
                    {t.public_url && (
                      <a href={t.public_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 font-mono text-[11px] text-primary underline">
                        {t.public_url} <ExternalLink className="size-3" />
                      </a>
                    )}
                    {t.error_message && <p className="text-[11px] text-destructive">{t.error_message}</p>}
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 3. OAUTH OFICIAL */}
        <TabsContent value="oauth" className="grid gap-4 md:grid-cols-2">
          {providers.map((p) => {
            const ed = oauthEdit[p.provider] ?? { client_id: p.client_id, client_secret: "", redirect_uri: p.redirect_uri, enabled: p.enabled };
            return (
              <Card key={p.provider}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <CardTitle className="text-sm">{p.display_name}</CardTitle>
                      <CardDescription className="font-mono text-[10px]">{p.official_auth_url}</CardDescription>
                    </div>
                    <Badge variant="outline" className="font-mono text-[10px]">{p.configured && p.enabled ? "ativo" : "não configurado"}</Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-2.5 text-xs">
                  <div className="space-y-1">
                    <Label className="text-xs">Client ID Oficial</Label>
                    <Input value={ed.client_id} onChange={(e) => setOauthEdit({ ...oauthEdit, [p.provider]: { ...ed, client_id: e.target.value } })} className="font-mono text-xs" />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">Client Secret {p.secret_hint ? `(salvo: ${p.secret_hint})` : ""}</Label>
                    <Input type="password" value={ed.client_secret} onChange={(e) => setOauthEdit({ ...oauthEdit, [p.provider]: { ...ed, client_secret: e.target.value } })} placeholder="Deixe vazio para manter atual" className="font-mono text-xs" />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">Redirect URI Oficial</Label>
                    <Input value={ed.redirect_uri} onChange={(e) => setOauthEdit({ ...oauthEdit, [p.provider]: { ...ed, redirect_uri: e.target.value } })} className="font-mono text-[11px]" />
                  </div>
                  <div className="flex items-center gap-2">
                    <Checkbox id={`oauth-${p.provider}`} checked={ed.enabled} onCheckedChange={(v) => setOauthEdit({ ...oauthEdit, [p.provider]: { ...ed, enabled: v === true } })} />
                    <Label htmlFor={`oauth-${p.provider}`} className="text-xs">Habilitar consentimento OAuth oficial</Label>
                  </div>
                  <div className="flex gap-2 pt-1">
                    <Button size="sm" onClick={() => void saveOAuth(p.provider)} className="flex-1 text-xs">Salvar</Button>
                    <Button size="sm" variant="outline" disabled={!p.enabled || !p.client_id} onClick={() => void startOAuthConsent(p.provider)} className="gap-1 text-xs">
                      <ShieldCheck className="size-3.5 text-primary" /> Testar Consentimento
                    </Button>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </TabsContent>
      </Tabs>
    </div>
  );
}
