"use client";

import * as React from "react";

import {
  AlertTriangle,
  FileSearch,
  Loader2,
  Radio,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Upload,
  Wifi,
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

interface WifiDashboard {
  wireless_hardware: boolean;
  interfaces: { name: string; is_wireless: boolean; oper_state: string; driver_notes: string }[];
  kismet_url: string;
  hardware_note: string;
  baselines: { id: number; ssid: string; expected_bssid: string; expected_encryption: string; expected_channel: number; location_label: string }[];
  observations: { id: number; source_tool: string; ssid: string; bssid: string; channel: number; encryption: string; signal_dbm: number; classification: string; is_lab_data: boolean; observed_at: string }[];
  alerts: { id: number; alert_type: string; severity: string; ssid: string; bssid: string; source_tool: string; description: string; recommendation: string; is_lab_data: boolean; status: string; created_at: string }[];
}
interface ForensicsArtifact {
  id: number;
  source_tool: string;
  filename: string;
  size_bytes: number;
  sha256: string;
  events_parsed: number;
  anomalies_found: number;
  summary: { format_detected?: string; top_signatures?: string[] };
  ai_correlation: string;
  created_at: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

export default function WifiForensicsPage() {
  const [activeTab, setActiveTab] = React.useState("wifi");
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    const t = new URLSearchParams(window.location.search).get("tab");
    if (t) setActiveTab(t);
  }, []);
  const [wifi, setWifi] = React.useState<WifiDashboard | null>(null);
  const [artifacts, setArtifacts] = React.useState<ForensicsArtifact[]>([]);

  const [baseForm, setBaseForm] = React.useState({ ssid: "", expected_bssid: "", expected_encryption: "WPA2/WPA3", expected_channel: 36, location_label: "" });
  const [obsForm, setObsForm] = React.useState({ ssid: "", bssid: "", channel: 6, encryption: "OPEN", signal_dbm: -42, is_lab_data: true });
  const [syncingKismet, setSyncingKismet] = React.useState(false);
  const [wifiAI, setWifiAI] = React.useState("");
  const [wifiAIBusy, setWifiAIBusy] = React.useState(false);

  const [forensicsTool, setForensicsTool] = React.useState("suricata_eve");
  const [uploading, setUploading] = React.useState(false);
  const [correlatingId, setCorrelatingId] = React.useState<number | null>(null);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [w, f] = await Promise.all([
        fetchJSON<WifiDashboard>("/api/ext/wifi/dashboard"),
        fetchJSON<{ artifacts: ForensicsArtifact[] }>("/api/ext/forensics/artifacts"),
      ]);
      setWifi(w);
      setArtifacts(f.artifacts ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function createBaseline(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/api/ext/wifi/baselines", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(baseForm),
      });
      toast.success("Rede Wi-Fi autorizada adicionada ao baseline defensivo.");
      setBaseForm({ ssid: "", expected_bssid: "", expected_encryption: "WPA2/WPA3", expected_channel: 36, location_label: "" });
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function recordObservation(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await fetchJSON<{ classification: string; alerts_created: number }>("/api/ext/wifi/observations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...obsForm, source_tool: obsForm.is_lab_data ? "lab_controlled" : "kismet" }),
      });
      toast.success(`Observação classificada como "${res.classification}" (${res.alerts_created} alerta(s) defensivo(s) gerado(s)).`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function syncKismet() {
    setSyncingKismet(true);
    try {
      const res = await fetchJSON<{ synced_aps: number; alerts_created: number }>("/api/ext/wifi/sync-kismet", { method: "POST" });
      toast.success(`Kismet sincronizado: ${res.synced_aps} APs coletados, ${res.alerts_created} alertas gerados.`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSyncingKismet(false);
    }
  }

  async function analyzeWifiAI() {
    setWifiAIBusy(true);
    try {
      const res = await fetchJSON<{ analysis: string }>("/api/ext/wifi/analyze-ai", { method: "POST" });
      setWifiAI(res.analysis);
      toast.success("Correlação defensiva Wi-Fi concluída pela IA.");
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setWifiAIBusy(false);
    }
  }

  async function handleForensicsUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append("source_tool", forensicsTool);
      fd.append("file", file);
      const r = await apiFetch("/api/ext/forensics/ingest", { method: "POST", body: fd });
      const data = (await r.json()) as { error?: string; summary?: { events_parsed: number; anomalies_found: number } };
      if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
      toast.success(`Artefato forense analisado: ${data.summary?.events_parsed ?? 0} eventos, ${data.summary?.anomalies_found ?? 0} anomalia(s).`);
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setUploading(false);
      e.target.value = "";
    }
  }

  async function correlateForensicsAI(id: number) {
    setCorrelatingId(id);
    try {
      await fetchJSON(`/api/ext/forensics/${id}/analyze-ai`, { method: "POST" });
      toast.success("Correlação forense gerada pela IA real.");
      await loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setCorrelatingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Wifi className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold text-foreground">
              Segurança Wi-Fi (Kismet) &amp; Forense Digital (Wireshark / Zeek / Suricata)
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Monitoramento defensivo wireless, detecção de SSID duplicado / Evil Twin e downgrade de criptografia, além de análise forense real de PCAP, Suricata eve.json e logs Zeek.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => void syncKismet()} disabled={syncingKismet} className="gap-1.5 text-xs">
            {syncingKismet ? <Loader2 className="size-3.5 animate-spin" /> : <Radio className="size-3.5 text-primary" />}
            Sincronizar Kismet
          </Button>
          <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
            <RefreshCw className={loading ? "size-3.5 animate-spin" : "size-3.5"} /> Atualizar
          </Button>
        </div>
      </div>

      {wifi?.hardware_note && (
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-200">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div>
            <strong>Diagnóstico Real de Hardware:</strong> {wifi.hardware_note}
          </div>
        </div>
      )}

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1 bg-muted/50 p-1">
          <TabsTrigger value="wifi" className="gap-1.5 text-xs"><Wifi className="size-3.5" />Redes Autorizadas &amp; Lab Evil Twin</TabsTrigger>
          <TabsTrigger value="alerts" className="gap-1.5 text-xs"><ShieldAlert className="size-3.5" />Alertas Wi-Fi ({wifi?.alerts.length ?? 0})</TabsTrigger>
          <TabsTrigger value="forensics" className="gap-1.5 text-xs"><FileSearch className="size-3.5" />Forense Digital (PCAP / Suricata / Zeek)</TabsTrigger>
        </TabsList>

        <TabsContent value="wifi" className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">1. Cadastrar Rede Wi-Fi Autorizada (Baseline)</CardTitle>
              <CardDescription className="text-xs">Define o SSID, BSSID legítimo, criptografia e canal esperados para detecção de redes falsas.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form onSubmit={createBaseline} className="space-y-2.5">
                <div className="grid grid-cols-2 gap-2">
                  <div className="space-y-1"><Label className="text-xs">SSID Autorizado *</Label><Input required placeholder="Corp-WiFi" value={baseForm.ssid} onChange={(e) => setBaseForm({ ...baseForm, ssid: e.target.value })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">BSSID Esperado (MAC)</Label><Input placeholder="AA:BB:CC:DD:EE:01" value={baseForm.expected_bssid} onChange={(e) => setBaseForm({ ...baseForm, expected_bssid: e.target.value })} className="font-mono text-xs" /></div>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  <div className="space-y-1"><Label className="text-xs">Criptografia</Label><Input value={baseForm.expected_encryption} onChange={(e) => setBaseForm({ ...baseForm, expected_encryption: e.target.value })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Canal</Label><Input type="number" value={baseForm.expected_channel} onChange={(e) => setBaseForm({ ...baseForm, expected_channel: Number(e.target.value) })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Local</Label><Input placeholder="Escritório" value={baseForm.location_label} onChange={(e) => setBaseForm({ ...baseForm, location_label: e.target.value })} className="text-xs" /></div>
                </div>
                <Button type="submit" className="w-full text-xs">Salvar Baseline Autorizado</Button>
              </form>

              <div className="space-y-2 border-t border-border/60 pt-3">
                <div className="font-mono text-[11px] font-semibold text-primary">Baselines Monitorados ({wifi?.baselines.length ?? 0})</div>
                {(wifi?.baselines ?? []).map((b) => (
                  <div key={b.id} className="rounded-lg border border-primary/20 bg-background/60 p-2.5 text-xs">
                    <div className="font-semibold text-foreground">{b.ssid} <span className="font-mono text-[10px] text-primary">{b.expected_bssid || "qualquer BSSID"}</span></div>
                    <div className="text-[11px] text-muted-foreground">{b.expected_encryption} · Canal {b.expected_channel || "auto"} · {b.location_label || "sem local"}</div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">2. Validação em Laboratório Controlado (Detecção Evil Twin)</CardTitle>
              <CardDescription className="text-xs">
                Teste o motor defensivo de detecção de SSID duplicado e downgrade usando dados fictícios de laboratório (sem interceptar credenciais ou criar AP falso).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form onSubmit={recordObservation} className="space-y-2.5">
                <div className="grid grid-cols-2 gap-2">
                  <div className="space-y-1"><Label className="text-xs">SSID Observado *</Label><Input required placeholder="Corp-WiFi" value={obsForm.ssid} onChange={(e) => setObsForm({ ...obsForm, ssid: e.target.value })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">BSSID Observado *</Label><Input required placeholder="DE:AD:BE:EF:00:99" value={obsForm.bssid} onChange={(e) => setObsForm({ ...obsForm, bssid: e.target.value })} className="font-mono text-xs" /></div>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  <div className="space-y-1"><Label className="text-xs">Criptografia</Label><Input value={obsForm.encryption} onChange={(e) => setObsForm({ ...obsForm, encryption: e.target.value })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Canal</Label><Input type="number" value={obsForm.channel} onChange={(e) => setObsForm({ ...obsForm, channel: Number(e.target.value) })} className="text-xs" /></div>
                  <div className="space-y-1"><Label className="text-xs">Sinal (dBm)</Label><Input type="number" value={obsForm.signal_dbm} onChange={(e) => setObsForm({ ...obsForm, signal_dbm: Number(e.target.value) })} className="text-xs" /></div>
                </div>
                <div className="flex items-center gap-2">
                  <Checkbox id="wifi-lab-flag" checked={obsForm.is_lab_data} onCheckedChange={(v) => setObsForm({ ...obsForm, is_lab_data: v === true })} />
                  <Label htmlFor="wifi-lab-flag" className="text-xs">Marcar explicitamente como dado de Laboratório Controlado [LAB]</Label>
                </div>
                <Button type="submit" variant="outline" className="w-full text-xs">Avaliar Observação contra Baseline</Button>
              </form>

              <div className="space-y-1.5 border-t border-border/60 pt-3 max-h-56 overflow-y-auto">
                <div className="font-mono text-[11px] font-semibold text-primary">Últimas Observações ({wifi?.observations.length ?? 0})</div>
                {(wifi?.observations ?? []).map((o) => (
                  <div key={o.id} className="flex items-center justify-between gap-2 rounded-lg border border-border/60 bg-background/60 px-2.5 py-1.5 text-[11px]">
                    <span className="font-mono">{o.ssid} ({o.bssid}) · {o.encryption} · {o.signal_dbm} dBm</span>
                    <Badge variant="outline" className="font-mono text-[10px]">{o.is_lab_data ? "[LAB] " : ""}{o.classification}</Badge>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="alerts" className="space-y-4">
          <div className="flex justify-end">
            <Button size="sm" onClick={() => void analyzeWifiAI()} disabled={wifiAIBusy} className="gap-1.5 text-xs">
              {wifiAIBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5" />}
              Correlacionar Alertas Wi-Fi com IA
            </Button>
          </div>
          {wifiAI && (
            <Card className="border-primary/35">
              <CardHeader className="pb-2"><CardTitle className="text-sm text-primary">Correlação Defensiva IA</CardTitle></CardHeader>
              <CardContent><pre className="whitespace-pre-wrap font-sans text-xs leading-relaxed">{wifiAI}</pre></CardContent>
            </Card>
          )}
          <div className="space-y-2.5">
            {(wifi?.alerts ?? []).length === 0 && <p className="text-xs text-muted-foreground">Nenhum alerta wireless registrado até o momento.</p>}
            {(wifi?.alerts ?? []).map((al) => (
              <Card key={al.id}>
                <CardContent className="space-y-1.5 p-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-foreground">
                      {al.is_lab_data ? "[LAB] " : ""}[{al.severity.toUpperCase()}] {al.alert_type} · {al.ssid} ({al.bssid})
                    </span>
                    <Badge variant="outline" className="font-mono text-[10px]">{al.status}</Badge>
                  </div>
                  <p className="text-muted-foreground">{al.description}</p>
                  <p><strong className="text-primary">Proteção recomendada:</strong> {al.recommendation}</p>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="forensics" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Ingestão Forense Digital &amp; Cadeia de Custódia SHA-256</CardTitle>
              <CardDescription className="text-xs">
                Envie capturas reais do Wireshark (`.pcap`/`.pcapng`), alertas do Suricata (`eve.json`) ou logs do Zeek (`conn.log`, `dns.log`, `notice.log`) para análise determinística e correlação IA.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap items-end gap-3">
              <div className="w-64 space-y-1">
                <Label className="text-xs">Fonte / Formato do Artefato</Label>
                <Select value={forensicsTool} onValueChange={setForensicsTool}>
                  <SelectTrigger className="text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="suricata_eve">Suricata IDS (`eve.json`)</SelectItem>
                    <SelectItem value="zeek_log">Zeek NSM (`conn.log` / `notice.log`)</SelectItem>
                    <SelectItem value="wireshark_pcap">Wireshark Capture (`.pcap` / `.pcapng`)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-primary/40 bg-primary/10 px-4 py-2 text-xs font-medium text-primary hover:bg-primary/20">
                {uploading ? <Loader2 className="size-4 animate-spin" /> : <Upload className="size-4" />}
                <span>{uploading ? "Processando..." : "Enviar Artefato Forense"}</span>
                <input type="file" onChange={handleForensicsUpload} className="hidden" disabled={uploading} />
              </label>
            </CardContent>
          </Card>

          <div className="space-y-3">
            {artifacts.length === 0 && <p className="text-xs text-muted-foreground">Nenhum artefato forense analisado ainda.</p>}
            {artifacts.map((art) => (
              <Card key={art.id}>
                <CardContent className="space-y-2 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-mono font-semibold text-foreground">#{art.id} · {art.filename}</span>
                      <span className="ml-2 text-muted-foreground">({art.source_tool} · {art.events_parsed} eventos · {art.anomalies_found} anomalias)</span>
                    </div>
                    <Button size="sm" variant="outline" disabled={correlatingId === art.id} onClick={() => void correlateForensicsAI(art.id)} className="h-7 gap-1 text-xs">
                      {correlatingId === art.id ? <Loader2 className="size-3 animate-spin" /> : <Sparkles className="size-3 text-primary" />}
                      Correlacionar com IA
                    </Button>
                  </div>
                  <div className="font-mono text-[10px] text-primary">SHA-256 Custódia: {art.sha256}</div>
                  {art.summary?.top_signatures && art.summary.top_signatures.length > 0 && (
                    <div className="rounded-lg border border-border/60 bg-background/60 p-2 font-mono text-[11px]">
                      {art.summary.top_signatures.map((sig, i) => <div key={i}>• {sig}</div>)}
                    </div>
                  )}
                  {art.ai_correlation && (
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-lg border border-primary/25 bg-card p-3 font-sans text-[11px] leading-relaxed">
                      {art.ai_correlation}
                    </pre>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
