"use client";

import * as React from "react";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileCode2,
  FileText,
  Globe,
  HardDrive,
  KeyRound,
  Laptop,
  Loader2,
  Monitor,
  Network,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Upload,
  Wifi,
  XCircle,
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
import { cn } from "@/lib/utils";

interface OverviewData {
  total_scans: number;
  active_scans: number;
  total_devices: number;
  authorized_devices: number;
  open_vulns: number;
  critical_vulns: number;
  high_vulns: number;
  tools_available: number;
  tools_unavailable: number;
  active_targets: number;
  total_reports: number;
  wireless_hardware: boolean;
  network_interfaces: number;
  rustdesk_server?: { address: string; online: boolean; detail: string };
}

interface ToolItem {
  id: number;
  tool_key: string;
  name: string;
  category: string;
  repo_url: string;
  license: string;
  integration_mode: string;
  status: string;
  version: string;
  executable_path: string;
  endpoint_url: string;
  dependencies: string;
  hardware_notes: string;
  last_checked_at?: string;
  last_run_at?: string;
  last_error: string;
}

interface AuthTarget {
  id: number;
  label: string;
  target_type: string;
  target_value: string;
  owner: string;
  purpose: string;
  scope_notes: string;
  authorization_ref: string;
  status: string;
  expires_at: string;
  permissions: string[];
}

interface ScanItem {
  id: number;
  module: string;
  profile: string;
  target_value: string;
  status: string;
  summary: string;
  error_message: string;
  created_at: string;
}

interface DeviceItem {
  id: number;
  device_uid: string;
  name: string;
  platform: string;
  os_version: string;
  ip_address: string;
  connection_state: string;
  auth_state: string;
  risk_level: string;
  open_vulnerabilities: number;
  last_audit_at?: string;
}

interface RemoteSessionItem {
  id: number;
  session_code: string;
  provider: string;
  requested_by: string;
  owner_name: string;
  purpose: string;
  rustdesk_id: string;
  status: string;
  created_at: string;
}

interface VulnItem {
  id: number;
  module: string;
  title: string;
  severity: string;
  description: string;
  recommendation: string;
  evidence_ref: string;
  status: string;
  created_at: string;
}

interface EvidenceItem {
  id: number;
  scan_id?: number;
  module: string;
  evidence_type: string;
  title: string;
  sha256: string;
  preview: string;
  created_at: string;
}

interface AuditLogItem {
  id: number;
  actor: string;
  action: string;
  module: string;
  target_value: string;
  outcome: string;
  created_at: string;
}

interface ReportItem {
  id: number;
  title: string;
  format: string;
  content: string;
  created_at: string;
}

interface WifiStatus {
  wireless_hardware_detected: boolean;
  interfaces: { name: string; is_wireless: boolean; oper_state: string; mac_address?: string; driver_notes: string }[];
  kismet_url: string;
  kismet_status: string;
  mode: string;
  hardware_limitation: string;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await apiFetch(path, init);
  const data = (await r.json()) as T & { error?: string };
  if (!r.ok) {
    throw new Error(data.error || `HTTP ${r.status}`);
  }
  return data;
}

function statusBadge(status: string) {
  switch (status) {
    case "available":
    case "completed":
    case "active":
    case "authorized":
    case "approved":
    case "allowed":
      return "border-primary/40 bg-primary/15 text-primary";
    case "running":
    case "queued":
    case "pending_approval":
      return "border-cyan-400/40 bg-cyan-500/15 text-cyan-300";
    case "hardware_required":
    case "service_offline":
    case "discovered":
      return "border-amber-400/40 bg-amber-500/15 text-amber-300";
    default:
      return "border-destructive/40 bg-destructive/15 text-destructive";
  }
}

function severityBadge(sev: string) {
  switch (sev) {
    case "critical":
      return "border-red-500/50 bg-red-500/20 text-red-300";
    case "high":
      return "border-orange-500/50 bg-orange-500/20 text-orange-300";
    case "medium":
      return "border-amber-500/50 bg-amber-500/20 text-amber-300";
    case "low":
      return "border-cyan-500/50 bg-cyan-500/20 text-cyan-300";
    default:
      return "border-primary/30 bg-primary/10 text-primary";
  }
}

export default function SecurityCenterPage() {
  const [activeTab, setActiveTab] = React.useState("engine");
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    const t = new URLSearchParams(window.location.search).get("tab");
    if (t) setActiveTab(t);
  }, []);
  const [probing, setProbing] = React.useState(false);
  const [overview, setOverview] = React.useState<OverviewData | null>(null);
  const [tools, setTools] = React.useState<ToolItem[]>([]);
  const [targets, setTargets] = React.useState<AuthTarget[]>([]);
  const [scans, setScans] = React.useState<ScanItem[]>([]);
  const [devices, setDevices] = React.useState<DeviceItem[]>([]);
  const [sessions, setSessions] = React.useState<RemoteSessionItem[]>([]);
  const [vulns, setVulns] = React.useState<VulnItem[]>([]);
  const [evidence, setEvidence] = React.useState<EvidenceItem[]>([]);
  const [auditLogs, setAuditLogs] = React.useState<AuditLogItem[]>([]);
  const [reports, setReports] = React.useState<ReportItem[]>([]);
  const [wifi, setWifi] = React.useState<WifiStatus | null>(null);

  // Forms state
  const [newTarget, setNewTarget] = React.useState({
    label: "",
    target_type: "domain",
    target_value: "",
    owner: "",
    purpose: "",
    authorization_ref: "",
    expires_days: 30,
  });
  const [netForm, setNetForm] = React.useState({ target_id: "", target: "", profile: "quick_top100" });
  const [webForm, setWebForm] = React.useState({ target_id: "", target_url: "", run_nuclei: false });
  const [apkResult, setApkResult] = React.useState<Record<string, unknown> | null>(null);
  const [apkBusy, setApkBusy] = React.useState(false);
  const [linuxResult, setLinuxResult] = React.useState<Record<string, unknown> | null>(null);
  const [linuxBusy, setLinuxBusy] = React.useState(false);
  const [newDevice, setNewDevice] = React.useState({ name: "", platform: "windows", os_version: "", ip_address: "", authorized: false });
  const [newSession, setNewSession] = React.useState({ owner_name: "", purpose: "", rustdesk_id: "" });
  const [reportTitle, setReportTitle] = React.useState("");
  const [selectedScanDetail, setSelectedScanDetail] = React.useState<Record<string, unknown> | null>(null);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [ov, tl, tg, sc, dv, rs, vu, ev, al, rp, wf] = await Promise.all([
        fetchJSON<OverviewData>("/security-center/overview"),
        fetchJSON<{ tools: ToolItem[] }>("/security-center/tools"),
        fetchJSON<{ targets: AuthTarget[] }>("/security-center/targets"),
        fetchJSON<{ scans: ScanItem[] }>("/security-center/scans"),
        fetchJSON<{ devices: DeviceItem[] }>("/security-center/devices"),
        fetchJSON<{ sessions: RemoteSessionItem[] }>("/security-center/remote-sessions"),
        fetchJSON<{ vulnerabilities: VulnItem[] }>("/security-center/vulnerabilities"),
        fetchJSON<{ evidence: EvidenceItem[] }>("/security-center/evidence"),
        fetchJSON<{ audit_logs: AuditLogItem[] }>("/security-center/audit-logs"),
        fetchJSON<{ reports: ReportItem[] }>("/security-center/reports"),
        fetchJSON<WifiStatus>("/security-center/wifi/status"),
      ]);
      setOverview(ov);
      setTools(tl.tools ?? []);
      setTargets(tg.targets ?? []);
      setScans(sc.scans ?? []);
      setDevices(dv.devices ?? []);
      setSessions(rs.sessions ?? []);
      setVulns(vu.vulnerabilities ?? []);
      setEvidence(ev.evidence ?? []);
      setAuditLogs(al.audit_logs ?? []);
      setReports(rp.reports ?? []);
      setWifi(wf);
    } catch (err) {
      toast.error(`Erro ao carregar Security Center: ${(err as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleProbeTools() {
    setProbing(true);
    try {
      const res = await fetchJSON<{ tools: ToolItem[] }>("/security-center/tools/probe", { method: "POST" });
      setTools(res.tools ?? []);
      toast.success("Verificação real de ferramentas concluída pelo Motor Olho de Zeus.");
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setProbing(false);
    }
  }

  async function handleCreateTarget(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/security-center/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...newTarget,
          permissions: ["network_scan", "web_audit", "api_audit", "android_analysis", "host_audit", "wifi_passive", "remote_support"],
        }),
      });
      toast.success("Alvo autorizado registrado com trilha de auditoria!");
      setNewTarget({ label: "", target_type: "domain", target_value: "", owner: "", purpose: "", authorization_ref: "", expires_days: 30 });
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleRevokeTarget(id: number) {
    try {
      await fetchJSON(`/security-center/targets/${id}/revoke`, { method: "POST" });
      toast.success("Autorização revogada imediatamente.");
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleRunNmap(e: React.FormEvent) {
    e.preventDefault();
    if (!netForm.target_id) {
      toast.error("Selecione um alvo formalmente autorizado.");
      return;
    }
    try {
      const res = await fetchJSON<{ scan_id: number }>("/security-center/scans/network", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_id: Number(netForm.target_id),
          target: netForm.target.trim(),
          profile: netForm.profile,
        }),
      });
      toast.success(`Varredura Nmap #${res.scan_id} iniciada em segundo plano!`);
      setTimeout(() => void loadAll(), 2500);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleRunWebAudit(e: React.FormEvent) {
    e.preventDefault();
    if (!webForm.target_id) {
      toast.error("Selecione um alvo formalmente autorizado.");
      return;
    }
    try {
      const res = await fetchJSON<{ scan_id: number }>("/security-center/scans/web", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_id: Number(webForm.target_id),
          target_url: webForm.target_url.trim(),
          run_nuclei: webForm.run_nuclei,
        }),
      });
      toast.success(`Auditoria Web/API #${res.scan_id} iniciada!`);
      setTimeout(() => void loadAll(), 2500);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleUploadAPK(file: File | null) {
    if (!file) return;
    setApkBusy(true);
    setApkResult(null);
    try {
      const fd = new FormData();
      fd.append("apk", file);
      const r = await apiFetch("/security-center/scans/android", { method: "POST", body: fd });
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
      setApkResult(data.analysis);
      toast.success(`APK ${file.name} analisado com sucesso (Scan #${data.scan_id})!`);
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setApkBusy(false);
    }
  }

  async function handleRunLinuxAudit() {
    setLinuxBusy(true);
    try {
      const res = await fetchJSON<{ scan_id: number; posture: Record<string, unknown> }>("/security-center/scans/linux", {
        method: "POST",
      });
      setLinuxResult(res.posture);
      toast.success(`Auditoria Linux read-only #${res.scan_id} concluída!`);
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLinuxBusy(false);
    }
  }

  async function handleCreateDevice(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/security-center/devices", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newDevice),
      });
      toast.success("Dispositivo cadastrado!");
      setNewDevice({ name: "", platform: "windows", os_version: "", ip_address: "", authorized: false });
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleDeviceAuth(id: number, action: "authorize" | "revoke") {
    try {
      await fetchJSON(`/security-center/devices/${id}/${action}`, { method: "POST" });
      toast.success(action === "authorize" ? "Dispositivo autorizado." : "Autorização revogada.");
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleCreateSession(e: React.FormEvent) {
    e.preventDefault();
    try {
      await fetchJSON("/security-center/remote-sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newSession),
      });
      toast.success("Solicitação de suporte remoto criada (aguardando aprovação do proprietário).");
      setNewSession({ owner_name: "", purpose: "", rustdesk_id: "" });
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleSessionAction(id: number, action: string) {
    try {
      await fetchJSON(`/security-center/remote-sessions/${id}/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action }),
      });
      toast.success(`Sessão atualizada: ${action}`);
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleGenerateReport() {
    try {
      await fetchJSON("/security-center/reports/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: reportTitle.trim() }),
      });
      toast.success("Relatório técnico gerado a partir dos dados reais do banco!");
      setReportTitle("");
      void loadAll();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handleInspectScan(id: number) {
    try {
      const data = await fetchJSON<Record<string, unknown>>(`/security-center/scans/${id}`);
      setSelectedScanDetail(data);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  function downloadMarkdown(report: ReportItem) {
    const blob = new Blob([report.content], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `olho-de-zeus-report-${report.id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const activeTargets = targets.filter((t) => t.status === "active");

  return (
    <div className="space-y-6">
      {/* Header & Live Refresh */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Shield className="size-5 text-primary" />
            <h1 className="apollo-glow-text font-mono text-xl font-bold tracking-tight text-foreground">
              Olho de Zeus — Security Center
            </h1>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            Central unificada com execução real de ferramentas, autorização formal de escopo, inventário de dispositivos e relatórios verificáveis.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading} className="gap-1.5 text-xs">
            <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
            Atualizar Dados
          </Button>
          <Button size="sm" onClick={() => void handleProbeTools()} disabled={probing} className="gap-1.5 text-xs">
            {probing ? <Loader2 className="size-3.5 animate-spin" /> : <Cpu className="size-3.5" />}
            Reverificar Ferramentas
          </Button>
        </div>
      </div>

      {/* Real KPI Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
        <Card>
          <CardHeader className="pb-1.5">
            <CardDescription className="font-mono text-[10px] uppercase">Auditorias</CardDescription>
            <CardTitle className="font-mono text-2xl text-primary">{overview?.total_scans ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-[11px] text-muted-foreground">
            Em andamento: <strong className="text-foreground">{overview?.active_scans ?? 0}</strong>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-1.5">
            <CardDescription className="font-mono text-[10px] uppercase">Alvos Autorizados</CardDescription>
            <CardTitle className="font-mono text-2xl text-primary">{overview?.active_targets ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-[11px] text-muted-foreground">Escopo ativo e vigente</CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-1.5">
            <CardDescription className="font-mono text-[10px] uppercase">Dispositivos</CardDescription>
            <CardTitle className="font-mono text-2xl text-foreground">{overview?.total_devices ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-[11px] text-muted-foreground">
            Autorizados: <strong className="text-primary">{overview?.authorized_devices ?? 0}</strong>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-1.5">
            <CardDescription className="font-mono text-[10px] uppercase">Vulnerabilidades</CardDescription>
            <CardTitle className="font-mono text-2xl text-amber-300">{overview?.open_vulns ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-[11px] text-muted-foreground">
            Críticas: <strong className="text-red-400">{overview?.critical_vulns ?? 0}</strong> · Altas:{" "}
            <strong className="text-orange-300">{overview?.high_vulns ?? 0}</strong>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-1.5">
            <CardDescription className="font-mono text-[10px] uppercase">Ferramentas Motor</CardDescription>
            <CardTitle className="font-mono text-2xl text-primary">{overview?.tools_available ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-[11px] text-muted-foreground">
            Indisponíveis/Externas: <strong className="text-amber-300">{overview?.tools_unavailable ?? 0}</strong>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-1.5">
            <CardDescription className="font-mono text-[10px] uppercase">Relatórios</CardDescription>
            <CardTitle className="font-mono text-2xl text-foreground">{overview?.total_reports ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-[11px] text-muted-foreground">
            Wi-Fi monitor: <strong className="text-foreground">{overview?.wireless_hardware ? "Sim" : "Não"}</strong>
          </CardContent>
        </Card>
      </div>

      {/* Main Modules Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start gap-1 bg-muted/50 p-1">
          <TabsTrigger value="engine" className="gap-1.5 text-xs"><Cpu className="size-3.5" />Motor Olho de Zeus</TabsTrigger>
          <TabsTrigger value="authz" className="gap-1.5 text-xs"><KeyRound className="size-3.5" />Autorizações</TabsTrigger>
          <TabsTrigger value="network" className="gap-1.5 text-xs"><Network className="size-3.5" />Network (Nmap)</TabsTrigger>
          <TabsTrigger value="web" className="gap-1.5 text-xs"><Globe className="size-3.5" />Web &amp; API</TabsTrigger>
          <TabsTrigger value="android" className="gap-1.5 text-xs"><Smartphone className="size-3.5" />Android Lab</TabsTrigger>
          <TabsTrigger value="wifi" className="gap-1.5 text-xs"><Wifi className="size-3.5" />Wi-Fi Lab</TabsTrigger>
          <TabsTrigger value="hosts" className="gap-1.5 text-xs"><HardDrive className="size-3.5" />Windows &amp; Linux</TabsTrigger>
          <TabsTrigger value="devices" className="gap-1.5 text-xs"><Laptop className="size-3.5" />Dispositivos</TabsTrigger>
          <TabsTrigger value="remote" className="gap-1.5 text-xs"><Monitor className="size-3.5" />Remote Support</TabsTrigger>
          <TabsTrigger value="reports" className="gap-1.5 text-xs"><FileText className="size-3.5" />Achados &amp; Relatórios</TabsTrigger>
        </TabsList>

        {/* 1. ARTEX ENGINE */}
        <TabsContent value="engine" className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {tools.map((tool) => (
              <Card key={tool.tool_key}>
                <CardHeader className="pb-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <CardTitle className="text-sm">{tool.name}</CardTitle>
                      <CardDescription className="font-mono text-[10px]">{tool.category} · {tool.license}</CardDescription>
                    </div>
                    <Badge variant="outline" className={cn("font-mono text-[10px]", statusBadge(tool.status))}>
                      {tool.status}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-1.5 text-xs">
                  {tool.version && <div><span className="text-muted-foreground">Versão:</span> <span className="font-mono text-primary">{tool.version}</span></div>}
                  {tool.executable_path && <div><span className="text-muted-foreground">Binário:</span> <span className="font-mono text-[11px]">{tool.executable_path}</span></div>}
                  {tool.endpoint_url && <div><span className="text-muted-foreground">Endpoint:</span> <span className="font-mono text-[11px]">{tool.endpoint_url}</span></div>}
                  <p className="text-muted-foreground text-[11px] leading-relaxed">{tool.hardware_notes}</p>
                  {tool.last_error && (
                    <p className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-200">
                      {tool.last_error}
                    </p>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* 2. AUTHORIZATIONS */}
        <TabsContent value="authz" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Registrar Alvo Formalmente Autorizado</CardTitle>
              <CardDescription className="text-xs">
                Nenhuma varredura de rede ou web é permitida sem registro de autorização válido e vigente.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleCreateTarget} className="space-y-3 text-xs">
                <div>
                  <Label>Nome / Rótulo</Label>
                  <Input value={newTarget.label} onChange={(e) => setNewTarget({ ...newTarget, label: e.target.value })} placeholder="Ex.: Servidor Homologação" required />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <Label>Tipo</Label>
                    <Select value={newTarget.target_type} onValueChange={(v) => setNewTarget({ ...newTarget, target_type: v })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="domain">Domínio</SelectItem>
                        <SelectItem value="url">URL</SelectItem>
                        <SelectItem value="ip">IP</SelectItem>
                        <SelectItem value="cidr">Rede CIDR</SelectItem>
                        <SelectItem value="device">Dispositivo</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <Label>Validade (dias)</Label>
                    <Input type="number" min={1} max={365} value={newTarget.expires_days} onChange={(e) => setNewTarget({ ...newTarget, expires_days: Number(e.target.value) })} />
                  </div>
                </div>
                <div>
                  <Label>Alvo (Domínio, IP, CIDR ou URL)</Label>
                  <Input value={newTarget.target_value} onChange={(e) => setNewTarget({ ...newTarget, target_value: e.target.value })} placeholder="Ex.: 127.0.0.1 ou https://lab.local" required />
                </div>
                <div>
                  <Label>Responsável pela Autorização</Label>
                  <Input value={newTarget.owner} onChange={(e) => setNewTarget({ ...newTarget, owner: e.target.value })} placeholder="Nome do proprietário / gestor" required />
                </div>
                <div>
                  <Label>Finalidade</Label>
                  <Input value={newTarget.purpose} onChange={(e) => setNewTarget({ ...newTarget, purpose: e.target.value })} placeholder="Auditoria defensiva de pré-produção" required />
                </div>
                <div>
                  <Label>Referência / Documento de Autorização</Label>
                  <Input value={newTarget.authorization_ref} onChange={(e) => setNewTarget({ ...newTarget, authorization_ref: e.target.value })} placeholder="Ex.: OS-2026-001 / Termo Assinado" required />
                </div>
                <Button type="submit" className="w-full">Registrar Autorização</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-sm">Alvos Autorizados ({targets.length})</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2.5 text-xs">
              {targets.length === 0 ? (
                <p className="text-muted-foreground">Nenhum alvo autorizado cadastrado ainda.</p>
              ) : (
                targets.map((t) => (
                  <div key={t.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-background/60 p-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold">{t.label}</span>
                        <Badge variant="outline" className={cn("font-mono text-[10px]", statusBadge(t.status))}>{t.status}</Badge>
                      </div>
                      <div className="font-mono text-primary">{t.target_value}</div>
                      <div className="text-[11px] text-muted-foreground">
                        Responsável: {t.owner} · Ref: {t.authorization_ref} · Expira: {new Date(t.expires_at).toLocaleDateString("pt-BR")}
                      </div>
                    </div>
                    {t.status === "active" && (
                      <Button variant="outline" size="sm" onClick={() => void handleRevokeTarget(t.id)} className="h-7 border-destructive/40 text-destructive text-xs hover:bg-destructive/10">
                        Revogar
                      </Button>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 3. NETWORK SCANNER */}
        <TabsContent value="network" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Network Scanner (Nmap Real)</CardTitle>
              <CardDescription className="text-xs">
                Executa `/usr/bin/nmap` com perfis estruturados não-destrutivos e parsing XML real.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleRunNmap} className="space-y-3 text-xs">
                <div>
                  <Label>Alvo Autorizado</Label>
                  <Select value={netForm.target_id} onValueChange={(v) => setNetForm({ ...netForm, target_id: v })}>
                    <SelectTrigger><SelectValue placeholder="Selecione uma autorização ativa" /></SelectTrigger>
                    <SelectContent>
                      {activeTargets.map((t) => (
                        <SelectItem key={t.id} value={String(t.id)}>{t.label} ({t.target_value})</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>Host/IP específico dentro do escopo (opcional)</Label>
                  <Input value={netForm.target} onChange={(e) => setNetForm({ ...netForm, target: e.target.value })} placeholder="Deixe vazio para usar o alvo autorizado" />
                </div>
                <div>
                  <Label>Perfil de Varredura</Label>
                  <Select value={netForm.profile} onValueChange={(v) => setNetForm({ ...netForm, profile: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="quick_top100">Rápida (Top 100 portas TCP)</SelectItem>
                      <SelectItem value="web_ports">Portas Web &amp; APIs (80, 443, 3000, 8080, 8787...)</SelectItem>
                      <SelectItem value="service_detection">Detecção de Serviços &amp; Versões (-sV leve)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button type="submit" className="w-full gap-1.5"><Terminal className="size-3.5" />Executar Nmap Autorizado</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-sm">Histórico de Varreduras</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              {scans.filter((s) => s.module === "network_scanner").length === 0 ? (
                <p className="text-muted-foreground">Nenhuma varredura de rede executada ainda.</p>
              ) : (
                scans.filter((s) => s.module === "network_scanner").map((s) => (
                  <div key={s.id} className="rounded-lg border border-border/70 bg-background/60 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-primary">#{s.id} · {s.target_value} ({s.profile})</span>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className={cn("font-mono text-[10px]", statusBadge(s.status))}>{s.status}</Badge>
                        <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => void handleInspectScan(s.id)}>Ver Detalhes</Button>
                      </div>
                    </div>
                    {s.summary && <p className="mt-1 text-foreground/90">{s.summary}</p>}
                    {s.error_message && <p className="mt-1 text-destructive">{s.error_message}</p>}
                  </div>
                ))
              )}
              {selectedScanDetail && (
                <pre className="max-h-64 overflow-auto rounded-lg border border-primary/25 bg-black/70 p-3 font-mono text-[11px] text-primary/90">
                  {JSON.stringify(selectedScanDetail, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 4. WEB & API SECURITY */}
        <TabsContent value="web" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Web &amp; API Security (HTTP/TLS + Nuclei)</CardTitle>
              <CardDescription className="text-xs">
                Verifica TLS, certificados, cabeçalhos de segurança, CORS e opcionalmente executa templates passivos do Nuclei.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleRunWebAudit} className="space-y-3 text-xs">
                <div>
                  <Label>Alvo Autorizado</Label>
                  <Select value={webForm.target_id} onValueChange={(v) => setWebForm({ ...webForm, target_id: v })}>
                    <SelectTrigger><SelectValue placeholder="Selecione uma autorização ativa" /></SelectTrigger>
                    <SelectContent>
                      {activeTargets.map((t) => (
                        <SelectItem key={t.id} value={String(t.id)}>{t.label} ({t.target_value})</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>URL específica dentro do escopo (opcional)</Label>
                  <Input value={webForm.target_url} onChange={(e) => setWebForm({ ...webForm, target_url: e.target.value })} placeholder="Ex.: https://lab.meudominio.com" />
                </div>
                <label className="flex items-center gap-2 rounded-lg border border-border/70 bg-background/50 p-2.5">
                  <Checkbox checked={webForm.run_nuclei} onCheckedChange={(v) => setWebForm({ ...webForm, run_nuclei: v === true })} />
                  <span>Executar também templates não-destrutivos do Nuclei (`headers,ssl,misconfig,exposure`)</span>
                </label>
                <Button type="submit" className="w-full gap-1.5"><Globe className="size-3.5" />Iniciar Auditoria Web/API</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-sm">Auditorias Web &amp; API Recentes</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              {scans.filter((s) => s.module === "web_security").length === 0 ? (
                <p className="text-muted-foreground">Nenhuma auditoria Web/API executada ainda.</p>
              ) : (
                scans.filter((s) => s.module === "web_security").map((s) => (
                  <div key={s.id} className="rounded-lg border border-border/70 bg-background/60 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-primary">#{s.id} · {s.target_value}</span>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className={cn("font-mono text-[10px]", statusBadge(s.status))}>{s.status}</Badge>
                        <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => void handleInspectScan(s.id)}>Detalhes</Button>
                      </div>
                    </div>
                    {s.summary && <p className="mt-1">{s.summary}</p>}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 5. ANDROID SECURITY */}
        <TabsContent value="android" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Android Security Lab — Análise Estática Real de APK</CardTitle>
              <CardDescription className="text-xs">
                Envie um arquivo `.apk` autorizado (até 32 MB) para análise estática determinística offline (manifesto, permissões, componentes exportados, flags `debuggable`/`allowBackup`/`cleartext`, certificados e segredos).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <Input
                  type="file"
                  accept=".apk"
                  disabled={apkBusy}
                  onChange={(e) => void handleUploadAPK(e.target.files?.[0] ?? null)}
                  className="max-w-md"
                />
                {apkBusy && <span className="flex items-center gap-1.5 text-primary"><Loader2 className="size-4 animate-spin" />Analisando APK...</span>}
              </div>
              {apkResult && (
                <pre className="max-h-80 overflow-auto rounded-lg border border-primary/30 bg-black/70 p-3 font-mono text-[11px] text-primary">
                  {JSON.stringify(apkResult, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 6. WI-FI SECURITY LAB */}
        <TabsContent value="wifi" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Wifi className="size-4 text-primary" />
                Wi-Fi Security Lab (Auditoria Passiva &amp; Detecção de Hardware)
              </CardTitle>
              <CardDescription className="text-xs">
                Detecção real de adaptadores wireless compatíveis e integração passiva com Kismet (somente monitoramento e detecção defensiva de redes duplicadas).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              {wifi?.hardware_limitation && (
                <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-amber-200">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div>
                    <div className="font-semibold">Limitação de Hardware Detectada</div>
                    <p className="mt-1 leading-relaxed">{wifi.hardware_limitation}</p>
                  </div>
                </div>
              )}
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {(wifi?.interfaces ?? []).map((iface) => (
                  <div key={iface.name} className="rounded-lg border border-border/70 bg-background/60 p-3">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-primary">{iface.name}</span>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {iface.is_wireless ? "Wi-Fi" : "Ethernet/Virtual"}
                      </Badge>
                    </div>
                    <div className="mt-1 text-[11px] text-muted-foreground">Estado: {iface.oper_state} · MAC: {iface.mac_address || "—"}</div>
                    <div className="mt-1 text-[11px] text-muted-foreground">{iface.driver_notes}</div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 7. WINDOWS & LINUX SECURITY */}
        <TabsContent value="hosts" className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Linux Security (Auditoria Read-Only Local)</CardTitle>
              <CardDescription className="text-xs">
                Inspeciona kernel, SO, portas TCP em escuta (`/proc/net/tcp`), interfaces e disponibilidade de `osqueryi`.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <Button onClick={() => void handleRunLinuxAudit()} disabled={linuxBusy} className="gap-1.5">
                {linuxBusy ? <Loader2 className="size-3.5 animate-spin" /> : <Activity className="size-3.5" />}
                Executar Auditoria Linux Agora
              </Button>
              {linuxResult && (
                <pre className="max-h-72 overflow-auto rounded-lg border border-primary/25 bg-black/70 p-3 font-mono text-[11px] text-primary">
                  {JSON.stringify(linuxResult, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Windows Security (Agente Visível &amp; Autenticado)</CardTitle>
              <CardDescription className="text-xs">
                Use o coletor transparente `scripts/apollo-windows-audit-agent.ps1` com autenticação JWT explícita (sem persistência oculta e com remoção imediata).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <p className="text-muted-foreground">
                O script coleta versão do Windows, status do Firewall, serviços, portas abertas e contagem de softwares e envia para <code className="text-primary">POST /api/security-center/hosts/telemetry</code>.
              </p>
              <pre className="overflow-auto rounded-lg border border-primary/20 bg-black/70 p-3 font-mono text-[11px] text-primary/90">
{`powershell -ExecutionPolicy Bypass -File scripts\\apollo-windows-audit-agent.ps1 -ServerUrl http://127.0.0.1:8787 -Token <SEU_JWT>`}
              </pre>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 8. DEVICE SECURITY ASSESSMENT */}
        <TabsContent value="devices" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Cadastrar Dispositivo</CardTitle>
              <CardDescription className="text-xs">
                Descoberta na rede não concede autorização de controle. Autorize ou revogue explicitamente cada dispositivo.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleCreateDevice} className="space-y-3 text-xs">
                <div><Label>Nome</Label><Input value={newDevice.name} onChange={(e) => setNewDevice({ ...newDevice, name: e.target.value })} placeholder="Ex.: Estação Windows Lab" required /></div>
                <div>
                  <Label>Plataforma</Label>
                  <Select value={newDevice.platform} onValueChange={(v) => setNewDevice({ ...newDevice, platform: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="windows">Windows</SelectItem>
                      <SelectItem value="linux">Linux</SelectItem>
                      <SelectItem value="android">Android</SelectItem>
                      <SelectItem value="network">Rede / Servidor</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div><Label>Versão do SO</Label><Input value={newDevice.os_version} onChange={(e) => setNewDevice({ ...newDevice, os_version: e.target.value })} placeholder="Ex.: Windows 11 / Ubuntu 24.04" /></div>
                <div><Label>IP</Label><Input value={newDevice.ip_address} onChange={(e) => setNewDevice({ ...newDevice, ip_address: e.target.value })} placeholder="Ex.: 192.168.1.50" /></div>
                <label className="flex items-center gap-2">
                  <Checkbox checked={newDevice.authorized} onCheckedChange={(v) => setNewDevice({ ...newDevice, authorized: v === true })} />
                  <span>Dispositivo formalmente autorizado pelo proprietário</span>
                </label>
                <Button type="submit" className="w-full">Salvar Dispositivo</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader><CardTitle className="text-sm">Inventário de Dispositivos ({devices.length})</CardTitle></CardHeader>
            <CardContent className="space-y-2 text-xs">
              {devices.length === 0 ? (
                <p className="text-muted-foreground">Nenhum dispositivo cadastrado ou descoberto ainda.</p>
              ) : (
                devices.map((d) => (
                  <div key={d.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-background/60 p-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold">{d.name}</span>
                        <Badge variant="outline" className="font-mono text-[10px]">{d.platform}</Badge>
                        <Badge variant="outline" className={cn("font-mono text-[10px]", statusBadge(d.auth_state))}>{d.auth_state}</Badge>
                        <Badge variant="outline" className={cn("font-mono text-[10px]", severityBadge(d.risk_level))}>risco: {d.risk_level}</Badge>
                      </div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground">
                        UID: {d.device_uid} · IP: {d.ip_address || "—"} · SO: {d.os_version || "—"} · Vulns abertas: {d.open_vulnerabilities}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {d.auth_state !== "authorized" && (
                        <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void handleDeviceAuth(d.id, "authorize")}>Autorizar</Button>
                      )}
                      {d.auth_state !== "revoked" && (
                        <Button size="sm" variant="outline" className="h-7 border-destructive/40 text-destructive text-xs" onClick={() => void handleDeviceAuth(d.id, "revoke")}>Revogar</Button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 9. REMOTE SUPPORT LAB (RUSTDESK) */}
        <TabsContent value="remote" className="grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-sm">Remote Support Lab (RustDesk Autorizado)</CardTitle>
              <CardDescription className="text-xs">
                Somente acesso visível com solicitação, aprovação explícita do proprietário, trilha de eventos e encerramento imediato.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="rounded-lg border border-primary/20 bg-background/60 p-2.5">
                <span className="text-muted-foreground">Servidor RustDesk: </span>
                <strong className={overview?.rustdesk_server?.online ? "text-primary" : "text-amber-300"}>
                  {overview?.rustdesk_server?.online ? "Online" : "Offline / Não configurado"}
                </strong>
                <div className="text-[11px] text-muted-foreground">{overview?.rustdesk_server?.detail}</div>
              </div>
              <form onSubmit={handleCreateSession} className="space-y-2.5">
                <div><Label>Proprietário do Dispositivo</Label><Input value={newSession.owner_name} onChange={(e) => setNewSession({ ...newSession, owner_name: e.target.value })} placeholder="Nome do titular" required /></div>
                <div><Label>Finalidade do Suporte</Label><Input value={newSession.purpose} onChange={(e) => setNewSession({ ...newSession, purpose: e.target.value })} placeholder="Ex.: Revisão assistida de firewall" required /></div>
                <div><Label>ID RustDesk (opcional)</Label><Input value={newSession.rustdesk_id} onChange={(e) => setNewSession({ ...newSession, rustdesk_id: e.target.value })} placeholder="Ex.: 123 456 789" /></div>
                <Button type="submit" className="w-full">Solicitar Sessão de Suporte</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader><CardTitle className="text-sm">Sessões de Suporte ({sessions.length})</CardTitle></CardHeader>
            <CardContent className="space-y-2 text-xs">
              {sessions.length === 0 ? (
                <p className="text-muted-foreground">Nenhuma sessão de suporte registrada.</p>
              ) : (
                sessions.map((s) => (
                  <div key={s.id} className="rounded-lg border border-border/70 bg-background/60 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono font-semibold text-primary">{s.session_code}</span> · {s.owner_name}
                        <Badge variant="outline" className={cn("ms-2 font-mono text-[10px]", statusBadge(s.status))}>{s.status}</Badge>
                      </div>
                      <div className="flex gap-1.5">
                        {s.status === "pending_approval" && (
                          <>
                            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void handleSessionAction(s.id, "approve")}>Aprovar</Button>
                            <Button size="sm" variant="outline" className="h-7 text-xs text-destructive" onClick={() => void handleSessionAction(s.id, "reject")}>Recusar</Button>
                          </>
                        )}
                        {(s.status === "approved" || s.status === "active") && (
                          <>
                            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void handleSessionAction(s.id, "end")}>Encerrar</Button>
                            <Button size="sm" variant="outline" className="h-7 text-xs text-destructive" onClick={() => void handleSessionAction(s.id, "revoke")}>Revogar</Button>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="mt-1 text-[11px] text-muted-foreground">Finalidade: {s.purpose} {s.rustdesk_id ? `· RustDesk ID: ${s.rustdesk_id}` : ""}</div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* 10. VULNS, EVIDENCE, AUDIT LOGS & REPORTS */}
        <TabsContent value="reports" className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Gerar Relatório de Segurança (Dados Reais)</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex gap-2">
                  <Input value={reportTitle} onChange={(e) => setReportTitle(e.target.value)} placeholder="Título do relatório (opcional)" />
                  <Button onClick={() => void handleGenerateReport()}>Gerar</Button>
                </div>
                <div className="space-y-2">
                  {reports.map((rep) => (
                    <div key={rep.id} className="flex items-center justify-between gap-2 rounded-lg border border-border/70 bg-background/60 p-2.5">
                      <div>
                        <div className="font-semibold">{rep.title}</div>
                        <div className="text-[11px] text-muted-foreground">{new Date(rep.created_at).toLocaleString("pt-BR")}</div>
                      </div>
                      <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" onClick={() => downloadMarkdown(rep)}>
                        <Download className="size-3.5" />.md
                      </Button>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Vulnerabilidades ({vulns.length})</CardTitle>
              </CardHeader>
              <CardContent className="max-h-72 space-y-2 overflow-y-auto text-xs">
                {vulns.length === 0 ? (
                  <p className="text-muted-foreground">Nenhuma vulnerabilidade registrada.</p>
                ) : (
                  vulns.map((v) => (
                    <div key={v.id} className="rounded-lg border border-border/70 bg-background/60 p-2.5">
                      <div className="flex items-center gap-2">
                        <Badge variant="outline" className={cn("font-mono text-[10px]", severityBadge(v.severity))}>{v.severity}</Badge>
                        <span className="font-semibold">{v.title}</span>
                      </div>
                      <p className="mt-1 text-[11px] text-muted-foreground">{v.description}</p>
                      {v.recommendation && <p className="mt-1 text-[11px] text-primary/90">Recomendação: {v.recommendation}</p>}
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader><CardTitle className="text-sm">Evidências SHA-256 ({evidence.length})</CardTitle></CardHeader>
              <CardContent className="max-h-64 space-y-2 overflow-y-auto text-xs">
                {evidence.map((ev) => (
                  <div key={ev.id} className="rounded border border-border/70 bg-background/60 p-2.5">
                    <div className="font-semibold">{ev.title} <span className="font-mono text-[10px] text-primary">({ev.evidence_type})</span></div>
                    <div className="truncate font-mono text-[10px] text-muted-foreground">SHA-256: {ev.sha256}</div>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle className="text-sm">Logs Imutáveis de Auditoria ({auditLogs.length})</CardTitle></CardHeader>
              <CardContent className="max-h-64 space-y-1.5 overflow-y-auto font-mono text-[11px]">
                {auditLogs.map((al) => (
                  <div key={al.id} className="flex items-center justify-between gap-2 rounded border border-border/50 bg-background/50 px-2.5 py-1.5">
                    <span className="truncate">[{al.module}] {al.action} {al.target_value}</span>
                    <Badge variant="outline" className={cn("text-[9px]", statusBadge(al.outcome))}>{al.outcome}</Badge>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
