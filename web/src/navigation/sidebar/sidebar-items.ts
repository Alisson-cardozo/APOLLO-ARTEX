import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Coins,
  FileSearch,
  FileText,
  FolderOpen,
  Globe,
  HardDrive,
  History,
  LayoutDashboard,
  Link2,
  type LucideIcon,
  MessageSquare,
  Network,
  Play,
  Plug,
  Radio,
  ScrollText,
  Search,
  Send,
  Settings2,
  Shield,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wifi,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "Operações",
    items: [
      { id: "dashboard", title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      { id: "central-tarefas", title: "Nova Tarefa", url: "/central-tarefas", icon: Play, badge: "new" },
      { id: "tasks", title: "Tarefas em Andamento", url: "/function/tasks", icon: Target },
      { id: "central-ia", title: "Inteligência Artificial", url: "/central-ia", icon: Sparkles },
      { id: "chat", title: "Chat com Agentes", url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: "Módulos de Segurança",
    items: [
      { id: "security-center", title: "Ferramentas & Motor", url: "/security-center", icon: Shield },
      { id: "web-security", title: "Segurança Web", url: "/security-center?tab=web", icon: Globe },
      { id: "network-security", title: "Segurança de Redes", url: "/security-center?tab=network", icon: Network },
      { id: "wifi-security", title: "Segurança Wi-Fi", url: "/wifi-forensics", icon: Wifi },
      { id: "endpoint-security", title: "Segurança de Endpoints", url: "/security-center?tab=hosts", icon: HardDrive },
      { id: "forensics", title: "Investigação Forense", url: "/wifi-forensics?tab=forensics", icon: FileSearch },
      { id: "osint", title: "OSINT", url: "/osint-ngrok", icon: Search },
      { id: "links", title: "Gerenciamento de Links", url: "/links", icon: Link2, badge: "new" },
    ],
  },
  {
    id: 3,
    label: "Resultados & Evidências",
    items: [
      { id: "findings", title: "Vulnerabilidades", url: "/function/findings", icon: Bug },
      { id: "reports", title: "Relatórios", url: "/security-center?tab=reports", icon: FileText },
      { id: "history", title: "Histórico", url: "/function/commands", icon: History },
      { id: "assets", title: "Ativos Mapeados", url: "/function/assets", icon: Terminal },
      { id: "traffic", title: "Tráfego HTTP", url: "/function/traffic", icon: Activity },
      { id: "workspace", title: "Workspace", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 4,
    label: "IA, Controles & Configurações",
    items: [
      { id: "llm", title: "Modelos LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agentes", url: "/system/agents", icon: Bot },
      { id: "skills", title: "Skills", url: "/system/skills", icon: Wrench },
      { id: "tools", title: "Scripts Custom", url: "/system/tools", icon: Plug },
      { id: "intercept", title: "Regras de Escopo", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "Bloqueios por Ativo", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "Aprovações", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "operations", title: "Custos, Monitor & Backups", url: "/operations", icon: Coins },
      { id: "llm-records", title: "Registros LLM", url: "/function/llm-records", icon: Radio },
      { id: "notify", title: "Notificações", url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: "Chat Bot", url: "/system/chat-bridge", icon: Send },
      { id: "logs", title: "Logs do Sistema", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: t("System Settings"), url: "/system/settings", icon: Settings2 },
    ],
  },
];
