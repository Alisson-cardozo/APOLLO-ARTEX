"use client";

import * as React from "react";

import {
  CheckSquare,
  FileText,
  Globe,
  KeyRound,
  Radar,
  ShieldAlert,
  ShoppingCart,
  Sparkles,
  Square,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";

export interface ApolloAuditModule {
  readonly id: string;
  readonly label: string;
  readonly category: string;
  readonly shortDesc: string;
  readonly descriptionLine: string;
  readonly goalClause: string;
}

const DEFAULT_TARGET = "https://SEU-DOMINIO-AUTORIZADO.com";

export const APOLLO_AUDIT_MODULES: readonly ApolloAuditModule[] = [
  {
    id: "reconhecimento-web",
    label: "Reconhecimento Web",
    category: "RECON",
    shortDesc: "Subdomínios, endpoints, parâmetros, stack/fingerprints, diretórios e APIs internas.",
    descriptionLine:
      "- Reconhecimento web: mapear subdomínios, endpoints, parâmetros, fingerprints de tecnologias/stack, diretórios públicos e APIs por trás das páginas da aplicação dentro do escopo.",
    goalClause: "mapear subdomínios, diretórios, parâmetros, stack tecnológica e APIs expostas",
  },
  {
    id: "vulnerabilidades-comuns",
    label: "Vulnerabilidades Web (OWASP)",
    category: "OWASP",
    shortDesc:
      "SQLi, NoSQLi, IDOR/BOLA, auth/autorização, XSS, SSRF, upload, path traversal, JWT/OAuth, CORS e segredos.",
    descriptionLine:
      "- Vulnerabilidades comuns (OWASP): verificar de forma não destrutiva SQLi, NoSQLi, IDOR/BOLA (isolamento entre usuários), falhas de autenticação/autorização, XSS, SSRF, validação de upload, path traversal, deserialização, mass assignment, segurança de sessão/JWT/OAuth, CORS e exposição de chaves/segredos em JS e arquivos de configuração.",
    goalClause:
      "identificar falhas web comuns (SQLi, NoSQLi, IDOR/BOLA, autenticação/autorização, XSS, SSRF, upload inseguro, path traversal, mass assignment, sessão/JWT/OAuth, CORS e segredos expostos)",
  },
  {
    id: "logica-negocio-apis",
    label: "Lógica de Negócio & APIs",
    category: "APIS",
    shortDesc: "Integridade de preço/quantidade, fluxos de pagamento, reset de senha, enumeração e rate-limit.",
    descriptionLine:
      "- Lógica de negócio e APIs: avaliar validação no servidor de preço/quantidade, segurança dos fluxos de pagamento (em ambiente de teste), processo de recuperação/reset de senha, proteção contra enumeração de usuários e presença de rate-limit em endpoints sensíveis.",
    goalClause:
      "validar regras de negócio e APIs (integridade de valores/quantidades no backend, fluxos de checkout/reset de senha, prevenção de enumeração de usuários e rate-limit)",
  },
  {
    id: "credenciais-acesso",
    label: "Credenciais, Sessão & Privilégios",
    category: "ACESSO",
    shortDesc: "Políticas de bloqueio/rate-limit, credenciais padrão, segregação de privilégios e área admin.",
    descriptionLine:
      "- Credenciais e controle de acesso: verificar proteção contra tentativas repetidas de login (rate-limit/lockout), ausência de credenciais padrão de fábrica, isolamento entre papéis/privilégios e proteção de sessões e rotas administrativas usando apenas contas de teste autorizadas.",
    goalClause:
      "auditar proteção de credenciais, políticas contra tentativas repetidas, segregação de privilégios e segurança de sessões administrativas com contas de teste",
  },
  {
    id: "blind-oast",
    label: "Blind / OAST (Callbacks)",
    category: "OAST",
    shortDesc: "Verificação com DNSLog/callbacks controlados da plataforma para SSRF, XXE e fluxos cegos.",
    descriptionLine:
      "- Verificação Blind/OAST: utilizar os callbacks controlados (DNSLog/OAST) da própria plataforma para validar de forma segura e observável a proteção contra SSRF, XXE e comportamentos assíncronos/cegos.",
    goalClause: "validar comportamentos cegos/assíncronos (SSRF, XXE e fluxos blind) via callbacks OAST/DNSLog",
  },
  {
    id: "prova-relatorio",
    label: "Evidências & Relatório Técnico",
    category: "RELATÓRIO",
    shortDesc: "Captura de tráfego HTTP real, achados verificados com evidência, reprodução e correção.",
    descriptionLine:
      "- Evidências e relatório: capturar o tráfego HTTP real das requisições e respostas relevantes como evidência verificável, registrar achados comprovados com passos controlados de reprodução e incluir recomendações claras de correção.",
    goalClause:
      "documentar todos os achados verificados com tráfego HTTP de evidência, passos claros de reprodução e recomendações objetivas de correção",
  },
];

function moduleIcon(id: string) {
  switch (id) {
    case "reconhecimento-web":
      return Globe;
    case "vulnerabilidades-comuns":
      return ShieldAlert;
    case "logica-negocio-apis":
      return ShoppingCart;
    case "credenciais-acesso":
      return KeyRound;
    case "blind-oast":
      return Radar;
    case "prova-relatorio":
      return FileText;
    default:
      return Sparkles;
  }
}

function buildTaskFields(targetRaw: string, selectedIds: readonly string[]) {
  const target = targetRaw.trim() || DEFAULT_TARGET;
  const chosen = APOLLO_AUDIT_MODULES.filter((m) => selectedIds.includes(m.id));
  if (chosen.length === 0) {
    return null;
  }

  const name =
    chosen.length === APOLLO_AUDIT_MODULES.length
      ? `Auditoria Completa — ${target}`
      : chosen.length === 1
        ? `${chosen[0].label} — ${target}`
        : `Auditoria (${chosen.length} frentes) — ${target}`;

  const description = [
    `Alvo autorizado: ${target}`,
    "",
    "Escopo selecionado para esta auditoria (modo controlado e não destrutivo):",
    ...chosen.map((m) => m.descriptionLine),
    "",
    "Diretrizes: respeitar estritamente o domínio/escopo autorizado, não executar ações destrutivas e não alterar nem extrair dados reais de terceiros.",
  ].join("\n");

  const clauses = chosen.map((m) => m.goalClause).join("; ");
  const goal = `Realizar auditoria de segurança controlada e não destrutiva no ambiente autorizado ${target}, com foco em: ${clauses}. Manter o escopo estritamente restrito ao alvo informado, registrar evidências verificáveis e fornecer recomendações claras de correção.`;

  return { name, description, goal };
}

export function ApolloTaskPresets({
  onSelect,
}: {
  readonly onSelect: (patch: { name: string; description: string; goal: string }) => void;
}) {
  const [targetInput, setTargetInput] = React.useState("");
  const [selectedIds, setSelectedIds] = React.useState<string[]>([]);

  function syncForm(nextTarget: string, nextIds: string[]) {
    const built = buildTaskFields(nextTarget, nextIds);
    if (built) {
      onSelect(built);
    }
  }

  function handleTargetChange(value: string) {
    setTargetInput(value);
    if (selectedIds.length > 0) {
      syncForm(value, selectedIds);
    }
  }

  function toggleModule(id: string) {
    const nextIds = selectedIds.includes(id) ? selectedIds.filter((item) => item !== id) : [...selectedIds, id];
    setSelectedIds(nextIds);
    syncForm(targetInput, nextIds);
  }

  function selectAll() {
    const allIds = APOLLO_AUDIT_MODULES.map((m) => m.id);
    setSelectedIds(allIds);
    syncForm(targetInput, allIds);
  }

  function clearAll() {
    setSelectedIds([]);
    onSelect({ name: "", description: "", goal: "" });
  }

  return (
    <div className="space-y-3 rounded-xl border border-primary/25 bg-primary/5 p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-primary">
            <Sparkles className="size-3.5" />
            Construtor de Escopo &amp; Prompts Prontos
          </div>
          <p className="mt-0.5 text-muted-foreground text-xs">
            Informe o alvo autorizado e marque quantas frentes quiser — Nome, Descrição e Objetivo são montados
            automaticamente em tempo real.
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          {selectedIds.length > 0 && (
            <Badge
              variant="outline"
              className="border-primary/40 bg-primary/15 font-mono text-[10px] text-primary"
            >
              {selectedIds.length} {selectedIds.length === 1 ? "selecionada" : "selecionadas"}
            </Badge>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={selectAll}
            className="h-7 border-primary/30 bg-background/70 px-2 text-[11px] hover:bg-primary/15"
          >
            Marcar todas
          </Button>
          {selectedIds.length > 0 && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={clearAll}
              className="h-7 px-2 text-[11px] text-muted-foreground hover:text-foreground"
            >
              Limpar
            </Button>
          )}
        </div>
      </div>

      <div className="grid gap-1.5">
        <Label htmlFor="apollo-preset-target" className="font-mono text-[11px] text-foreground/90">
          Alvo / URL autorizada (atualiza automaticamente o prompt abaixo)
        </Label>
        <Input
          id="apollo-preset-target"
          value={targetInput}
          onChange={(e) => handleTargetChange(e.target.value)}
          placeholder="Ex.: https://meu-site.com.br ou https://meu-site.com.br/conta/"
          className="h-8 bg-background/80 font-mono text-xs"
        />
      </div>

      <div className="grid gap-2 sm:grid-cols-2">
        {APOLLO_AUDIT_MODULES.map((mod) => {
          const Icon = moduleIcon(mod.id);
          const active = selectedIds.includes(mod.id);
          return (
            <button
              key={mod.id}
              type="button"
              aria-pressed={active}
              onClick={() => toggleModule(mod.id)}
              className={cn(
                "group flex flex-col items-start gap-1.5 rounded-lg border p-2.5 text-start transition",
                active
                  ? "border-primary bg-primary/15 shadow-sm shadow-primary/15"
                  : "border-primary/20 bg-background/70 hover:border-primary/50 hover:bg-primary/10",
              )}
            >
              <div className="flex w-full items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 font-medium text-xs text-foreground group-hover:text-primary">
                  {active ? (
                    <CheckSquare className="size-3.5 shrink-0 text-primary" />
                  ) : (
                    <Square className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary" />
                  )}
                  <Icon className="size-3.5 shrink-0 text-primary" />
                  <span>{mod.label}</span>
                </span>
                <Badge
                  variant="outline"
                  className="border-primary/30 bg-primary/10 px-1.5 py-0 font-mono text-[9px] text-primary"
                >
                  {mod.category}
                </Badge>
              </div>
              <p className="text-[11px] leading-snug text-muted-foreground">{mod.shortDesc}</p>
            </button>
          );
        })}
      </div>
    </div>
  );
}
