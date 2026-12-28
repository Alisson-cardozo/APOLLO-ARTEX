"use client";

import * as React from "react";

import { CheckCircle2, FileSearch, Globe, Lock, ShieldCheck, Sliders, Sparkles } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";

export interface ApolloTaskPreset {
  readonly id: string;
  readonly label: string;
  readonly category: string;
  readonly summary: string;
  readonly nameTemplate: (target: string) => string;
  readonly descriptionTemplate: (target: string) => string;
  readonly goalTemplate: (target: string) => string;
}

const DEFAULT_TARGET = "https://SEU-DOMINIO-AUTORIZADO.com";

export const APOLLO_TASK_PRESETS: readonly ApolloTaskPreset[] = [
  {
    id: "owasp-geral",
    label: "Auditoria Geral Web (OWASP)",
    category: "COMPLETA",
    summary: "Revisão abrangente de cabeçalhos, HTTPS, cookies, CORS e boas práticas OWASP Top 10.",
    nameTemplate: (target) => `Auditoria Web OWASP — ${target}`,
    descriptionTemplate: (target) =>
      `Revisão geral de postura de segurança da aplicação web em ${target}. Avaliar configurações HTTP, proteção de sessão, exposição de informações e controles defensivos recomendados pelo guia OWASP, de forma estritamente não destrutiva.`,
    goalTemplate: (target) =>
      `Realizar uma auditoria defensiva completa de segurança no ambiente autorizado ${target}, verificando cabeçalhos HTTP, políticas de CORS, cookies, proteção de sessões e pontos de melhoria conforme o OWASP Top 10, sem alterar dados reais e documentando recomendações práticas de correção.`,
  },
  {
    id: "exposicao-arquivos",
    label: "Exposição de Arquivos & Segredos",
    category: "PREVENÇÃO",
    summary: "Verifica se arquivos de configuração, logs, backups ou chaves ficaram públicos por engano.",
    nameTemplate: (target) => `Checagem de Exposição — ${target}`,
    descriptionTemplate: (target) =>
      `Auditoria preventiva de exposição acidental em ${target}. Conferir se arquivos sensíveis de configuração, repositórios públicos, logs, source maps ou chaves de API aparecem acessíveis no front-end ou em rotas públicas.`,
    goalTemplate: (target) =>
      `Verificar de forma não destrutiva se o domínio autorizado ${target} expõe acidentalmente arquivos de configuração, backups, logs, source maps ou chaves no código público, registrando apenas os caminhos encontrados e orientações claras para restringir o acesso.`,
  },
  {
    id: "autenticacao-acesso",
    label: "Autenticação & Controle de Acesso",
    category: "ACESSO",
    summary: "Revisa proteção de rotas administrativas, gestão de sessões, cookies e permissões.",
    nameTemplate: (target) => `Revisão de Acesso — ${target}`,
    descriptionTemplate: (target) =>
      `Avaliação dos mecanismos de autenticação, autorização e proteção de áreas restritas em ${target}, utilizando exclusivamente contas de teste autorizadas e sem modificar registros de produção.`,
    goalTemplate: (target) =>
      `Auditar os controles de autenticação, proteção de rotas administrativas e gestão de sessões/cookies no sistema autorizado ${target}, identificando fragilidades de controle de acesso ou falta de proteção em endpoints restritos e gerando um relatório objetivo de correções.`,
  },
  {
    id: "validacao-entradas",
    label: "Validação de Formulários & Entradas",
    category: "APLICAÇÃO",
    summary: "Avalia sanitização de parâmetros, validação de formulários e tratamento seguro de erros.",
    nameTemplate: (target) => `Validação de Entradas — ${target}`,
    descriptionTemplate: (target) =>
      `Verificação defensiva de validação e sanitização de campos de formulário, query strings e parâmetros de API em ${target}, garantindo que entradas inesperadas sejam tratadas com segurança.`,
    goalTemplate: (target) =>
      `Avaliar de forma controlada e não destrutiva como formulários, parâmetros e APIs do ambiente autorizado ${target} validam e sanitizam entradas do usuário, identificando falhas de validação ou vazamento de mensagens de erro internas sem modificar nem extrair registros reais.`,
  },
  {
    id: "mapeamento-apis",
    label: "Mapeamento de Superfície & APIs",
    category: "INVENTÁRIO",
    summary: "Levanta rotas públicas, subdomínios, endpoints de API e serviços ativos no escopo.",
    nameTemplate: (target) => `Mapeamento de Ativos — ${target}`,
    descriptionTemplate: (target) =>
      `Inventário técnico da superfície exposta de ${target}: mapear páginas, endpoints de API, documentação pública e serviços ativos estritamente dentro do domínio informado.`,
    goalTemplate: (target) =>
      `Mapear de forma organizada todos os endpoints públicos, rotas web, APIs e serviços ativos pertencentes exclusivamente ao escopo autorizado ${target}, gerando um inventário completo de ativos e apontando exposições desnecessárias que devem ser fechadas.`,
  },
  {
    id: "hardening-servidor",
    label: "Hardening & Cabeçalhos HTTP",
    category: "HARDENING",
    summary: "Checa CSP, HSTS, X-Frame-Options, TLS, versões de servidor e limites de requisição.",
    nameTemplate: (target) => `Revisão de Hardening — ${target}`,
    descriptionTemplate: (target) =>
      `Checklist de endurecimento (hardening) da infraestrutura web de ${target}: verificar cabeçalhos de segurança recomendados, TLS/SSL, cookies HttpOnly/Secure e exposição de versões de servidor.`,
    goalTemplate: (target) =>
      `Inspecionar a configuração de hardening do servidor autorizado ${target}, verificando presença e força dos cabeçalhos CSP, HSTS, X-Frame-Options, Referrer-Policy, flags de cookies e banners de versão expostos, entregando recomendações prontas para aplicar.`,
  },
];

function presetIcon(id: string) {
  switch (id) {
    case "exposicao-arquivos":
      return FileSearch;
    case "autenticacao-acesso":
      return Lock;
    case "mapeamento-apis":
      return Globe;
    case "hardening-servidor":
      return Sliders;
    case "validacao-entradas":
      return Sparkles;
    default:
      return ShieldCheck;
  }
}

export function ApolloTaskPresets({
  onSelect,
}: {
  readonly onSelect: (patch: { name: string; description: string; goal: string }) => void;
}) {
  const [targetInput, setTargetInput] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<string | null>(null);

  const resolvedTarget = targetInput.trim() || DEFAULT_TARGET;

  function applyPreset(preset: ApolloTaskPreset) {
    setSelectedId(preset.id);
    onSelect({
      name: preset.nameTemplate(resolvedTarget),
      description: preset.descriptionTemplate(resolvedTarget),
      goal: preset.goalTemplate(resolvedTarget),
    });
  }

  return (
    <div className="space-y-3 rounded-xl border border-primary/25 bg-primary/5 p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="flex items-center gap-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-primary">
            <Sparkles className="size-3.5" />
            Modelos Prontos de Auditoria
          </div>
          <p className="mt-0.5 text-muted-foreground text-xs">
            Informe seu domínio autorizado abaixo e clique em um modelo para preencher automaticamente Nome, Descrição e
            Objetivo (já acima de 80 caracteres).
          </p>
        </div>
      </div>

      <div className="grid gap-1.5">
        <Label htmlFor="apollo-preset-target" className="font-mono text-[11px] text-foreground/90">
          Domínio / URL do ambiente autorizado (opcional)
        </Label>
        <Input
          id="apollo-preset-target"
          value={targetInput}
          onChange={(e) => setTargetInput(e.target.value)}
          placeholder="Ex.: https://meu-site.com.br"
          className="h-8 bg-background/80 font-mono text-xs"
        />
      </div>

      <div className="grid gap-2 sm:grid-cols-2">
        {APOLLO_TASK_PRESETS.map((preset) => {
          const Icon = presetIcon(preset.id);
          const active = selectedId === preset.id;
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset)}
              className={cn(
                "group flex flex-col items-start gap-1 rounded-lg border p-2.5 text-start transition",
                active
                  ? "border-primary bg-primary/15 shadow-sm shadow-primary/15"
                  : "border-primary/20 bg-background/70 hover:border-primary/50 hover:bg-primary/10",
              )}
            >
              <div className="flex w-full items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 font-medium text-xs text-foreground group-hover:text-primary">
                  <Icon className="size-3.5 shrink-0 text-primary" />
                  {preset.label}
                </span>
                {active ? (
                  <CheckCircle2 className="size-3.5 shrink-0 text-primary" />
                ) : (
                  <Badge
                    variant="outline"
                    className="border-primary/30 bg-primary/10 px-1.5 py-0 font-mono text-[9px] text-primary"
                  >
                    {preset.category}
                  </Badge>
                )}
              </div>
              <p className="text-[11px] leading-snug text-muted-foreground">{preset.summary}</p>
            </button>
          );
        })}
      </div>
    </div>
  );
}
