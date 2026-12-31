export interface PageGuide {
  readonly prefix: string;
  readonly badge: string;
  readonly title: string;
  readonly subtitle: string;
  readonly summary: string;
  readonly steps: readonly string[];
  readonly tip: string;
  readonly showToolCatalog?: boolean;
  readonly showAgentRoles?: boolean;
  readonly showQuickstart?: boolean;
}

export interface BuiltinToolGuide {
  readonly name: string;
  readonly category: "Reconhecimento" | "Scanner Web" | "Testes de Injeção" | "Automação" | "Análise";
  readonly summary: string;
  readonly whenUsed: string;
}

export interface AgentRoleGuide {
  readonly name: string;
  readonly role: string;
  readonly description: string;
}

export const BUILTIN_TOOLS_CATALOG: readonly BuiltinToolGuide[] = [
  {
    name: "Nmap",
    category: "Reconhecimento",
    summary: "Mapeia portas abertas, serviços ativos e versões de software expostos no servidor alvo.",
    whenUsed: "No início da auditoria para entender a superfície de rede do alvo autorizado.",
  },
  {
    name: "Subfinder",
    category: "Reconhecimento",
    summary: "Descobre subdomínios associados ao domínio principal de forma passiva e rápida.",
    whenUsed: "Para mapear ambientes, APIs ou painéis em subdomínios dentro do escopo.",
  },
  {
    name: "HTTPX",
    category: "Reconhecimento",
    summary: "Verifica quais URLs respondem via HTTP/HTTPS, identifica status, títulos e tecnologias.",
    whenUsed: "Logo após descobrir hosts/subdomínios para filtrar o que está realmente ativo.",
  },
  {
    name: "Katana",
    category: "Reconhecimento",
    summary: "Crawler web moderno que percorre páginas e JavaScript para encontrar rotas e endpoints ocultos.",
    whenUsed: "Para descobrir APIs, formulários e caminhos internos da aplicação web.",
  },
  {
    name: "BBOT",
    category: "Reconhecimento",
    summary: "Orquestrador recursivo de reconhecimento que cruza DNS, certificados SSL, tecnologias e parâmetros.",
    whenUsed: "Em mapeamentos completos de superfície de ataque e descoberta de ativos.",
  },
  {
    name: "Nuclei",
    category: "Scanner Web",
    summary: "Executa milhares de templates verificados para detectar falhas conhecidas, CVEs e arquivos expostos.",
    whenUsed: "Para checar rapidamente configurações inseguras, exposições (.env, .git) e falhas conhecidas.",
  },
  {
    name: "FFUF",
    category: "Scanner Web",
    summary: "Fuzzer de alta velocidade para testar diretórios, arquivos e parâmetros usando wordlists embutidas.",
    whenUsed: "Para localizar rotas administrativas, backups ou parâmetros não documentados.",
  },
  {
    name: "Dalfox",
    category: "Testes de Injeção",
    summary: "Analisador especializado em identificar pontos vulneráveis a Cross-Site Scripting (XSS).",
    whenUsed: "Quando parâmetros refletidos ou formulários são encontrados nas páginas web.",
  },
  {
    name: "SQLMap",
    category: "Testes de Injeção",
    summary: "Ferramenta automatizada para detectar e validar falhas de SQL Injection em parâmetros e APIs.",
    whenUsed: "Ao identificar parâmetros que interagem diretamente com bancos de dados.",
  },
  {
    name: "Playwright (Browser)",
    category: "Automação",
    summary: "Navegador Chromium controlado pelo agente para interagir com SPAs, logins e fluxos reais.",
    whenUsed: "Em aplicações modernas em React/Next/Vue que precisam de execução real de JavaScript.",
  },
  {
    name: "Proxy Gravador (:8788)",
    category: "Análise",
    summary: "Intercepta e registra requisições e respostas HTTP/HTTPS como prova real de cada achado.",
    whenUsed: "Automaticamente durante as tarefas para vincular evidências verificáveis aos relatórios.",
  },
  {
    name: "Python & Scripts",
    category: "Automação",
    summary: "Interpretador isolado dentro do sandbox do worker para validações customizadas e parsers.",
    whenUsed: "Quando o agente precisa testar lógica específica de API, tokens JWT ou fluxos encadeados.",
  },
];

export const AGENTS_ROLE_GUIDE: readonly AgentRoleGuide[] = [
  {
    name: "Goal Decomposer",
    role: "Decompositor de Objetivos",
    description: "Quebra o objetivo principal da auditoria em metas claras e verificáveis.",
  },
  {
    name: "Planner",
    role: "Planejador Estratégico",
    description: "Lê os grafos de ativos e exploração e decide qual próxima frente testar sem repetir trabalho.",
  },
  {
    name: "Worker",
    role: "Executor em Sandbox",
    description: "Assume uma frente específica, roda as ferramentas reais em container isolado e registra fatos.",
  },
  {
    name: "Main",
    role: "Coordenador / Chat",
    description: "Interage diretamente com você no Chat e auxilia na condução manual das análises.",
  },
  {
    name: "Penetration Testing",
    role: "Especialista de Auditoria",
    description: "Focado em metodologias práticas de auditoria web, APIs, autenticação e controle de acesso.",
  },
  {
    name: "Report writer",
    role: "Redator de Relatórios",
    description: "Organiza vulnerabilidades comprovadas com evidências, impacto e recomendações de correção.",
  },
  {
    name: "Vulnerability Retest",
    role: "Revalidador de Correções",
    description: "Reexecuta testes de uma falha específica após o ajuste para confirmar se foi corrigida.",
  },
  {
    name: "Auto",
    role: "Assistente Geral",
    description: "Atua em fluxos auxiliares e automações configuradas no console.",
  },
];

export const PAGE_GUIDES: readonly PageGuide[] = [
  {
    prefix: "/central-tarefas",
    badge: "NOVA TAREFA",
    title: "Central de Tarefas & Execução Unificada",
    subtitle: "Crie tarefas manuais, inteligentes ou personalizadas usando todas as ferramentas registradas, sem cadastros comerciais.",
    summary:
      "Unifica o registro central de ferramentas, seleção dinâmica de ativos (URL, domínio, IP, MAC, máquina, SSID, BSSID, app, arquivo, repositório ou lab), autorização direta no formulário e painel de execução em tempo real.",
    steps: [
      "Escolha a modalidade: Manual, Inteligente (IA seleciona) ou Personalizada (IA ordena o fluxo).",
      "Informe o tipo e endereço do ativo autorizado e confirme a declaração direta de autorização.",
      "Acompanhe progresso, logs reais, achados e análise IA no painel ao lado.",
    ],
    tip: "Novas ferramentas integradas no backend aparecem automaticamente no Registro Central desta tela.",
  },
  {
    prefix: "/links",
    badge: "LINKS",
    title: "Gerenciamento de Links",
    subtitle: "Gere e revogue links temporários para relatórios, resultados de auditorias, painéis e ambientes autorizados.",
    summary:
      "Centraliza links compartilháveis com expiração automática, contador de acesso e revogação imediata, integrado também ao gerenciador oficial de túneis ngrok.",
    steps: [
      "Escolha a finalidade (relatório, resultado de auditoria, aplicação aprovada ou laboratório).",
      "Informe o ID ou referência e o tempo de expiração em horas.",
      "Revogue o link imediatamente assim que não for mais necessário.",
    ],
    tip: "Para publicar uma aplicação local via HTTPS público com SDK oficial ngrok-go, clique em Abrir Túneis ngrok.",
  },
  {
    prefix: "/osint-ngrok",
    badge: "OSINT & NGROK",
    title: "Central OSINT, ngrok Oficial & OAuth",
    subtitle: "Pesquisas autorizadas de exposição digital (Sherlock/Maigret), túneis HTTPS via SDK ngrok-go e OAuth 2.0 oficial.",
    summary:
      "Reúne pesquisas públicas autorizadas de nomes de usuário/marcas com análise IA de falsos positivos, exposição segura apenas de aplicações locais pré-aprovadas via SDK oficial ngrok-go e consentimento OAuth oficial.",
    steps: [
      "Na aba Central OSINT, informe o username da marca e a finalidade autorizada para pesquisar perfis públicos reais.",
      "Na aba Gerenciador ngrok, configure seu authtoken oficial, aprove uma aplicação local e publique o link HTTPS com expiração.",
      "Na aba OAuth, cadastre Client ID e Client Secret oficiais para fluxos com consentimento explícito.",
    ],
    tip: "Por política de segurança, o gerenciador ngrok bloqueia páginas de phishing, captura de credenciais e serviços não aprovados.",
  },
  {
    prefix: "/wifi-forensics",
    badge: "WI-FI & FORENSE",
    title: "Segurança Wi-Fi & Forense Digital",
    subtitle: "Detecção defensiva de Evil Twin / SSID duplicado (Kismet) e análise forense real de PCAP, Suricata e Zeek.",
    summary:
      "Monitora redes Wi-Fi autorizadas contra pontos de acesso suspeitos ou downgrades de criptografia e realiza ingestão forense com cadeia de custódia SHA-256 para PCAP/Wireshark, Suricata eve.json e logs Zeek.",
    steps: [
      "Cadastre seus SSIDs/BSSIDs legítimos em Redes Autorizadas (Baseline).",
      "Sincronize um sensor Kismet em host Linux ou valide regras em Laboratório Controlado [LAB].",
      "Envie arquivos .pcap, eve.json ou logs Zeek na aba Forense Digital e acione a correlação por IA.",
    ],
    tip: "No Docker Desktop/Windows não há adaptador Wi-Fi em modo monitor; o painel informa essa limitação de hardware de forma transparente.",
  },
  {
    prefix: "/central-ia",
    badge: "CÉREBRO IA",
    title: "Central de Auditoria Inteligente",
    subtitle: "Gere planos não destrutivos com IA real, converse em contexto isolado por cliente e gere guias de correção.",
    summary:
      "Integra o provedor de IA ativo do Olho de Zeus diretamente aos clientes, ativos autorizados e estado real das ferramentas — sempre exigindo aprovação humana antes de executar.",
    steps: [
      "Cadastre o cliente, contrato e ativo autorizado em Clientes & Contratos.",
      "Escolha a categoria e o objetivo para a IA gerar um plano estruturado sem inventar resultados.",
      "Aprove o plano ou use o Chat Isolado por Cliente e o Assistente de Correções.",
    ],
    tip: "As chaves de API permanecem criptografadas no backend e nunca aparecem no frontend ou relatórios.",
  },
  {
    prefix: "/clients",
    badge: "MULTI-TENANT",
    title: "Clientes, Contratos & Ativos",
    subtitle: "Isolamento completo por cliente, contratos formais, parada emergencial, portal e relatórios multi-formato.",
    summary:
      "Centraliza empresas atendidas, termos de autorização, limites de requisições, botão de parada emergencial, fila de retestes e exportação em HTML/PDF, JSON, CSV e SARIF.",
    steps: [
      "Cadastre a empresa cliente e defina o prazo de retenção LGPD.",
      "Registre o contrato/autorização formal e os ativos permitidos.",
      "Gere o link isolado do Portal do Cliente ou exporte relatórios profissionais.",
    ],
    tip: "O botão PARADA EMERGENCIAL bloqueia o contrato, pausa ativos e cancela scans ativos imediatamente.",
  },
  {
    prefix: "/operations",
    badge: "OPERAÇÕES",
    title: "Custos IA, Monitoramento & Backups",
    subtitle: "Telemetria real de CPU/RAM/Disco/DB, consumo de tokens em llm_usage e backups verificados.",
    summary:
      "Acompanhe recursos reais da infraestrutura, defina limites diários e mensais de tokens por orçamento e verifique backups com integridade SHA-256.",
    steps: [
      "Consulte CPU, memória, armazenamento e saúde do PostgreSQL na aba Infraestrutura Real.",
      "Defina limites de tokens e bloqueio por orçamento na aba Consumo & Custos IA.",
      "Execute os scripts oficiais de backup e verifique o hash SHA-256 registrado.",
    ],
    tip: "Os custos em USD só são estimados quando você informa o preço oficial no perfil LLM — nada é inventado.",
  },
  {
    prefix: "/security-center",
    badge: "SECURITY CENTER",
    title: "Olho de Zeus — Security Center",
    subtitle: "Gerencie integrações open source, autorizações formais, scanners reais, dispositivos e relatórios.",
    summary:
      "Central técnica do Olho de Zeus com verificação real de ferramentas (Nmap, Nuclei, MobSF, ZAP, Kismet, osquery, RustDesk), registro obrigatório de autorização de escopo, análise estática de APK, postura Linux/Windows e relatórios verificáveis.",
    steps: [
      "Confira na aba Motor Olho de Zeus quais ferramentas estão disponíveis neste ambiente.",
      "Cadastre o alvo formalmente em Autorizações (responsável, finalidade, referência e validade).",
      "Execute varreduras controladas nas abas Network, Web & API, Android ou Linux e exporte o relatório.",
    ],
    tip: "Qualquer operação fora de um alvo formalmente autorizado é bloqueada automaticamente e registrada nos logs imutáveis de auditoria.",
  },
  {
    prefix: "/dashboard",
    badge: "VISÃO GERAL",
    title: "Central de Comando",
    subtitle: "Acompanhe métricas de auditorias, achados verificados, consumo de IA e saúde do ambiente.",
    summary:
      "Aqui você tem o resumo em tempo real de todas as operações do Olho de Zeus: tarefas ativas, vulnerabilidades por severidade, cobertura de ativos e uso de tokens da sua API de IA.",
    steps: [
      "Conecte sua chave de IA em Modelos LLM (menu IA & Ferramentas).",
      "Crie uma nova auditoria em Tarefas definindo somente o domínio autorizado.",
      "Acompanhe os achados comprovados em Vulnerabilidades e valide o tráfego em Evidências.",
    ],
    tip: "Comece sempre conferindo se existe pelo menos um perfil de LLM ativo com sinal verde antes de iniciar uma tarefa.",
    showQuickstart: true,
  },
  {
    prefix: "/chat",
    badge: "INTERATIVO",
    title: "Chat com Agentes",
    subtitle: "Converse diretamente com a IA para tirar dúvidas, planejar auditorias ou analisar evidências.",
    summary:
      "Use o Chat no modo assistido (human-in-the-loop) para pedir explicações técnicas, revisar resultados encontrados ou conduzir análises pontuais junto com o agente.",
    steps: [
      "Inicie uma nova conversa selecionando o agente desejado.",
      "Descreva o contexto ou cole trechos de respostas/logs para análise.",
      "Acompanhe as chamadas de ferramentas e respostas em tempo real.",
    ],
    tip: "O Chat usa o perfil de LLM ativo por padrão — você pode alternar o modelo em System → LLM sem reiniciar o servidor.",
  },
  {
    prefix: "/function/tasks",
    badge: "OPERAÇÕES",
    title: "Tarefas de Auditoria",
    subtitle: "Crie, monitore, pause e acompanhe auditorias autônomas completas com agentes em sandbox.",
    summary:
      "Cada tarefa representa uma auditoria controlada. O Planejador divide o objetivo em hipóteses e os Workers executam ferramentas reais em containers isolados, gravando provas no banco.",
    steps: [
      "Clique em Nova Tarefa e informe o escopo exato do alvo autorizado.",
      "Escreva um objetivo claro com pelo menos 80 caracteres dizendo o que verificar.",
      "Escolha entre Modo Turbo (autônomo dentro do escopo) ou aprovação manual passo a passo.",
    ],
    tip: "Use sempre escopo estrito (somente seu domínio/ambiente autorizado) para evitar que os agentes testem integrações de terceiros.",
  },
  {
    prefix: "/function/findings",
    badge: "RESULTADOS",
    title: "Vulnerabilidades & Achados",
    subtitle: "Consulte falhas encontradas, evidências reais, severidade e reteste após corrigir.",
    summary:
      "Centraliza todas as vulnerabilidades e exposições descobertas. Achados marcados como Verified possuem requisição e resposta HTTP reais vinculadas como prova.",
    steps: [
      "Filtre primeiro por severidade (Crítica / Alta) e status Verified.",
      "Abra um achado para ler a evidência exata, o impacto e como corrigir no código.",
      "Após corrigir seu sistema, clique em Retest para confirmar automaticamente a correção.",
    ],
    tip: "Exporte o relatório técnico diretamente desta tela para documentar as correções aplicadas.",
  },
  {
    prefix: "/function/assets",
    badge: "INVENTÁRIO",
    title: "Grafo de Ativos",
    subtitle: "Visualize domínios, subdomínios, IPs, portas e endpoints mapeados automaticamente.",
    summary:
      "Mantém uma base unificada de tudo o que existe no ambiente auditado, mostrando quais ativos já foram testados e quais ainda estão descobertos.",
    steps: [
      "Selecione a empresa/projeto no topo da barra lateral para filtrar os ativos.",
      "Use a busca para localizar subdomínios, serviços ou rotas específicas.",
      "Clique em um ativo para ver quais tarefas e achados estão ligados a ele.",
    ],
    tip: "O grafo de cobertura ajuda a enxergar rapidamente áreas do seu sistema que ainda não passaram por verificação.",
  },
  {
    prefix: "/function/sync",
    badge: "INTEGRAÇÃO",
    title: "Sincronização de Ativos",
    subtitle: "Importe inventários externos (como ScopeSentry) para alimentar o grafo de ativos.",
    summary:
      "Permite importar listas já existentes de domínios, subdomínios, IPs e serviços para que os agentes comecem a auditoria com o mapa pronto.",
    steps: [
      "Informe o endereço e a chave de API do seu servidor ScopeSentry.",
      "Selecione o projeto ou tarefa que deseja importar.",
      "Clique em importar para mesclar os ativos ao escopo da empresa atual.",
    ],
    tip: "Opcional — se você não usa ScopeSentry, o Olho de Zeus descobre os ativos automaticamente durante as tarefas.",
  },
  {
    prefix: "/function/workspace",
    badge: "ARQUIVOS",
    title: "Workspace das Tarefas",
    subtitle: "Explore arquivos, relatórios intermediários e saídas geradas pelos agentes.",
    summary:
      "Cada tarefa possui uma área isolada onde os agentes salvam saídas de scanners, scripts auxiliares e evidências coletadas durante a execução.",
    steps: [
      "Navegue pelas pastas de cada tarefa para inspecionar arquivos gerados.",
      "Abra ou baixe relatórios, wordlists e resultados brutos das ferramentas.",
      "Use estes arquivos como apoio ao investigar uma falha no código.",
    ],
    tip: "Os agentes rodam sem privilégio de root e isolados das chaves internas do painel.",
  },
  {
    prefix: "/function/traffic",
    badge: "EVIDÊNCIAS",
    title: "Tráfego HTTP Gravado",
    subtitle: "Inspecione e reenvie requisições e respostas capturadas pelo proxy (:8788).",
    summary:
      "Guarda o histórico completo das requisições HTTP/HTTPS trocadas durante a auditoria, permitindo auditar cabeçalhos, corpos, cookies e repetir requisições com segurança.",
    steps: [
      "Filtre por host, método HTTP, status (ex.: 200, 403, 500) ou tarefa.",
      "Clique em uma requisição para ver cabeçalhos e corpo completos.",
      "Use o Replay para reproduzir um cenário específico e validar correções.",
    ],
    tip: "Os achados comprovados apontam diretamente para as entradas gravadas aqui.",
  },
  {
    prefix: "/function/browser",
    badge: "NAVEGADOR",
    title: "Navegador Compartilhado",
    subtitle: "Acompanhe o navegador automatizado ao vivo e assuma o controle para logins ou 2FA.",
    summary:
      "Quando habilitado (`ARTEX_SHARED_BROWSER=true`), permite visualizar o Chromium em tempo real e intervir manualmente em telas de login, MFA ou verificações interativas.",
    steps: [
      "Habilite ARTEX_SHARED_BROWSER=true no .env caso precise de visualização ao vivo.",
      "Quando o agente pausar pedindo login manual, clique em Assumir Controle (Take over).",
      "Finalize a autenticação e devolva o controle para o agente continuar na mesma sessão.",
    ],
    tip: "Mesmo desligado por padrão, os workers já possuem Playwright embutido para renderizar páginas modernas.",
  },
  {
    prefix: "/function/commands",
    badge: "EXECUÇÃO",
    title: "Histórico de Ferramentas",
    subtitle: "Veja todos os comandos executados pelos workers, códigos de saída e tempo de execução.",
    summary:
      "Registra de forma transparente cada comando executado pelas ferramentas internas (Nmap, Nuclei, HTTPX, FFUF, SQLMap, etc.) para auditoria completa do que o agente fez.",
    steps: [
      "Filtre por tarefa ou ferramenta para revisar exatamente o que foi executado.",
      "Clique em uma execução para ver a linha de comando e a saída completa.",
      "Use o catálogo abaixo para entender o papel de cada ferramenta usada.",
    ],
    tip: "Todas as execuções acontecem dentro de containers descartáveis (sandbox) sem acesso ao seu Windows.",
    showToolCatalog: true,
  },
  {
    prefix: "/function/llm-records",
    badge: "AUDITORIA IA",
    title: "Registros da IA (LLM)",
    subtitle: "Monitore cada chamada feita ao modelo de IA, tokens consumidos e tempo de resposta.",
    summary:
      "Permite auditar o raciocínio completo da IA, verificar custos em tokens e diagnosticar eventuais limites de taxa (rate limit) da sua API.",
    steps: [
      "Acompanhe o volume de tokens de entrada, saída e cache por chamada.",
      "Clique em um registro para inspecionar o contexto enviado e a decisão da IA.",
      "Use esses dados para ajustar o modelo ideal (econômico vs avançado).",
    ],
    tip: "Modelos rápidos como gpt-4.1-mini ou deepseek-chat reduzem drasticamente o custo por auditoria.",
  },
  {
    prefix: "/system/llm",
    badge: "INTELIGÊNCIA",
    title: "Modelos & Chaves LLM",
    subtitle: "Cadastre, teste, ative ou remova suas APIs de IA diretamente pelo painel.",
    summary:
      "Aqui você gerencia todas as chaves de API (OpenAI, DeepSeek, Anthropic, Gemini, OpenRouter ou Ollama) com criptografia em repouso no banco — sem precisar editar arquivos.",
    steps: [
      "Clique em + para adicionar um provedor e cole sua chave de API.",
      "Escolha o modelo (ex.: gpt-4.1-mini, gpt-4o, deepseek-chat) e clique em Testar.",
      "Salve e marque a estrela no card para definir o perfil ativo padrão.",
    ],
    tip: "Você pode cadastrar várias chaves temporárias e alternar ou apagar qualquer uma em 1 clique.",
  },
  {
    prefix: "/system/agents",
    badge: "EQUIPE DE IA",
    title: "Agentes Especialistas",
    subtitle: "Entenda o papel de cada agente e personalize prompts ou modelos individuais.",
    summary:
      "O Olho de Zeus trabalha como uma equipe coordenada de 8 agentes especializados. Todos herdam automaticamente o perfil de LLM ativo, mas você pode atribuir modelos específicos a cada papel.",
    steps: [
      "Confira na lista abaixo a função exata de cada um dos 8 agentes.",
      "Deixe o modelo em 'Seguir tarefa' para usar sempre o perfil ativo padrão.",
      "Se desejar, clique em um agente para ajustar instruções ou vincular um modelo próprio.",
    ],
    tip: "Para economizar créditos, você pode usar um modelo mais forte no Planner e um mais econômico no Worker.",
    showAgentRoles: true,
  },
  {
    prefix: "/system/skills",
    badge: "PLAYBOOKS",
    title: "Skills & Metodologias",
    subtitle: "Gerencie guias e playbooks técnicos que orientam o comportamento dos agentes.",
    summary:
      "Skills são manuais estruturados que ensinam aos agentes fluxos específicos (ex.: auditoria de APIs, análise de JWT, revisão de permissões), garantindo testes mais organizados.",
    steps: [
      "Explore as skills embutidas já prontas para uso.",
      "Crie novas skills com checklists específicos da arquitetura do seu projeto.",
      "Ative ou desative skills conforme o tipo de auditoria desejada.",
    ],
    tip: "Criar uma skill com o padrão das suas APIs ajuda a IA a encontrar falhas de regra de negócio com mais precisão.",
  },
  {
    prefix: "/system/tools",
    badge: "ARSENAL",
    title: "Ferramentas & Scripts",
    subtitle: "Conheça todas as ferramentas de segurança embutidas e adicione scripts customizados.",
    summary:
      "Além das ferramentas profissionais já pré-instaladas no container (Nmap, Nuclei, HTTPX, Subfinder, Katana, FFUF, Dalfox, SQLMap, BBOT, Playwright), você pode criar ferramentas próprias em Python ou HTTP.",
    steps: [
      "Consulte o catálogo interativo abaixo para entender o que cada ferramenta faz.",
      "Ative ou desative ferramentas conforme o nível de profundidade da auditoria.",
      "Crie ferramentas customizadas se precisar consultar APIs internas do seu projeto.",
    ],
    tip: "Não precisa instalar nada manualmente: todas as ferramentas principais já vêm prontas e verificadas por hash SHA-256.",
    showToolCatalog: true,
  },
  {
    prefix: "/system/mcp",
    badge: "EXTENSÕES",
    title: "Servidores MCP",
    subtitle: "Conecte servidores Model Context Protocol externos para expandir os agentes.",
    summary:
      "Permite plugar integrações externas padronizadas via MCP (HTTP ou SSE) para dar novas capacidades aos agentes durante as tarefas.",
    steps: [
      "Adicione o endpoint MCP (Streamable HTTP ou SSE) e o token se necessário.",
      "Teste a descoberta de ferramentas expostas pelo servidor.",
      "Ative o servidor para disponibilizar essas ferramentas nas tarefas.",
    ],
    tip: "O servidor MCP de navegador (Playwright) já vem configurado automaticamente no ambiente.",
  },
  {
    prefix: "/system/intercept/assets",
    badge: "CONTROLE",
    title: "Interceptação por Ativo",
    subtitle: "Defina regras de permissão ou bloqueio específicas para determinados domínios/IPs.",
    summary:
      "Garante que ambientes sensíveis (como produção ou subdomínios críticos) nunca recebam comandos não autorizados ou exijam aprovação humana antes de qualquer teste.",
    steps: [
      "Cadastre domínios ou padrões que devem ser bloqueados ou exigir confirmação.",
      "Defina a ação (Bloquear ou Pedir Aprovação).",
      "Mantenha ambientes críticos protegidos mesmo quando o Modo Turbo estiver ligado.",
    ],
    tip: "Regras de bloqueio (Deny) sempre têm prioridade máxima sobre o Modo Turbo.",
  },
  {
    prefix: "/system/intercept/approvals",
    badge: "APROVAÇÕES",
    title: "Fila de Aprovações",
    subtitle: "Aprove ou recuse comandos e alvos que aguardam sua autorização manual.",
    summary:
      "Quando uma tarefa está com aprovação manual ativa (ou aciona uma regra de interceptação), o agente pausa e aguarda sua decisão explícita aqui.",
    steps: [
      "Revise o comando ou alvo solicitado pelo agente antes de decidir.",
      "Clique em Aprovar para liberar a execução ou Bloquear para barrar.",
      "Acompanhe o histórico completo de todas as decisões registradas.",
    ],
    tip: "Um selo numérico aparece automaticamente no menu lateral sempre que houver uma aprovação pendente.",
  },
  {
    prefix: "/system/intercept",
    badge: "GUARDRAILS",
    title: "Regras de Interceptação",
    subtitle: "Configure freios de segurança por comando, texto ou expressão regular.",
    summary:
      "Controla quais comandos os agentes podem rodar livremente, quais exigem sua aprovação humana e quais devem ser bloqueados permanentemente.",
    steps: [
      "Crie regras por prefixo de comando (ex.: impedir comandos destrutivos).",
      "Defina se a regra pede aprovação humana ou bloqueia direto.",
      "Ative ou desative regras rapidamente pelo interruptor de cada item.",
    ],
    tip: "Excelente para manter total governança ao auditar ambientes reais próprios.",
  },
  {
    prefix: "/system/notify",
    badge: "ALERTAS",
    title: "Notificações",
    subtitle: "Receba avisos automáticos quando tarefas terminarem ou encontrarem achados críticos.",
    summary:
      "Configure webhooks ou canais de alerta para ser avisado imediatamente quando uma vulnerabilidade alta/crítica for confirmada ou quando uma tarefa concluir.",
    steps: [
      "Adicione um canal de notificação (Webhook, Slack, Discord, Telegram, etc.).",
      "Escolha quais eventos disparam alertas (ex.: achado crítico, fim de tarefa).",
      "Envie uma notificação de teste para validar a entrega.",
    ],
    tip: "Ideal para auditorias longas para você não precisar ficar olhando a tela o tempo todo.",
  },
  {
    prefix: "/system/chat-bridge",
    badge: "AUTOMAÇÃO",
    title: "Integrações de Chat Bot",
    subtitle: "Opere o Olho de Zeus e aprove comandos diretamente por aplicativos de mensagem.",
    summary:
      "Conecta o console a bots de chat autorizados para acompanhar tarefas e clicar em Aprovar/Bloquear pelo celular.",
    steps: [
      "Cadastre o token do bot e restrinja estritamente aos seus IDs de chat autorizados.",
      "Ative a ponte e teste o recebimento de status.",
      "Use apenas com chats privados autorizados.",
    ],
    tip: "Por segurança, somente os IDs na lista de permissão conseguem interagir com o console.",
  },
  {
    prefix: "/system/logs",
    badge: "DIAGNÓSTICO",
    title: "Logs do Sistema",
    subtitle: "Acompanhe eventos internos do servidor, conexões do runner e diagnósticos em tempo real.",
    summary:
      "Exibe o fluxo de logs do backend do Olho de Zeus para acompanhar inicialização, estado dos workers, erros de API LLM e saúde da plataforma.",
    steps: [
      "Use esta tela se alguma tarefa pausar ou se uma chave de API retornar erro.",
      "Filtre por nível (INFO, WARN, ERROR) para ir direto ao ponto.",
      "Verifique se o runner e o isolamento aparecem saudáveis.",
    ],
    tip: "O console nunca expõe suas chaves de API ou tokens secretos nos logs.",
  },
  {
    prefix: "/system/settings",
    badge: "CONFIGURAÇÕES",
    title: "Configurações do Sistema",
    subtitle: "Ajuste workers simultâneos, retenção de tráfego, busca web e preferências globais.",
    summary:
      "Centraliza os ajustes operacionais do console: quantos agentes trabalham em paralelo, políticas de gravação de tráfego e integrações opcionais.",
    steps: [
      "Ajuste o número de workers concorrentes conforme a capacidade da sua API e PC.",
      "Configure opções de captura de tráfego e retenção de dados.",
      "Salve as alterações — novas tarefas já usam os parâmetros atualizados.",
    ],
    tip: "Para um primeiro teste econômico, 1 ou 2 workers simultâneos são ideais.",
  },
];

export function resolvePageGuide(pathname: string): PageGuide {
  const normalized = pathname.replace(/\/+$/, "") || "/";
  const match = PAGE_GUIDES.find((g) => normalized === g.prefix || normalized.startsWith(`${g.prefix}/`));
  return match ?? PAGE_GUIDES[0];
}
