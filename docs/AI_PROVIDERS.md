# Provedores de IA & Controle de Custos — Olho de Zeus

## Provedores Suportados sem Alterar Código-Fonte
Configure e alterne provedores diretamente em **Sistema → Modelos LLM (`/system/llm`)**:
- **OpenAI** (`openai` / `openai-responses`)
- **Anthropic Claude** (`anthropic`)
- **Google Gemini** (via endpoint OpenAI-compatible oficial `https://generativelanguage.googleapis.com/v1beta/openai/`)
- **DeepSeek** (via endpoint oficial `https://api.deepseek.com`)
- **OpenRouter** (via endpoint oficial `https://openrouter.ai/api/v1`)
- **Ollama / Modelos Locais** (`ollama`, sem necessidade de chave de API)

## Segurança de Credenciais
- Todas as chaves de API ficam criptografadas em repouso na tabela `llm_profiles` no PostgreSQL.
- Nenhuma chave é enviada ao frontend, gravada em logs ou incluída em relatórios.
- O módulo **Operações → Consumo & Custos IA (`/operations`)** lê tokens reais diretamente de `llm_usage`. Custos em USD são calculados apenas quando você preenche os valores oficiais no perfil LLM — preços nunca são inventados.
