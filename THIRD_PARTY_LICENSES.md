# THIRD_PARTY_LICENSES — Olho de Zeus (Baseado em ARTEX)

Este documento registra as licenças, repositórios oficiais, obrigações legais e formas de integração dos projetos open source avaliados e integrados na plataforma **Olho de Zeus**. Nenhum aviso legal ou arquivo `LICENSE` original é removido.

## Plataforma Base

| Projeto | Repositório Oficial | Versão Base | Licença | Obrigações Legais & Uso Comercial |
| --- | --- | --- | --- | --- |
| **ARTEX** | https://github.com/baarai/artex | `0.7.2` (upstream preserved) | **AGPL-3.0** | Uso comercial permitido; modificações e serviços oferecidos em rede devem disponibilizar o código-fonte correspondente sob AGPL-3.0 e preservar créditos e `LICENSE`. |

## As 16 Ferramentas Open Source Oficiais Avaliadas

| # | Ferramenta | Repositório Oficial | Licença | Forma de Integração | Compatibilidade Comercial & Notas |
| --- | --- | --- | --- | --- | --- |
| 1 | **ARTEX** | https://github.com/baarai/artex | AGPL-3.0 | Core nativo Go/Next.js/PG | Copyleft forte em rede (AGPL-3.0). |
| 2 | **OWASP ZAP** | https://github.com/zaproxy/zaproxy | Apache-2.0 | Sidecar Docker / API REST | Compatível; manter aviso Apache-2.0. |
| 3 | **Nuclei & Templates** | https://github.com/projectdiscovery/nuclei | MIT | CLI nativo no container | Compatível; manter aviso MIT. |
| 4 | **Nikto** | https://github.com/sullo/nikto | GPL-2.0 | CLI / Container isolado | Executar como processo/container separado para evitar vinculação direta. |
| 5 | **Wapiti** | https://github.com/wapiti-scanner/wapiti | GPL-2.0 | CLI / Container isolado | Executar como processo/container separado. |
| 6 | **OpenVAS / Greenbone** | https://github.com/greenbone/openvas-scanner | GPL-2.0 / AGPL-3.0 | Stack externa dedicada + API | Comunidade gratuita; feeds corporativos exigem licença comercial Greenbone. |
| 7 | **Trivy** | https://github.com/aquasecurity/trivy | Apache-2.0 | Sidecar server (`docker-compose.seclab.yml`) | Compatível; manter aviso Apache-2.0. |
| 8 | **Gitleaks** | https://github.com/gitleaks/gitleaks | MIT | CLI / Container isolado | Compatível; mascaramento obrigatório de segredos. |
| 9 | **Semgrep** | https://github.com/semgrep/semgrep | LGPL-2.1 | CLI / Container isolado | Motor OSS é LGPL-2.1; recursos Semgrep Pro/AppSec Platform são comerciais (não assumidos gratuitos). |
| 10 | **Opengrep** | https://github.com/opengrep/opengrep | LGPL-2.1 | CLI / Container isolado | Alternativa comunitária open source ao Semgrep. |
| 11 | **testssl.sh** | https://github.com/testssl/testssl.sh | GPL-2.0 | CLI / Container isolado | Executar como processo isolado. |
| 12 | **OSV-Scanner** | https://github.com/google/osv-scanner | Apache-2.0 | CLI / Container isolado | Compatível; consulta base aberta OSV.dev. |
| 13 | **Grype** | https://github.com/anchore/grype | Apache-2.0 | CLI / Container isolado | Compatível; manter aviso Apache-2.0. |
| 14 | **DefectDojo** | https://github.com/DefectDojo/django-DefectDojo | BSD-3-Clause | Serviço externo via API v2 | Compatível; manter aviso BSD-3-Clause. |
| 15 | **Wazuh** | https://github.com/wazuh/wazuh | GPL-2.0 | Cluster externo via API | Componente defensivo SIEM/XDR; nunca tratado como ferramenta de ataque. |
| 16 | **SecureCodeBox** | https://github.com/secureCodeBox/secureCodeBox | Apache-2.0 | Orquestrador Kubernetes | Requer cluster K8s; incompatível com Docker Compose puro. |

## Ferramentas Complementares do Security Center

| Ferramenta | Repositório Oficial | Licença | Forma de Integração |
| --- | --- | --- | --- |
| **Nmap** | https://github.com/nmap/nmap | NPSL | CLI nativo (uso interno autorizado; redistribuição comercial de pacotes modificados sujeita à NPSL). |
| **HTTPX** | https://github.com/projectdiscovery/httpx | MIT | CLI nativo no container. |
| **MobSF** | https://github.com/MobSF/Mobile-Security-Framework-MobSF | GPL-3.0 | Sidecar Docker via API REST. |
| **Kismet** | https://github.com/KismetWireless/kismet | GPL-2.0 | Serviço externo em host Linux com placa Wi-Fi monitor. |
| **Wireshark / tshark** | https://gitlab.com/wireshark/wireshark | GPL-2.0 | CLI opcional em host Linux. |
| **osquery** | https://github.com/osquery/osquery | Apache-2.0 / GPL-2.0 | Agente opcional em endpoints autorizados. |
| **JADX** | https://github.com/skylot/jadx | Apache-2.0 | CLI opcional para descompilação Android. |
| **Apktool** | https://github.com/iBotPeaches/Apktool | Apache-2.0 | CLI opcional para recursos Android. |
| **RustDesk / Server** | https://github.com/rustdesk/rustdesk-server | AGPL-3.0 | Sidecar Docker `hbbs`/`hbbr` com fluxo de consentimento explícito. |
| **Sherlock** | https://github.com/sherlock-project/sherlock | MIT | CLI oficial instalado em venv isolado (`/opt/osint-venv/bin/sherlock`) para pesquisa pública autorizada de marcas. |
| **Maigret** | https://github.com/soxoj/maigret | MIT | CLI oficial opcional para pesquisa OSINT complementar. |
| **ngrok-go SDK** | https://github.com/ngrok/ngrok-go | Apache-2.0 | SDK oficial Go (`golang.ngrok.com/ngrok v1.14.0`) para exposição HTTPS apenas de aplicações pré-aprovadas. |
| **Zeek** | https://github.com/zeek/zeek | BSD-3-Clause | Sensor externo em host Linux + parser nativo de logs Zeek (`conn.log`, `dns.log`, `notice.log`). |
| **Suricata** | https://github.com/OISF/suricata | GPL-2.0 | Sensor IDS externo em host Linux + parser nativo de `eve.json`. |
