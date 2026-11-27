# Solomon — Planejamento v0.3

> **Status:** Fases 0 a 3 concluídas (`solomon check`, painel com histórico e monitoramento ICMP com alertas). Próxima: Fase 4 (Zabbix na VM Ubuntu).
> **Criado em:** 2026-11-26 · **Última revisão:** 2026-11-26
> Este documento é a fonte da verdade da v0.3. Decisões novas entram aqui.

---

## 1. Visão

App de **Windows** que junta duas coisas numa única **central de operações** local:

1. **Monitoramento da rede de casa:** roteador, este PC e outros aparelhos por ICMP (e SNMP
   quando o aparelho suportar), com latência, perda, disponibilidade e alertas.
2. **Postura de segurança do PC:** cerca de 22 verificações de configuração do Windows
   (Defender, BitLocker, firewall, SMBv1, contas, updates...). Cada uma traz evidência com
   SHA-256, explicação em português simples e o passo a passo da correção.

Tudo aparece num painel no navegador, no estilo **sala de controle** (canvas de design, link
privado: https://claude.ai/artifact/UAdpQHmvV3j7xeNpxGqvKz). Os mesmos resultados são
enviados ao **Zabbix**, onde viram itens, gatilhos e alertas.

A frase da entrevista: *"Monitoro minha rede com Zabbix e escrevi uma ferramenta que envia o
estado de segurança do Windows para ele. Se alguém desliga o firewall, o alerta dispara em um
minuto."*

## 2. Decisões tomadas

| Tema | Decisão |
|---|---|
| Objetivo | **Portfólio** para vagas de Suporte N2, SysAdmin Jr, NOC e Monitoramento (ver roadmap de carreira). |
| Plataforma | **Windows 10/11 na v0.3.** A versão **Linux (Ubuntu) vem na v0.4**, depois que as Fases 0 a 4 estiverem prontas. O código da v0.3 já nasce preparado para ela (seção 15). |
| Linguagem | **Python 3.12.** Reaproveita a v0.2 e pratica "Python para automação", que está no roadmap. O AvaNet já mostra Go. |
| Privilégio | **Usuário padrão.** Toda verificação tenta primeiro um método sem admin. O que exigir admin aparece como "não verificado", nunca como aprovado. |
| Modo | **Somente leitura.** O Solomon nunca altera o sistema. A correção é mostrada e copiada, e quem executa é o usuário. Hardening automático fica para depois da v0.3. |
| Interface | Painel **web local** (`127.0.0.1`) aberto no navegador, igual ao AvaNet. A TUI sai. |
| Estilo | **Sala de controle**: escuro, denso, âmbar `#F0A030` sobre `#0B0E11`, IBM Plex Sans Condensed + IBM Plex Mono. Nada de minimalismo. |
| Dados | **100% locais** (SQLite). Sem conta, sem nuvem, sem telemetria. |
| Monitoramento corporativo | **Zabbix 7.0 LTS** em Docker Desktop (o Zabbix server não roda nativo no Windows). O Solomon e o Zabbix agent 2 rodam nativos. |
| Idioma | Interface e relatórios em **português**. README e código em **inglês** (padrão do roadmap para o GitHub). |
| Custo | **Zero.** |

## 3. O que muda em relação à v0.2

A v0.2 fica preservada na tag `v0.2-pentest` e não é apagada da história do git.

| Parte da v0.2 | Destino | Motivo |
|---|---|---|
| `core/evidence.py`, hashes SHA-256 | **Mantém** | É o diferencial do projeto. |
| `platform/base/subprocess.py` (`SafeSubprocess`) | **Mantém** | Execução segura, sem `shell=True`, com timeout. |
| `powershell_command()` com UTF-8 explícito | **Mantém** | Resolve o problema de acentuação no PowerShell. |
| `logging.py` com redação de segredos | **Mantém** | Continua útil (community SNMP, por exemplo). |
| `reporting.py` | **Reescreve** | A base serve, mas o HTML precisa do novo estilo e o JSON muda de formato. |
| `analysis/` (regras em classes Python) | **Removido na Fase 2** | Vira catálogo declarativo (seção 5). Cinco classes de 60 linhas viram 22 entradas TOML. |
| `analysis/health.py` | **Removido na Fase 2** | A nota contava categorias sem coleta como 100. A nova conta só o que foi verificado (seção 6). |
| `diagnostics/` (CPU, memória, processos...) | **Reduz** | Fica só o que alimenta verificações e a tela do host. |
| `pentest/`, `lab.py`, comando `demo` | **Remove** | Fora do foco. Fica na tag. |
| `tui/` | **Remove** | O visual escolhido não cabe em terminal. |
| `platform/linux/` | **Remove por ora** | Volta na v0.4 (seção 15), reescrito sobre o catálogo novo. |

## 4. Arquitetura

```
                ┌──────────────────────── Solomon (processo único) ────────────────────────┐
 PowerShell ──► │ checks/   catálogo TOML → coleta em lote → avaliação → nota e cobertura   │
 IcmpSendEcho ► │ monitor/  agendador → ICMP / SNMP → amostras → estados de alerta          │
 pysnmp ──────► │                                                                           │
                │ store/    SQLite: execuções, resultados, evidências, amostras, alertas     │
                │ web/      Starlette em 127.0.0.1 → telas Jinja + CSS próprio + SVG        │
                │ zabbix/   sender (trapper) + exportação de template                       │
                │ reporting/ relatório HTML e JSON                                          │
                └──────────────────────────────────────┬────────────────────────────────────┘
                                                       │ protocolo sender, porta 10051
                                          ┌────────────▼────────────┐
                                          │ Docker Desktop (WSL2)   │
                                          │ zabbix-server · web     │
                                          │ postgres                │
                                          └─────────────────────────┘
```

Estrutura de pastas:

```
src/solomon/
  core/        evidence.py, models.py (CheckResult, Host, Sample, Alert)
  checks/      schema.py, collector.py, engine.py, scoring.py
    catalog/   protecao.toml, sistema.toml, rede.toml, contas.toml, atualizacoes.toml
  monitor/     icmp.py, snmp.py, scheduler.py, alerts.py
  store/       db.py, migrations/
  web/         app.py, views.py, templates/, static/ (css, js)
  zabbix/      sender.py, template.py
  reporting/   html.py, json.py
  cli.py
deploy/zabbix/ docker-compose.yml, .env.example
tests/         unit/, fixtures/powershell/*.json
docs/          PLANEJAMENTO.md (este arquivo)
```

Dependências: `starlette`, `uvicorn` e `jinja2` (painel), `pysnmp` (fork mantido pela LeXtudio;
só na Fase 5). `tomllib` e `sqlite3` já vêm com o Python. **Decisão da Fase 2:** Starlette no lugar
do FastAPI, porque o painel não precisa da validação do Pydantic e fica mais leve (cerca de 46 MB de
RAM rodando). Nenhum recurso externo é carregado pelo navegador: o JavaScript é próprio (sem htmx)
e as fontes são as do Windows (Bahnschrift, Cascadia Mono, Consolas).

## 5. Catálogo de verificações

Cada verificação é uma entrada TOML. Adicionar uma nova não exige código Python:

Formato implementado (o catálogo real fica em `src/solomon/checks/catalog/*.toml`):

```toml
[[check]]
id = "WIN-DEF-002"
title = "Assinaturas do Defender atualizadas"
category = "protecao"          # protecao | sistema | atualizacoes | rede | contas
severity = "media"             # alta | media | baixa | info
platform = "windows"           # windows | linux (v0.4)
collector = "powershell"       # powershell | sh (v0.4)
collect = '''
$s = Get-SolomonCached 'mp' { try { Get-MpComputerStatus } catch { $null } }
if ($null -eq $s) { return [pscustomobject]@{ AMRunningMode = 'Unavailable' } }
[pscustomobject]@{ AMRunningMode = [string]$s.AMRunningMode; SignatureAgeDays = [int]$s.AntivirusSignatureAge }
'''
applicable_if = [{ field = "AMRunningMode", op = "eq", value = "Normal" }]
pass = [{ field = "SignatureAgeDays", op = "lte", value = 1 }]
warn = [{ field = "SignatureAgeDays", op = "lte", value = 3 }]
expected = "Assinaturas com no máximo 1 dia"
observed = "{SignatureAgeDays} dia(s) desde a última atualização"
why = "Assinaturas velhas não reconhecem ameaças recentes."
fix_steps = ["Abra Segurança do Windows › Proteção contra vírus e ameaças..."]
fix_command = "Update-MpSignature"
```

- **Avaliação:** `pass`, `warn` e `fail` são listas de condições (todas precisam valer), testadas
  nessa ordem; se nenhuma vale, usa `otherwise` (`fail` por padrão). Operadores: `eq`, `ne`, `in`,
  `not_in`, `lt`, `lte`, `gt`, `gte`. `defaults` cobre valores ausentes que têm padrão conhecido no
  Windows. Campo ausente sem padrão vira `NÃO VERIFICADO`.
- **Coleta em lote:** todas as verificações rodam num **único processo PowerShell**, passado por
  `-EncodedCommand` (sem arquivo temporário e sem política de execução). O executor divide em mais
  processos só se o script passar do limite da linha de comando do Windows. Cada bloco tem seu
  próprio `try/catch`, e resultados repetidos (status do Defender, portas, administradores) ficam
  em cache dentro do processo.
- **Estados:** `OK`, `ATENÇÃO`, `FALHA`, `NÃO VERIFICADO` (sem acesso ou sem dado), `N/A`
  (não se aplica, por exemplo Defender passivo com outro antivírus) e `ERRO`. Nunca existe
  "OK por falta de dado".
- **Garantia de somente leitura:** um teste reprova qualquer coleta que use verbos que alteram o
  sistema (`Set-`, `Remove-`, `Enable-`, `Invoke-WebRequest`...).

As 22 verificações, todas **sem admin**:

| ID | Verificação | Grav. | Método |
|---|---|---|---|
| WIN-DEF-001 | Antivírus em tempo real ativo | alta | `root/SecurityCenter2` (reconhece antivírus de qualquer fornecedor) |
| WIN-DEF-002 | Assinaturas do Defender | média | `Get-MpComputerStatus` (≤1 dia OK, ≤3 atenção; N/A se o Defender não é o ativo) |
| WIN-DEF-003 | Proteção contra adulteração | média | `Get-MpComputerStatus.IsTamperProtected` |
| WIN-LSA-001 | Proteção da LSA (RunAsPPL) | média | registro `Control\Lsa` |
| WIN-BLK-001 | BitLocker na unidade do sistema | alta | propriedade `System.Volume.BitLockerProtection` via `Shell.Application` |
| WIN-PSH-002 | PowerShell 2.0 removido | média | registro `PowerShellEngine` + assembly 1.0 no GAC |
| WIN-SEC-004 | Secure Boot | média | registro `SecureBoot\State` |
| WIN-UAC-001 | UAC ligado e na área segura | alta | registro `Policies\System` |
| WIN-AUT-001 | Reprodução automática desligada | baixa | registro (política ou usuário) |
| WIN-UPD-001 | Atualizações recentes | alta | `Win32_QuickFixEngineering` (≤35 dias OK, ≤60 atenção) + versão do Windows |
| WIN-UPD-002 | Reinício pendente | baixa | chaves `RebootRequired` / `RebootPending` |
| WIN-FW-001 | Firewall nos 3 perfis | alta | `Get-NetFirewallProfile -PolicyStore ActiveStore` |
| WIN-SMB-001 | SMBv1 desativado | alta | serviços `srv` e `mrxsmb10` + parâmetro `SMB1` |
| WIN-RDP-001 | RDP desligado ou com NLA | alta | registro, respeitando política |
| WIN-SVC-001 | Spooler exposto na rede | baixa | `Win32_Service` + `Get-NetTCPConnection` |
| WIN-SHR-001 | Pastas compartilhadas | baixa | `Win32_Share` |
| WIN-NET-001 | LLMNR desativado | baixa | registro de política `EnableMulticast` |
| WIN-NET-002 | Portas fora do loopback (inventário) | info | `Get-NetTCPConnection` |
| WIN-ACC-002 | Conta Convidado desativada | média | `Get-LocalUser` (pelo SID -501) |
| WIN-ACC-003 | Uso diário com conta comum | média | `Get-LocalGroupMember` × SID do usuário atual |
| WIN-ACC-004 | Quantidade de administradores | baixa | `Get-LocalGroupMember` (só a contagem; nomes não são coletados) |
| WIN-PWD-001 | Bloqueio após tentativas erradas | baixa | `net accounts` (lido pela posição da linha, igual em todos os idiomas) |

Testes: cada verificação tem fixtures com pelo menos um caso OK e um caso de ATENÇÃO ou FALHA
(`tests/fixtures/checks/windows.json`), incluindo falsos positivos conhecidos (antivírus de
terceiro, Defender passivo, valores ausentes do UAC, BIOS legado). No Windows, a suíte também
valida a sintaxe PowerShell do lote inteiro e roda a coleta real.

## 6. Nota e cobertura

- Peso por gravidade: alta 10, média 5, baixa 2, info 0.
- `nota = 100 × (soma dos pesos OK + metade dos pesos em ATENÇÃO) / (soma dos pesos verificados)`.
- `NÃO VERIFICADO` e `ERRO` **saem do cálculo** e entram na **cobertura**, que aparece sempre
  ao lado da nota: *"72/100 · 18 de 22 verificadas"*.
- "Ganho se corrigir" na tela de detalhe = nota recalculada como se aquela verificação passasse.
- A nota nunca é chamada de "segurança garantida". O texto padrão diz que ela reflete só as
  verificações feitas.

## 7. Monitoramento

| Item | Decisão |
|---|---|
| Hosts | `%APPDATA%\Solomon\hosts.toml` (nome, endereço, gatilho de latência). Na primeira execução o Solomon detecta o **gateway padrão** e já cadastra o roteador. A tela de Hosts adiciona e remove (validado e gravado de forma atômica). Até 32 hosts, **só IPv4** nesta versão. |
| ICMP | API do Windows `IcmpSendEcho` (`iphlpapi.dll`) via `ctypes`. Funciona **sem admin**, diferente de socket raw. A chamada libera o GIL, então os hosts são pingados em paralelo (até 16 threads). |
| Frequência | ICMP a cada 60 s (4 pacotes, timeout de 1 s); SNMP a cada 5 min (Fase 5); verificações de segurança a cada 1 h. |
| Métricas | Latência média e pico, perda, jitter (diferença média entre respostas consecutivas, estilo RFC 3550), disponibilidade. **Este PC:** CPU, RAM e disco via `psutil`. |
| Alertas | Dois tipos: **indisponível** (100% de perda) e **latência alta** (média acima do gatilho do host). Abre após 3 ciclos ruins e fecha após 3 bons, sem piscar. Latência não é avaliada enquanto o host está fora. Alertas abertos sobrevivem a reinícios e fecham sozinhos se o host for removido. |
| Retenção | Amostras brutas por 7 dias; agregados por hora por 90 dias (tabela `hourly`, atualizada a cada ciclo); alertas fechados por 90 dias. |
| SNMP | v2c, somente leitura: `sysUpTime`, `ifTable` (estado, velocidade, octetos, erros). A community fica num arquivo de config local, fora do git. |

## 8. Integração com o Zabbix

- **Envio:** depois de cada ciclo, o Solomon envia os valores ao Zabbix usando o protocolo do
  `zabbix_sender` (cabeçalho `ZBXD`, JSON), implementado em Python. Os itens são do tipo
  *Zabbix trapper*.
- **Itens:** `solomon.check[<ID>]` (1 = OK, 0 = falha, -1 = não verificado),
  `solomon.score`, `solomon.coverage`.
- **Template:** `solomon zabbix template` gera o YAML (formato Zabbix 7.0) com itens, gatilhos
  e um dashboard. Basta importar no Zabbix.
- **Gatilhos:** severidade do Zabbix mapeada da gravidade (alta → High, média → Average,
  baixa → Warning).
- **Infra:** `deploy/zabbix/docker-compose.yml` com `zabbix-server-pgsql`, `zabbix-web-nginx-pgsql`
  e `postgres`, todos na 7.0 LTS. Senhas num `.env` que não vai para o git.
- **Roteador e impressora:** monitorados pelo próprio Zabbix com os templates oficiais
  "ICMP Ping" e "Network Generic Device by SNMP". O Solomon mostra os dados dele mesmo; o
  Zabbix é a segunda opinião, como numa empresa.
- **Rede do Docker Desktop:** ICMP e SNMP saindo do container funcionam pelo NAT. Se o ICMP
  falhar no teste da Fase 4, ativar `networkingMode=mirrored` no `.wslconfig`.
- **Plano B, se o Docker Desktop não rodar** (virtualização com problema, como a VM): Zabbix
  numa VM gratuita da Oracle Cloud (Always Free), acessada por WireGuard. Isso ainda conta como
  prática de nuvem para o roadmap.
- **Decisão (2026-11-26): a VM Ubuntu voltou a funcionar**, então o Zabbix server roda nela
  (o mesmo compose, em Docker na VM) no lugar do Docker Desktop. É mais simples e mais parecido
  com um ambiente de empresa. O Docker Desktop vira o plano B.

## 9. Interface

Telas da v0.3, todas no canvas de design:

| Tela | Conteúdo |
|---|---|
| Visão geral | Faixa "AO VIVO", nota grande, barra de cobertura em blocos, hosts com mini-gráficos, alertas abertos, tabela de verificações, latência do roteador em 24 h. |
| Segurança | Lista por categoria com filtros + detalhe: observado × esperado, ganho na nota, por que importa, correção com botão copiar, evidência com hash, item do Zabbix, histórico de 24 ciclos. |
| Host | Indicadores, gráfico de latência com a linha do gatilho, faixa de perda, interfaces SNMP, eventos, templates do Zabbix. |
| Evidências | Busca por ID ou hash, verificação de integridade, exportação. (Visual a desenhar.) |
| Relatórios | Gerar e listar relatórios HTML e JSON. (Visual a desenhar.) |

Implementação (Fase 2): Jinja com escape automático + CSS próprio com os tokens do canvas.
Gráficos em **SVG gerado no servidor** (sem biblioteca de gráficos), com geometria em atributos
para não precisar de estilo inline. Um JavaScript pequeno consulta `/api/estado` (a cada 2 s
durante uma verificação, a cada 15 s fora dela) e recarrega a página quando chega uma verificação
nova, inclusive as agendadas.

## 10. Segurança do próprio Solomon

Implementado na Fase 2 e coberto por testes:

- O servidor escuta **só em `127.0.0.1`**, numa porta livre, e recusa qualquer outro cabeçalho
  `Host`, o que bloqueia ataques de *DNS rebinding*.
- O terminal mostra uma URL com uma **chave aleatória**. Ao abrir, ela vira um cookie de sessão
  `HttpOnly` e `SameSite=Strict`, e a página redireciona para tirar a chave da barra de endereço e
  do histórico. Sem o cookie, toda página e toda API respondem 401.
- O log de acesso do servidor fica desligado, para a chave não ir parar em log.
- A única ação que muda algo é "Verificar agora", que só **lê**. É um POST que exige cookie,
  cabeçalho anti-CSRF e `Origin` do próprio painel.
- CSP estrita: sem script ou estilo inline, sem recursos externos, sem iframe. Também
  `nosniff`, `no-referrer`, `X-Frame-Options: DENY` e `Cache-Control: no-store`.
- Todo dado vindo do sistema é tratado como não confiável e escapado (há teste com
  `<script>` num nome de compartilhamento).
- Comandos de correção são **mostrados, nunca executados**.
- Relatórios e envios ao Zabbix nunca levam segredos (community SNMP, tokens, nomes de
  usuário além do necessário).
- Evidências guardam hash. Reanalisar uma evidência alterada gera erro, como na v0.2.
- Dependências fixadas em `requirements-tested.txt`. CI roda `ruff`, `mypy` e `pytest` no
  `windows-latest`.

## 11. Fases

Estimativas em horas de trabalho seu (revisar, rodar, entender e ajustar). Cada fase termina
com algo que funciona e pode ser mostrado.

| Fase | Entregável | Critério de conclusão | Horas |
|---|---|---|---|
| **0. Faxina** | Tag `v0.2-pentest`; branch `v0.3`; remoção de pentest, TUI, lab e Linux; README "em reconstrução"; CI no GitHub Actions. | CI verde no Windows; `solomon --version` mostra `0.3.0.dev0`. | 3 |
| **1. Motor de verificações** | Schema TOML, coleta em lote, avaliação, nota e cobertura, comando `solomon check`, 22 verificações com testes. | `solomon check` roda em menos de 10 s sem admin e verifica 18 ou mais itens; 2 testes por verificação. | 8 |
| **2. Histórico e painel v1** | SQLite, `solomon run` abrindo o navegador, telas Visão geral (parte de segurança) e Segurança. | As duas telas mostram dados reais da sua máquina e o histórico sobrevive a reinícios. | 8 |
| **3. Monitoramento** | `hosts.toml`, ICMP, agendador, alertas com histerese, tela Host, gráficos SVG, faixa AO VIVO. | Desligar o notebook gera alerta em até 3 min e ele fecha sozinho quando o notebook volta. | 8 |
| **4. Zabbix** | Compose do Zabbix 7.0 na VM Ubuntu, sender, template exportado, agent 2 no Windows, roteador no template ICMP. | Demo: desligar um perfil do firewall dispara o gatilho no Zabbix; religar resolve. | 6 |
| **5. SNMP** | Leitura SNMP v2c, tabela de interfaces na tela Host. *Condicional:* só se o roteador ou a impressora suportarem SNMP. | Interfaces e tráfego batem com o painel do roteador. | 5 |
| **6. Relatório e vitrine** | Relatório HTML no estilo sala de controle (com versão para impressão), README em inglês com GIF, diagrama, release `v0.3.0`, repositório fixado no GitHub. | Uma pessoa de fora entende o projeto em 2 minutos pelo README. | 5 |

**Total: cerca de 43 h.** O corte mínimo apresentável são as **Fases 0 a 4 (≈33 h)**.

Ritmo de referência: com cerca de 6 h/semana, as Fases 0 a 4 ficam prontas em **6 a 7 semanas**.

**Regra:** nenhuma fase fecha sem que o autor consiga explicar, sem consultar, o que cada parte
faz e por que foi feita assim.

## 12. Roteiro da demonstração (entrevista)

1. Abrir o painel: nota, cobertura, hosts, alertas.
2. Abrir uma falha (BitLocker) e mostrar evidência, hash, explicação e correção.
3. Em PowerShell como admin: `Set-NetFirewallProfile -Profile Public -Enabled False`.
4. Em até um ciclo: alerta no Solomon e gatilho High no Zabbix.
5. Religar o perfil e mostrar o alerta resolvido nos dois lados.
6. Abrir o relatório HTML gerado.

## 13. Riscos

| Risco | Mitigação |
|---|---|
| Docker Desktop não roda (virtualização com problema) | Plano B na seção 8 (Oracle Cloud + WireGuard). |
| Roteador da operadora sem SNMP | Fase 5 é condicional; ICMP já sustenta a tela do host. |
| Método sem admin muda entre versões do Windows | Fixtures por versão; a verificação cai para `NÃO VERIFICADO`, nunca para OK. |
| Escopo crescer de novo (o que travou a v0.2) | Nada entra na v0.3 fora da seção 11. Ideias novas vão para o backlog. Linux só começa depois das Fases 0 a 4, nunca em paralelo. |
| Lacuna de Linux no portfólio | Versão Linux na v0.4 (seção 15). Até lá, o compose do Zabbix já pratica Linux em containers. |

## 14. Fora da v0.3 (backlog)

- Hardening com prévia, backup e rollback.
- Executável único (PyInstaller) e início junto com o Windows.
- Verificações de GPO/Active Directory em laboratório próprio.
- Telas de Evidências e Relatórios desenhadas no canvas antes de implementar.

## 15. Versão Linux (v0.4)

**Decisão (2026-11-26):** depois da v0.3 para Windows, o Solomon ganha uma versão para Ubuntu,
rodando na VM do homelab. Ela só começa quando as Fases 0 a 4 estiverem prontas.

O que muda no Linux:

| Parte | Linux |
|---|---|
| Catálogo de verificações | Novo, com coletor `sh`: SSH só com chave e sem root, ufw/nftables ativo, `unattended-upgrades`, sudoers, portas abertas, contas sem senha, permissões de arquivos sensíveis. Coincide com o endurecimento do Projeto 1 do roadmap. |
| ICMP | Socket ICMP sem root (`net.ipv4.ping_group_range`), com o `ping` do sistema como alternativa. |
| Execução contínua | Serviço `systemd` em vez de processo aberto pelo usuário. |
| Zabbix | Agent 2 nativo no Ubuntu; o server pode rodar na própria VM. |
| CI | Matriz com `ubuntu-latest` além do `windows-latest`. |

Motor, nota, painel, SQLite, relatórios, SNMP e envio ao Zabbix são os mesmos da v0.3.
Estimativa inicial: 15 a 20 h.

**Regras de preparação, valendo desde a Fase 1** (custo quase zero agora, evitam reescrita):

1. Toda entrada do catálogo declara `platform` e `collector`. O motor escolhe o executor pelo
   `collector` e ignora entradas de outra plataforma.
2. Execução de coletores e ICMP ficam atrás de uma interface (`CollectorRunner`, `IcmpProber`).
   Na v0.3 só existe a implementação Windows.
3. Nenhum módulo de `checks/engine.py`, `checks/scoring.py`, `store/`, `web/`, `zabbix/` ou
   `reporting/` importa código específico do Windows (`ctypes.windll`, `winreg`, PowerShell).
4. Caminhos de dados e config saem de uma única função, que já trata Windows e Linux.
5. Testes do motor usam coletores falsos, para rodarem em qualquer sistema.
