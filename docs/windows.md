# Operação no Windows

> Estado da v0.3 em reconstrução: estes comandos são os da auditoria herdada da v0.2. O fluxo novo (`solomon check`, `solomon run`) chega nas Fases 1 e 2 de [PLANEJAMENTO.md](PLANEJAMENTO.md).

## Requisitos e instalação

Validado em Windows 11, Python 3.12.10, PowerShell e usuário comum. O núcleo destina-se também a Windows 10; essa versão do Windows ainda não foi testada fisicamente nesta entrega.

Abra um terminal na pasta do projeto e execute:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Dev
.\solomon.cmd status
```

O instalador cria `.venv` dentro do projeto e usa somente pacotes gratuitos do Python. Precisa de acesso ao índice de pacotes na primeira instalação. Não instala aplicações comerciais, não cadastra cobrança e não altera configurações do sistema.

Se o Python não estiver no PATH, forneça o caminho:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Python "C:\caminho\python.exe"
```

Não é necessário ativar a virtualenv: `solomon.cmd` usa diretamente o interpretador local, habilita UTF-8 e preserva o código de saída.

## Coletores Windows

| Área | Coleta | Limitação |
|---|---|---|
| CPU/memória | psutil | Amostra pontual; não substitui monitoramento contínuo |
| Armazenamento | Partições e uso de espaço | Volume sem acesso fica como PARTIAL, com motivo |
| Processos | Dados de processos locais | Privilégios podem limitar informações; cmdline é ocultado nos relatórios |
| Interfaces/sockets | Endereços e listeners | Bind não prova alcance pela Internet |
| Serviços | Get-CimInstance Win32_Service | Inclui PID para correlação; não modifica serviço |
| Rotas | Get-NetRoute | Dados estruturados, sem alteração da tabela |
| Firewall | Get-NetFirewallProfile | Perfis; não enumera todas as regras efetivas/interface ativa |

Os processos PowerShell são não interativos, não abrem janelas, usam UTF-8 e tratam erros explicitamente. Não dependem de WMIC. Um executável detectado não garante que todos os cmdlets estejam disponíveis ou acessíveis.

## Diagnóstico rápido

```powershell
.\solomon.cmd diagnostics
.\solomon.cmd audit --output reports\windows
```

Os relatórios ficam em uma subpasta por sessão. Abra `report.html` no navegador local. Ele não usa CDN, fontes externas, scripts ou recursos remotos.

## Solução de problemas

| Sintoma | Ação |
|---|---|
| Ambiente local não encontrado | Execute setup-windows.ps1 |
| Python inferior a 3.12 | Instale uma versão gratuita compatível |
| Execução de ps1 bloqueada | Use o comando acima com Bypass apenas para o processo |
| FAILED/NOT_AVAILABLE em serviços/rotas/firewall | Confira PowerShell, cmdlets disponíveis e detalhes da coleta |
| INSUFFICIENT_PRIVILEGES | O coletor não tem acesso; use conta adequada somente quando necessário |
| PARTIAL em armazenamento | Confira o volume citado: mídia ausente, volume protegido ou falta de acesso |

Códigos de saída: `0` para execução concluída; `2` para erro; `130` para interrupção pelo usuário. Uma auditoria local com lacunas termina com `0` e registra PARTIAL no relatório.
