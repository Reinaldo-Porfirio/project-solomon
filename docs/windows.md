# Operação no Windows

## Requisitos e instalação

Validado em Windows 11, Python 3.12, PowerShell 5.1 e usuário comum (sem administrador). Também deve funcionar no Windows 10; essa versão ainda não foi testada fisicamente.

Abra um terminal na pasta do projeto e execute:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
.\solomon.cmd status
```

O instalador cria `.venv` dentro do projeto e instala só pacotes gratuitos do Python. Precisa de internet na primeira instalação. Não altera política do sistema, firewall, serviços nem permissões. O `-ExecutionPolicy Bypass` vale apenas para esse processo.

Se o Python não estiver no PATH, informe o caminho:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Python "C:\caminho\python.exe"
```

Não é preciso ativar a virtualenv: `solomon.cmd` usa o interpretador local, liga o UTF-8 e preserva o código de saída.

## Painel (`solomon run`)

```powershell
.\solomon.cmd run                 # verifica agora, a cada 60 min, e abre o painel no navegador
.\solomon.cmd run --interval 30   # outro intervalo (mínimo 5 min)
.\solomon.cmd run --no-browser    # só mostra o link no terminal
```

- O painel escuta só em `127.0.0.1`: ninguém na rede consegue abrir.
- O link mostrado no terminal tem uma chave de uso único. Abra por ele; outro navegador ou aba anônima recebe "acesso negado".
- O histórico fica em `%LOCALAPPDATA%\Solomon\solomon.db` (SQLite). As evidências são guardadas com hash SHA-256; se alguém alterar o banco, o painel mostra "ALTERADA".
- `Ctrl+C` no terminal encerra.

### Monitoramento de rede

Na primeira execução o Solomon descobre o gateway padrão e começa a monitorar o roteador. Outros aparelhos entram pela tela **HOSTS › Adicionar host** (IPv4 ou nome) ou editando `%APPDATA%\Solomon\hosts.toml`:

```toml
[[host]]
name = "Impressora"
address = "192.168.0.40"
latency_ms = 100   # gatilho do alerta de latência alta
```

- 4 pings por minuto para cada host, sem administrador (API `IcmpSendEcho` do Windows).
- Alerta de **indisponível** após 3 minutos sem resposta e de **latência alta** após 3 ciclos acima do gatilho. Os dois fecham sozinhos depois de 3 ciclos bons.
- O card **Este PC** mostra CPU, RAM e disco do próprio computador.
- `solomon run --no-monitor` desliga o monitoramento.

O intervalo padrão pode ser mudado em `%APPDATA%\Solomon\config.toml`:

```toml
[scan]
interval_minutes = 30

[monitor]
interval_seconds = 60   # mínimo 30
```

## Verificação no terminal (`solomon check`)

```powershell
.\solomon.cmd check                         # tabela com nota, cobertura e o que corrigir primeiro
.\solomon.cmd check --explain WIN-BLK-001   # detalhes e comando de correção
.\solomon.cmd check --json > resultado.json # saída completa com hashes
.\solomon.cmd check --strict                # código 1 se houver FALHA
```

As 22 verificações rodam num único processo PowerShell não interativo, sem janela, em cerca de 3 segundos. Nenhuma altera o sistema.

## Solução de problemas

| Sintoma | Ação |
|---|---|
| Ambiente local não encontrado | Execute `setup-windows.ps1` |
| Python inferior a 3.12 | Instale uma versão compatível |
| Verificação com `ERRO` | Rode `solomon check --explain <ID>` para ver o motivo da coleta |
| `NÃO VERIF.` | Falta permissão ou o dado não existe nesta máquina (por exemplo, BIOS legado no Secure Boot) |
| "Acesso negado" no painel | Abra pelo link do terminal; reinicie o `solomon run` para gerar um novo |
| Painel parou de atualizar | Confira se o terminal do `solomon run` continua aberto |

Códigos de saída: `0` concluído; `1` falha encontrada com `--strict`; `2` erro; `130` interrompido pelo usuário.
