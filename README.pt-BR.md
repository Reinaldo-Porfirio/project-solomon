# Project Solomon

> 🇺🇸 [Read in English](README.md)

> [!NOTE]
> **A versão 0.3 está em reconstrução.** O Solomon está virando uma ferramenta de Windows, somente leitura, que junta **monitoramento da rede de casa** (ICMP/SNMP) com **verificações de postura de segurança**. Ele mostra tudo num painel local no estilo sala de controle e envia os resultados ao **Zabbix**. O plano completo está em [docs/PLANEJAMENTO.md](docs/PLANEJAMENTO.md).
>
> A versão anterior (framework de pentest autorizado + auditoria local) está preservada na tag [`v0.2-pentest`](https://github.com/Reinaldo-Porfirio/project-solomon/tree/v0.2-pentest).

## O que ele vai fazer

- **Monitorar** roteador, este PC e outros aparelhos: latência, perda, jitter, disponibilidade e alertas com histerese.
- **Verificar** cerca de 22 configurações de segurança do Windows (Defender, BitLocker, firewall, SMBv1, contas, updates...) como **usuário padrão**. O que exigir admin aparece como "não verificado", nunca como aprovado.
- **Comprovar** cada resultado com evidência e hash SHA-256; evidência alterada é rejeitada na reanálise.
- **Explicar** cada falha em português simples, com o comando de correção para copiar. O Solomon nunca altera o sistema sozinho.
- **Integrar** com o Zabbix 7.0 LTS: cada verificação vira um item trapper com gatilho.

## Estado atual

| Fase | Estado |
|---|---|
| 0. Faxina, arquivar a v0.2, CI | concluída |
| 1. Motor de verificações declarativo (`solomon check`) | próxima |
| 2. Histórico (SQLite) e painel local | planejada |
| 3. Monitoramento de rede (ICMP) | planejada |
| 4. Integração com Zabbix | planejada |
| 5. SNMP | planejada |
| 6. Relatório HTML e release | planejada |

Até a Fase 1, a auditoria herdada (somente leitura) continua funcionando:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
.\solomon.cmd status
.\solomon.cmd audit --output reports\audit
```

O `-ExecutionPolicy Bypass` vale só para esse processo. O instalador não altera política do sistema, firewall, serviços nem permissões.

## Desenvolvimento

Veja [docs/development.md](docs/development.md). Os mesmos passos rodam no GitHub Actions (`windows-latest`).

## Licença

[MIT](LICENSE).
