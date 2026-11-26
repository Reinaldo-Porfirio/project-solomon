# Desenvolvimento

## Instalação

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Dev
```

Python 3.12+ e psutil. Dependências de desenvolvimento: pytest, Ruff e mypy. `requirements-tested.txt` registra as versões diretas verificadas; `pyproject.toml` define as faixas suportadas. Nada de APIs pagas ou recursos com cobrança.

## Verificação (a mesma do CI)

```powershell
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m ruff format --check src tests
.\.venv\Scripts\python.exe -m mypy src --ignore-missing-imports
.\.venv\Scripts\python.exe -m pytest -q
```

O workflow `.github/workflows/ci.yml` roda esses passos no `windows-latest` a cada push e pull request. Os testes usam mocks para plataforma e rede: o CI não lê nada da máquina do runner além do que o próprio teste fornece.

## Regras para novas funcionalidades

1. Somente leitura: nenhuma coleta altera o Windows. Correções são mostradas, nunca executadas.
2. Coletores produzem `Evidence` com hash e estado de cobertura. Falta de dado vira "não verificado", nunca aprovado.
3. Use saídas estruturadas do PowerShell (`ConvertTo-Json`); nada de `shell=True` ou valores interpolados em comandos.
4. Toda verificação tem teste com caso que passa, caso que falha e falsos positivos conhecidos.
5. Relatórios e envios ao Zabbix recebem conteúdo não confiável: mantenha escape e redação de segredos.
6. O escopo da v0.3 está em [PLANEJAMENTO.md](PLANEJAMENTO.md). Ideias fora dele vão para o backlog do documento.
