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

O workflow `.github/workflows/ci.yml` roda esses passos no `windows-latest` a cada push e pull request. Quase todos os testes usam fixtures e mocks. Dois testes só rodam no Windows e usam o PowerShell de verdade: um valida a sintaxe do lote inteiro de verificações, o outro executa a coleta e confere que toda verificação respondeu.

## Como adicionar uma verificação

1. Escolha o arquivo da categoria em `src/solomon/checks/catalog/` e adicione um bloco `[[check]]` (o formato está em [PLANEJAMENTO.md](PLANEJAMENTO.md), seção 5).
2. O `collect` devolve **um** `[pscustomobject]` com tipos simples (bool, int, string, lista). Prefira registro, CIM e cmdlets que funcionam sem administrador. Para dados usados por mais de uma verificação, use `Get-SolomonCached '<chave>' { ... }`.
3. Nunca colete nomes de usuário ou dados pessoais que a avaliação não usa.
4. Adicione casos em `tests/fixtures/checks/windows.json`: ao menos um OK, um ATENÇÃO ou FALHA e os falsos positivos conhecidos. `test_checks_catalog.py` reprova verificações sem esses casos ou com verbos que alteram o sistema.
5. Rode `solomon check --explain <ID>` para ver o resultado real na sua máquina.

## Regras para novas funcionalidades

1. Somente leitura: nenhuma coleta altera o Windows. Correções são mostradas, nunca executadas.
2. Coletores produzem `Evidence` com hash e estado de cobertura. Falta de dado vira "não verificado", nunca aprovado.
3. Use saídas estruturadas do PowerShell (`ConvertTo-Json`); nada de `shell=True` ou valores interpolados em comandos.
4. Toda verificação tem teste com caso que passa, caso que falha e falsos positivos conhecidos.
5. Relatórios e envios ao Zabbix recebem conteúdo não confiável: mantenha escape e redação de segredos.
6. O escopo da v0.3 está em [PLANEJAMENTO.md](PLANEJAMENTO.md). Ideias fora dele vão para o backlog do documento.
