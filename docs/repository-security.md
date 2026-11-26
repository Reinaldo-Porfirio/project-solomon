# Preparação do repositório

## O que é versionado

- `src/solomon/`: código.
- `tests/`: testes com dados fictícios.
- `scripts/`: instalador Windows.
- `docs/`: planejamento, operação e desenvolvimento.
- `.github/workflows/`: CI (lint, tipos e testes).
- README.md, README.pt-BR.md, LICENSE, SECURITY.md, pyproject.toml, requirements-tested.txt, solomon.cmd, .gitignore e .gitattributes.

## O que não é enviado

`.venv`, relatórios, evidências, bancos SQLite, backups, caches, logs, capturas de rede, arquivos `.env`, credenciais, community SNMP, certificados e chaves privadas e configurações pessoais do editor.

## Revisão antes de novos commits

```powershell
git status --short
git diff --cached --name-only
git check-ignore .venv/pyvenv.cfg reports/exemplo.json .solomon-backups/exemplo.zip
```

Faça uma varredura com uma ferramenta gratuita como Gitleaks antes de enviar. Os commits usam o e-mail noreply do GitHub configurado neste repositório.

## CI e custos

O único workflow é `ci.yml`, sem segredos e com permissão somente de leitura (`contents: read`). GitHub Actions é gratuito para repositórios públicos. Não habilite recursos pagos sem autorização.

## Versões anteriores

A v0.2 (framework de pentest + auditoria) está preservada na tag [`v0.2-pentest`](https://github.com/Reinaldo-Porfirio/project-solomon/tree/v0.2-pentest), com a documentação daquela versão.
