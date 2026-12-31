# Revisão de segurança automática

> Esta revisão está sendo trocada pelo Kody, que já revisa os PRs desta organização. Projeto novo não liga mais esta aqui: siga o [passo a passo](getting-started.md). A página fica até o último app trocar.

Como funciona a revisão antiga, que ainda roda nos apps que não trocaram.

## Ligar num projeto

Projeto novo: na aba **Actions**, escolha o modelo **Claude Security Review**.

Se o projeto já existe, crie o arquivo `.github/workflows/security.yml` com este conteúdo:

```yaml
name: Claude Security Review
on:
  pull_request:
    types: [opened, synchronize, reopened]
  push:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write

jobs:
  claude-security:
    uses: arvoreeducacao-builders/.github/.github/workflows/claude-security.yml@main
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      SLACK_SECURITY_WEBHOOK: ${{ secrets.SLACK_SECURITY_WEBHOOK }}
```

## Arquitetura

```
arvoreeducacao-builders/.github  (este repositório)
├── .github/workflows/claude-security.yml   workflow reutilizável (fonte única da lógica)
├── .github/security-scripts/               scripts de scan (push) e notificação
└── workflow-templates/claude-security.yml   template oferecido ao criar repos novos
```

- **PRs** usam a action oficial [`anthropics/claude-code-security-review`](https://github.com/anthropics/claude-code-security-review).
- **Pushes diretos** chamam a API da Anthropic sobre o diff do push (cobre quem sobe sem PR).
- Findings **HIGH/CRITICAL** notificam o Slack `#security-alerts` e deixam o check vermelho.

## Secrets (por repositório)

No plano Free, secrets de organização **não chegam em eventos `push`** em repos privados. Por isso os secrets são definidos **por repositório**:

```bash
gh secret set ANTHROPIC_API_KEY      --repo arvoreeducacao-builders/<repo>
gh secret set SLACK_SECURITY_WEBHOOK --repo arvoreeducacao-builders/<repo>
```

## Ajustes opcionais

O workflow reutilizável aceita inputs via `with:`:

- `exclude-directories` — pastas a ignorar (padrão: `node_modules,dist,build,.next,coverage,vendor`)
- `claude-model` — troca o modelo Claude (padrão: `claude-sonnet-4-6`)

## Limitações do plano Free

- **Sem enforcement automático org-wide.** Cada repo é habilitado individualmente (template + 2 secrets).
- Recursos de enforcement mais fortes (aplicação automática em todos os repos, regras de proteção em repositórios privados) dependem de upgrade para o plano **GitHub Team**.

> Detalhes operacionais sobre o que a esteira bloqueia vs. apenas reporta em cada contexto ficam na documentação interna do time de tecnologia, não aqui.

## Segurança da própria esteira

Este repositório é público e é o ponto de confiança de todos os projetos (todos usam o workflow `@main`). Por isso:
- A branch `main` é protegida (exige PR + 1 aprovação, sem force-push).
- Nenhum secret é versionado — tudo vem de *secrets* do GitHub via variáveis de ambiente.
