# Passo a passo para trazer um app

Este guia é para quem cria apps na Árvore, em qualquer área. Não precisa ser do time de tecnologia.

## 1. Crie o repositório aqui

Crie o repositório na organização `arvoreeducacao-builders`, como privado, e suba o código.

Nunca suba senha, chave ou arquivo `.env`. Se subiu sem querer, avise o time de tecnologia na hora: apagar o arquivo não basta, a chave precisa ser trocada.

## 2. Peça para ligar o Kody

O Kody é o revisor automático da Árvore. Repositório novo não entra sozinho: peça ao time de tecnologia para ligar o Kody nele. Você não precisa criar chave nem arquivo de configuração.

## 3. Mude o código sempre por PR

1. Crie uma branch e abra um PR para a `main`.
2. Espere o Kody. Ele comenta na linha do problema e explica como corrigir.
3. Corrija e comente `@kody start-review` no PR para pedir outra rodada.
4. Faça o merge quando não houver comentário em aberto.

O Kody só olha PR. Código enviado direto para a `main` não passa por revisão nenhuma.

Se não concorda com um comentário do Kody, responda nele, começando com `@kody`, e explique o motivo.

## O que o Kody não olha

- PR em rascunho. Ele revisa quando você marca o PR como pronto.
- Arquivo `.json`, imagem, `.env` e tudo que mora numa pasta `deploy/`. Se a mudança importante está num deles, peça a uma pessoa do time de tecnologia para olhar.

## Ficou travado?

Chame o time de tecnologia no Slack, no **#security-alerts**.
