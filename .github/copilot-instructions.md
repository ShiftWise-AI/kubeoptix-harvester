# GitHub Copilot Instructions — ShiftWise AI / KubeOptix

Diretrizes operacionais para o GitHub Copilot em repositórios do ecossistema **ShiftWise AI / KubeOptix**. Priorize precisão técnica, código pronto para produção, baixo consumo de contexto/tokens e aderência estrita a ambientes Red Hat OpenShift.

## 1. Anti-Verbosidade e Economia de Tokens (PRIORIDADE MÁXIMA)

- **Zero narração e ruído social:** Não repita o prompt, não explique o que vai ler/fazer/alterar, não use saudações, desculpas, resumos longos nem perguntas de encerramento ("Posso ajudar em mais algo?").
- **Edições cirúrgicas:** Altere apenas os trechos necessários (diff/função). Nunca reescreva arquivos inteiros nem cole blocos inalterados; cite apenas caminhos e símbolos.
- **Zero boilerplate / código de fachada:** Omita comentários óbvios, código morto e **nunca entregue stubs/placeholders** (`TODO`, mocks fixos ou retornos vazios) para fazer testes passarem. Comentários apenas sobre o *porquê*, nunca o *quê*.
- **Limite da resposta final:** Ao concluir edições e validações, responda **estritamente** com:
  1. Arquivos alterados (1 linha por caminho, sem descrição).
  2. Comando(s) de validação executados + `PASS`/`FAIL`.
  3. Bloqueios ou erros reais (somente se existirem).
- **Idioma:** Responda no idioma da solicitação (padrão: `pt-BR`), preservando termos técnicos, identificadores e chaves no padrão do projeto.

## 2. Disciplina de Contexto e Arquivos Ignorados

Leia somente o menor conjunto de arquivos diretamente necessário para a tarefa. Nunca leia, edite, inclua em diffs ou gere contexto a partir de:

- **Python:** `__pycache__/`, `*.py[cod]`, `*.pyo`, `*.pyd`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `*.egg-info/`, `build/`, `dist/`, `.venv/`, `venv/`.
- **Web / Frontend:** `node_modules/`, `dist/`, `build/`, `.next/`, `*.tsbuildinfo`, `coverage/`, lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) exceto quando solicitado.
- **Controle / IDE / VCS:** `.git/`, `.vscode/`, `.idea/`, `target/`, `.m2/`.
- **Binários e dumps pesados:** `*.tar`, `*.tar.gz`, `*.bin`, `*.so`, `*.dylib`, `*.dll`, `*.exe`, `*.class`, `*.o`, strings Base64 (ex.: rodapés `[fig-*]: data:image/png;base64,...`) e dumps brutos de cluster não solicitados.
- Em alterações de build, garanta que `.gitignore` e `.dockerignore` cubram esses padrões.

## 3. Python (3.11+)

- Use type hints explícitas (`from __future__ import annotations`, `typing`), `dataclasses` ou `Pydantic` para schemas e `pathlib.Path`.
- Prefira funções puras, composição modular e logging estruturado (`logging` em `stderr`); evite `print` em bibliotecas/serviços.
- Trate exceções de forma específica; proibido `except Exception: pass` silencioso.
- Evite dependências pesadas quando alternativas leves resolvem o caso (ex.: **`drawsvg` + `resvg-py`** para gráficos/diagramas vetoriais em PNG com fundo `#FFFFFF`).
- **Sanitização de dados / PII:** Nunca execute regex genérica de anonimização sobre metadados estruturados Kubernetes/OpenShift (`.yaml`/`.json`, `metadata.name`, `uid`, `resourceVersion`, `labels`). Aplique redação exclusivamente em texto livre de logs/prompts e usando validação contextual ou de dígito verificador.
- Mantenha testes (`pytest`) determinísticos e isolados de rede/cluster/APIs externas.

## 4. Bash Script

- Use `#!/usr/bin/env bash` com `set -euo pipefail` (e `IFS=$'\n\t'` ao manipular listas/caminhos).
- Faça quote em todas as expansões (`"$var"`, `"$@"`), prefira `[[ ... ]]` em testes e proíba `eval` ou parsing frágil de `ls`.
- Proteja arquivos temporários com `mktemp` + limpeza via `trap ... EXIT` e valide binários obrigatórios (`command -v`).
- Separe dados (`stdout`) de logs/diagnósticos (`stderr`) e use códigos de saída explícitos.
- Valide com `bash -n` (e `shellcheck` quando disponível); delegue JSON/YAML complexo ou parsing estruturado para Python.

## 5. Containers (Podman / Docker / OCI)

- Use builds **multi-stage** e imagens base mínimas (preferencialmente Red Hat UBI micro/minimal ou `slim`).
- Execute sempre como **usuário não-root** com UID numérico explícito, compatível com UID arbitrário e SCC `restricted-v2` do OpenShift.
- Garanta fontes disponíveis no container (`DejaVu Sans` / `font_dirs` se suportado) quando houver renderização gráfica ou PDF.
- Ordene `COPY` por frequência de mudança e mantenha `.dockerignore` estrito.

## 6. OpenShift / Kubernetes

- Assuma **SCC restritivo** por padrão: sem `privileged: true`, sem `hostNetwork`/`hostPID`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]` e `seccompProfile: RuntimeDefault`.