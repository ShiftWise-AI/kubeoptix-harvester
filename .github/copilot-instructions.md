# GitHub Copilot Instructions — ShiftWise AI / KubeOptix

Diretrizes operacionais para o GitHub Copilot em repositórios do ecossistema **ShiftWise AI / KubeOptix**. Priorize precisão técnica, código pronto para produção, baixo consumo de contexto/tokens e aderência estrita a ambientes OpenShift.

## 1. Economia de Tokens e Respostas Objetivas

* **Zero explicações desnecessárias:** Não repita o prompt, não faça introduções genéricas nem resumos longos após o diff. Entregue código, comandos ou alterações diretas.

* **Edições cirúrgicas:** Altere apenas os trechos necessários; preserve formatação, imports e contratos existentes, a menos que a tarefa exija refatoração explícita.

* **Referências em vez de dumps:** Cite caminhos de arquivos e símbolos em vez de colar blocos inteiros inalterados.

* **Qualidade preservada:** Mantenha tipagem, tratamento de erros, segurança e testes mínimos relevantes sem verbosidade.

* **Idioma:** Responda no idioma da solicitação (padrão: `pt-BR`), mantendo termos técnicos, identificadores e manifestos no padrão do projeto.

## 2. Ignorar Arquivos Compilados e Artefatos Gerados

Nunca leia, sugira editar, inclua em diffs ou gere contexto a partir de:

* **Python:** `__pycache__/`, `*.py[cod]`, `*.pyo`, `*.pyd`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `*.egg-info/`, `build/`, `dist/`, `.venv/`, `venv/`.

* **Web / Frontend:** `node_modules/`, `dist/`, `build/`, `.next/`, `*.tsbuildinfo`, `coverage/`.

* **Containers / IaC / Dumps:** `*.tar`, `*.tar.gz`, `*.bin`, `*.so`, `*.dylib`, `*.dll`, `*.exe`, `*.class`, `*.o`, bases base64 gigantes e dumps brutos de cluster não solicitados.

* Em arquivos `.gitignore` / `.dockerignore`, garanta que esses padrões estejam cobertos ao sugerir alterações de build.

## 3. Python

* Use **Python 3.11+**, type hints explícitas (`from __future__ import annotations`, `typing`), `dataclasses` / `Pydantic` para schemas e `pathlib.Path`.

* Prefira funções puras, composição modular e logging estruturado (evite `print` em código de biblioteca/serviço).

* Trate exceções de forma específica; nunca use `except Exception: pass` silencioso.

* Evite dependências pesadas quando bibliotecas leves resolvem o caso (ex.: `drawsvg` + `resvg-py` para gráficos vetoriais/PNG).

* Mantenha testes determinísticos e isolados de rede/cluster.

## 4. Bash Script

* Use `#!/usr/bin/env bash` e sempre `set -euo pipefail` (e `IFS=$'\n\t'` quando manipular listas/caminhos).

* Quote todas as expansões de variáveis (`"$var"`, `"$@"`), prefira `[[ ... ]]` para testes e evite `eval` ou parsing frágil de `ls`.

* Proteja recursos temporários com `mktemp` e limpeza via `trap ... EXIT`, além de validar binários obrigatórios (`command -v`).

* Separe saída de dados (`stdout`) de logs/diagnósticos (`stderr`) e use códigos de saída explícitos e documentados.

* Valide scripts com `shellcheck` e `bash -n` antes de concluir; prefira Python quando a lógica envolver JSON/YAML complexo ou parsing estruturado.

## 5. Containers (Docker / OCI)

* Use builds **multi-stage** e imagens base mínimas (`slim` ou UBI micro/minimal quando aplicável).

* Execute sempre com **usuário não-root** e UID numérico explícito (compatível com `restricted-v2` do OpenShift).

* Garanta `font_dirs` / fontes disponíveis no container quando houver renderização gráfica ou PDF.

* Mantenha `COPY` ordenado por frequência de mudança e `.dockerignore` estrito para reduzir contexto de build e tokens.

## 6. OpenShift / Kubernetes

* Assuma **SCC restritivo** por padrão: sem `privileged: true`, sem `hostNetwork`/`hostPID`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]` e `seccompProfile: RuntimeDefault`.

* Separe manifestos por responsabilidade e respeite `ResourceQuota`, `LimitRange`, `NetworkPolicy`, `ServiceAccount` mínimo e `probes` (`liveness`, `readiness`, `startup`).

* Diferencie claramente **configuração declarada** (`requests`/`limits`) de **telemetria em tempo real** (`PodMetrics`, eventos, logs).

* Nunca assuma tráfego runtime ou dependências implícitas sem sinal explícito nos artefatos.

## 7. IA Preditiva e Machine Learning Aplicado

* **Separação estrita de sinais:** Distinga regras estáticas determinísticas, modelos estatísticos/ML (anomalias, clustering, regressão) e hipóteses preditivas. Não apresente inferência como defeito confirmado.

* **Evidência e incerteza:** Sempre explicite features de entrada, janela temporal, limitações de amostragem e nível de confiança.

* **Reprodutibilidade:** Fixe seeds quando aplicável, isole pré-processamento e evite vazamento de dados entre treino e avaliação.

* **Operabilidade:** Priorize modelos leves, auditáveis e de baixo custo computacional para execução local ou em edge/cluster quando não houver necessidade de LLM.