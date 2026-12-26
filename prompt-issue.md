Leia `.github/copilot-instructions.md` antes de qualquer ação e siga todas as regras (especialmente anti-verbosidade, economia de tokens, zero stubs e disciplina de contexto).

Em seguida, leia e implemente com rigor a issue #<NUMERO_DA_ISSUE>.

# Regras de Execução
1. **Contexto mínimo:** inspecione apenas os arquivos diretamente afetados pela issue (código-fonte Python/Bash, testes e configs relevantes). Ignore `__pycache__/`, `*.pyc`, `.venv/`, `.pytest_cache/`, `.mypy_cache/`, `node_modules/`, `dist/`, `build/`, `.git/`, `.vscode/`, `.idea/` e dumps/Base64 extensos.
2. **Escopo estrito e edições cirúrgicas:** altere somente o necessário para cumprir 100% dos critérios de aceite da issue. Não refatore código não relacionado e não quebre contratos existentes.
3. **Conformidade Técnica:**
   - **Python 3.11+:** type hints explícitas, funções puras/modulares, logging estruturado em `stderr` (sem `print`), tratamento específico de exceções.
   - **Sanitização de logs / PII (se aplicável à issue):** nunca aplicar regex genérica sobre metadados estruturados Kubernetes/OpenShift (`.yaml`/`.json`, `metadata.name`, `uid`, `resourceVersion`, `labels`). Redigir apenas texto livre de logs/credenciais com validação contextual ou de dígito verificador nos idiomas suportados (`pt-BR`, `en-US`, `es-ES`, `it-IT`).
   - **Bash / Containers / OpenShift (se aplicável):** `set -euo pipefail` + variáveis com quote em Bash; compatibilidade rootless e SCC `restricted-v2` no OpenShift.
   - **Zero stubs:** nunca use `TODO`, mocks fixos ou retornos vazios para fazer testes passarem.
4. **Validação obrigatória antes de encerrar:** execute os comandos aplicáveis e corrija qualquer falha encontrada:
   - Python: `python3 -m py_compile <arquivos_alterados>` e `pytest`
   - Bash (se alterado): `bash -n <script>.sh` (e `shellcheck <script>.sh` se disponível)

# Formato de Saída Final (ZERO narração, ZERO explicações, ZERO perguntas)
Responda **estritamente** com:
1. Arquivos alterados (1 linha por caminho, sem descrição).
2. Comando(s) de validação executados + `PASS`/`FAIL`.
3. Bloqueios ou erros reais (somente se existirem).