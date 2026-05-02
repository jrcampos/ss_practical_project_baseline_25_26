# Stage 3 - Vulnerabilidades do Baseline — Resumo

## Críticas 

| ID | Vulnerabilidade | Ficheiro | SR | Threat | Estado |
|----|----------------|----------|----|--------|--------|
| V-01 | **SQL Injection** — `prepare_query` faz formatação de string em vez de usar parâmetros reais do psycopg2. Dois pontos: login e listagem de documentos. | `db.py`, `app.py` | SR-20 | T-05 | ✅ Feito |
| V-02 | **OS Command Injection** — nome do ficheiro passado diretamente ao `os.popen()` via `extract_metadata`. | `app.py` | SR-20 | T-07 | ✅ Feito |
| V-03 | **Upload sem validação** — `sanitize_filename` é ineficaz e o seu resultado é ignorado. Sem allowlist de extensões, sem magic bytes, ficheiro guardado com nome original do utilizador. | `utils.py`, `app.py` | SR-07, SR-18, SR-24 | T-04, T-07 | ✅ Feito |

## Altas 

| ID | Vulnerabilidade | Ficheiro | SR | Threat | Estado |
|----|----------------|----------|----|--------|--------|
| V-04 | **IDOR `/documents/<id>`** — rota sem `@login_required` e sem verificação de ownership. Qualquer pessoa acede a qualquer documento. | `app.py` | SR-03, SR-04, SR-06, SR-21 | T-12 | ✅ Feito |
| V-05 | **Autenticação insegura** — bypass total para admin por precedência de operadores (`or is_admin`). Passwords em plaintext. | `app.py` | SR-01, SR-16 | T-01, T-02 | ✅ Feito |
| V-06 | **IDOR `/documents?user_id=X`** — parâmetro `user_id` aceite sem validação, permite ver documentos de qualquer utilizador. | `app.py` | SR-03, SR-04 | T-12 |  |
| V-07 | **Sem RBAC** — sessão sem campo `role`. Sem decorator `admin_required`. Sem infraestrutura de autorização por papel. | `app.py` | SR-03, SR-11, SR-15, SR-16, SR-28 | T-16 | ✅ Feito |
| V-08 | **XSS refletido via `?uploaded=`** — parâmetro da URL inserido no DOM com `innerHTML` sem sanitização no `script.js`. | `script.js` | SR-20 | T-06 |  |
| V-09 | **XSS armazenado via `data-title`** — Jinja2 escapa corretamente mas o JS volta a inserir o valor com `innerHTML`, anulando a proteção. | `script.js`, `documents.html` | SR-20 | T-06 |  |
| V-10 | **Sem CSRF** — nenhum formulário tem token CSRF. Cookies sem `SameSite`. | todos os templates | SR-35 | T-08 |  |

## Médias 

| ID | Vulnerabilidade | Ficheiro | SR | Threat | Estado |
|----|----------------|----------|----|--------|--------|
| V-11 | **`.env` não está no `.gitignore`** — credenciais e `SECRET_KEY` expostos no repositório. | `.gitignore`, `.env` | SR-39 | T-14 | |
| V-12 | **`debug=True` em produção** — ativa consola interativa do Werkzeug, permite RCE em caso de erro. | `run.py` | SR-31 | T-13 | |
| V-13 | **Credenciais da BD hardcoded no Dockerfile** — `ENV POSTGRES_PASSWORD=postgres` na imagem. | `db/Dockerfile` | SR-39 | T-14 |  |
| V-14 | **`SECRET_KEY` com fallback fraco** — se env var não estiver definida, usa `"dev-secret"`. Permite forjar sessões. | `app.py` | SR-14, SR-39 | T-01, T-14 | ✅ Feito |
| V-15 | **Sem rate limiting no login** — brute force e credential stuffing completamente livres. | `app.py` | SR-13, SR-22 | T-02 |  |
| V-16 | **Sem audit logging** — nenhum evento de segurança é registado (logins, acessos, uploads, ações admin). | todos | SR-08, SR-09, SR-26 | T-11 |  |
| V-17 | **Cookies sem flags de segurança** — sem `Secure`, `HttpOnly`, `SameSite` configurados. | `app.py` | SR-14 | T-01 | ✅ Feito |
| V-18 | **Sem security headers HTTP** — sem `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, etc. | `app.py` | SR-20 SR-31 | T-06 | |
| V-19 | **PyYAML 5.1 vulnerável** — CVEs conhecidos de RCE. Versão atual segura é 6.x. | `requirements.txt` | SR-32 | T-10 | ✅ Feito |
| V-20 | **Volume mount expõe código fonte** — `docker-compose.yml` de dev monta `./web:/app` incluindo `.env`. | `docker-compose.yml` | SR-39 | T-14 |  |

---

## Ordem de Implementação

| Prioridade | IDs | Foco | Estado |
|------------|-----|------|--------|
| **1ª** | V-05, V-07, V-17, V-14 | Infraestrutura de segurança (auth, roles, cookies) | ✅ Feito |
| **2ª** | V-01, V-02, V-03 | Injeções críticas | ✅ Feito |
| **3ª** | V-04, V-06, V-10 | Controlo de acesso e CSRF |  |
| **4ª** | Endpoints em falta | Download, share, shared, admin |  |
| **5ª** | V-08, V-09, V-18 | XSS e security headers |  |
| **6ª** | V-11, V-12, V-13, V-15, V-16, V-19, V-20 | Hardening e configuração |  |