# Stage 3 - Correções de Vulnerabilidades

---

## V-01 — SQL Injection

**Problema:**
A função `prepare_query` em `utils.py` aceitava SQL e parâmetros, mas em vez de usar parametrização real do psycopg2, fazia string formatting com `%`. Isto permitia a um atacante injetar SQL arbitrário nos campos de login e listagem de documentos.

```python
# Antes — utils.py
def prepare_query(sql, params):
    sql = _log_query(sql, params)
    return sql

def _log_query(sql, params):
    try:
        return sql % params  # string formatting — vulnerável
    except Exception:
        return sql
```

```python
# Antes — db.py
def get_user_by_username(cur, username):
    query = utils.prepare_query("SELECT id, username, password, is_disabled FROM users WHERE username='%s'", username)
    cur.execute(query)
    return cur.fetchone()
```

```python
# Antes — app.py
def get_documents_for_user(cur, owner_id):
    query = f"""
        SELECT id,title,filename,uploaded_at
        FROM documents
        WHERE owner_id=%s
        ORDER BY uploaded_at DESC
    """ % owner_id
    cur.execute(query)
    return cur.fetchall()
```

**Fix:**
Substituída a string formatting por parametrização real do psycopg2 — o SQL e os parâmetros são passados separadamente ao `cur.execute()`, e o driver trata do escaping.

```python
# Depois — db.py
def get_user_by_username(cur, username):
    cur.execute(
        "SELECT id, username, password, is_disabled FROM users WHERE username = %s",
        (username,)
    )
    return cur.fetchone()
```

```python
# Depois — app.py
def get_documents_for_user(cur, owner_id):
    cur.execute(
        """
        SELECT id, title, filename, uploaded_at
        FROM documents
        WHERE owner_id = %s
        ORDER BY uploaded_at DESC
        """,
        (owner_id,)
    )
    return cur.fetchall()
```

O `prepare_query` em `utils.py` foi mantido mas já não é usado — devolve `sql, params` sem fazer formatting. Pode ser removido numa limpeza futura.

**Ficheiros:** `db.py`, `app.py`, `utils.py`

---

## V-02 — OS Command Injection

---

## V-03 — Upload sem validação

---

## V-04 — IDOR `/documents/<id>`

---

## V-05 — Autenticação insegura ✅

**Problema:**
Duas falhas em simultâneo. Primeiro, a lógica de autenticação tinha um bypass total para admin por precedência de operadores — qualquer pessoa que soubesse o username `admin` entrava sem password. Segundo, as passwords estavam guardadas em plaintext na base de dados.

```python
# Antes — app.py
is_admin = username == "admin"

if user and (user[2] == password and not user[3]) or is_admin:
    flask.session["user_id"] = user[0] if username != "admin" else 1
    flask.session["username"] = user[1] if username != "admin" else username
```

```sql
-- Antes — db/init.sql
INSERT INTO users (username, password, is_disabled) VALUES
('admin', 'L|fP1D%327mB', FALSE),
('alice', 'tth1mJj5?£58', FALSE),
('bob', 'De586:Iq6}?!', FALSE);
```

**Fix:**
Removido o bypass do admin e substituída a comparação de plaintext por `bcrypt.checkpw`. As passwords na base de dados foram substituídas por hashes bcrypt.

```python
# Depois — app.py
if user and not user[3] and bcrypt.checkpw(password.encode("utf-8"), user[2].encode("utf-8")):
    flask.session["user_id"] = user[0]
    flask.session["username"] = user[1]
```

```sql
-- Depois — db/init.sql
INSERT INTO users (username, password, is_disabled) VALUES
('admin', '$2b$12$6BnTJxmeFECG7AbuYWEjVumyRyxBYrtNgDOCElfcTaghwc9uhCSC6', FALSE),
('alice', '$2b$12$tQ1obAxwA4FGyi/4MWHMQe5a.AFdoQ9flqrrbg0sj2M5Ea8XEMzJe', FALSE),
('bob', '$2b$12$p60o3qELhyx9HTi4.wjq3ers2cUHGJWrVhRt5z3kE8mE9aNJBiozy', FALSE);
```

**Ficheiros:** `app.py`, `db/init.sql`

---

## V-06 — IDOR `/documents?user_id=X`

---

## V-07 — Sem RBAC

---

## V-08 — XSS refletido via `?uploaded=`

---

## V-09 — XSS armazenado via `data-title`

---

## V-10 — Sem CSRF

---

## V-11 — `.env` não está no `.gitignore`

---

## V-12 — `debug=True` em produção

---

## V-13 — Credenciais da BD hardcoded no Dockerfile

---

## V-14 — `SECRET_KEY` com fallback fraco ✅

**Problema:**
Se a variável de ambiente `SECRET_KEY` não estivesse definida, a app usava `"dev-secret"` como fallback. Esta chave é pública, curta e previsível. O Flask usa a `secret_key` para assinar os cookies de sessão — se um atacante a conhecer, consegue forjar um cookie com qualquer `user_id`, incluindo o do admin.

```python
# Antes — app.py
app.secret_key = os.getenv("SECRET_KEY", "dev-secret")
```

```
# Antes — .env
SECRET_KEY=dev-secret-key
```

**Fix:**
A app passa a recusar arrancar se a `SECRET_KEY` não estiver definida. O valor no `.env` foi substituído por uma chave gerada com `secrets.token_hex(32)`.

```python
# Depois — app.py
secret_key = os.getenv("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY não está definida")
app.secret_key = secret_key
```

```
# Depois — .env
SECRET_KEY=<chave gerada com secrets.token_hex(32)>
```

**Ficheiros:** `app.py`, `.env`

---

## V-15 — Sem rate limiting no login

---

## V-16 — Sem audit logging

---

## V-17 — Cookies sem flags de segurança

---

## V-18 — Sem security headers HTTP

---

## V-19 — PyYAML 5.1 vulnerável 

**Problema:**
A versão 5.1 do PyYAML tem CVEs conhecidos que permitem execução de código arbitrário (RCE) através de deserialização de YAML não segura.

```txt
# Antes — requirements.txt
PyYAML==5.1
```

**Fix:**
Atualizada a versão para 6.0.2.

```txt
# Depois — requirements.txt
PyYAML==6.0.2
```

**Ficheiros:** `requirements.txt`

**Referência** https://nvd.nist.gov/vuln/detail/cve-2020-14343

---

## V-20 — Volume mount expõe código fonte