# Login com JWT — API Go + CLI + Postgres

Exemplo mínimo e completo de autenticação:

1. A **CLI** pede email/password e envia `POST /login` à API.
2. A **API** verifica a password com bcrypt contra o Postgres e devolve um **JWT** (HS256, 15 min).
3. A CLI guarda o token em `~/.config/go-jwt-auth/token.json` (permissões `0600`).
4. Nos comandos seguintes, a CLI envia `Authorization: Bearer <token>` e a API valida assinatura, emissor, audiência e expiração.

```
CLI  --(email+password)-->  API  --(SELECT)-->  Postgres
CLI  <--(JWT assinado)----  API
CLI  --(Bearer JWT)------>  API /me
```

## Pré-requisitos

- Go 1.24+ (nesta máquina: `export PATH=/nix/store/6pavbn9myjkx0djx70hm7q4rdrv7q2iw-go-1.27.3/bin:$PATH`)
- Docker com Compose (para o Postgres)

## 1. Base de dados

```bash
cd /home/ragton/Projetos/go-jwt-auth
docker compose up -d
docker compose exec -T postgres psql -U postgres -d authdb -f /docker-entrypoint-initdb.d/01-schema.sql
```

O `schema.sql` também é executado automaticamente na primeira criação do volume.

> Se a porta 5432 já estiver ocupada (ex.: Postgres local), mude o mapeamento no
> `docker-compose.yml` para `"5433:5432"` e ajuste a porta em `DATABASE_URL`.

## 2. Criar um utilizador de teste

```bash
export DATABASE_URL='postgres://postgres:postgres@localhost:5432/authdb?sslmode=disable'
go run ./cmd/seed -email utilizador@example.com -password 'senha-segura-123'
```

> Evite passwords em flags em produção (ficam no histórico da shell). Use
> `read -s SEED_PASSWORD` + `export SEED_PASSWORD` e omita a flag.

## 3. Arrancar a API

```bash
export JWT_SECRET='troque-isto-por-uma-chave-aleatoria-com-mais-de-32-caracteres'
export JWT_TTL='15m'   # opcional
go run ./cmd/server
```

## 4. Usar a CLI

```bash
export AUTH_URL='http://localhost:8080'   # opcional (default)

go run ./cmd/cli login      # pede email e password; guarda o token
go run ./cmd/cli whoami     # usa o token -> {"id":1,"email":"..."}
go run ./cmd/cli logout     # apaga o token local
```

Teste direto com `curl`:

```bash
TOKEN=$(curl -sS -X POST http://localhost:8080/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"utilizador@example.com","password":"senha-segura-123"}' \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

curl -sS http://localhost:8080/me -H "Authorization: Bearer $TOKEN"
curl -sS -i http://localhost:8080/me   # 401: token em falta
```

## Estrutura

| Ficheiro | Função |
| --- | --- |
| `cmd/server` | arranque da API e graceful shutdown |
| `cmd/cli` | comandos `login`, `whoami`, `logout` |
| `cmd/seed` | cria utilizadores com hash bcrypt |
| `internal/api` | handlers `/login`, `/me`, middleware Bearer |
| `internal/auth` | bcrypt + emissão/verificação do JWT |
| `internal/store` | acesso ao Postgres (`database/sql` + `lib/pq`) |
| `internal/client` | cliente HTTP da CLI |
| `internal/tokenstore` | ficheiro de sessão local (`0600`) |

## Notas de segurança

- `JWT_SECRET` deve vir de um gestor de segredos e ter ≥ 32 bytes aleatórios. Nunca o comite.
- Em produção, sirva a API por **HTTPS** — o token viaja no header e não deve circular em claro.
- O JWT tem validade curta (15 min). Para sessões longas, acrescente um **refresh token** com rotação, guardado em cookie `HttpOnly` + `Secure`.
- Nunca devolva mensagens diferentes para "utilizador não existe" e "password errada" (o código usa um hash bcrypt falso para manter o tempo semelhante).
- Se precisar de revogação imediata, mantenha uma denylist de `jti` (ou troque JWT por sessões no servidor).
- Para múltiplos serviços, use chaves assimétricas (RS256/EdDSA) em vez de HS256 partilhado.
