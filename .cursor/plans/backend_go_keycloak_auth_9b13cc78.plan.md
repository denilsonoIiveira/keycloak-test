---
name: Backend Go Keycloak Auth
overview: "Implementar o backend Go com Gin que integra ao Keycloak 26+ (realm verttice): endpoint de login via grant password, validação JWT com JWKS, middleware para extrair tenant e roles do token, e base para aplicar regras de client-admin."
todos: []
isProject: false
---

# Plano: Backend Go com autenticação Keycloak (realm verttice)

## Contexto

- **Keycloak**: realm `verttice`, client OIDC com Direct access grants (password flow).
- **Token**: validado via JWKS em `/realms/verttice/protocol/openid-connect/certs`; claims relevantes: `tenant` (array, ex. `["acme"]`), `realm_access.roles`, `preferred_username`, `email`, `name`.
- **Regras**: tenant sempre do JWT; client-admin só gerencia usuários do próprio grupo; Verttice cria admins por grupo.

## Arquitetura do backend

```mermaid
flowchart LR
  subgraph client [Cliente]
    A[username/password]
  end
  subgraph backend [Backend Go]
    B[POST /login]
    C[Keycloak Token API]
    D[JWT validation]
    E[Middleware]
    F[Handlers]
  end
  subgraph keycloak [Keycloak]
    K[Token endpoint]
    JWKS[JWKS]
  end
  A --> B
  B --> C
  C --> K
  K --> B
  B --> F
  F --> E
  E --> D
  D --> JWKS
```

## 1. Dependências ([go.mod](go.mod))

- `github.com/gin-gonic/gin` — HTTP e middleware
- `github.com/golang-jwt/jwt/v5` — parsing e validação de JWT
- `github.com/MicahParks/keyfunc/v2` — JWKS → chaves para validação
- Opcional: `github.com/joho/godotenv` para `.env` em desenvolvimento

## 2. Estrutura de pastas sugerida

```
cmd/server/main.go          # entrypoint, carrega config e sobe o Gin
internal/config/config.go    # Keycloak URL, realm, client ID/secret, JWKS URL
internal/auth/
  token.go                  # Troca username/password por tokens (password grant)
  jwks.go                   # Cliente JWKS (keyfunc) e validação do access_token
  claims.go                 # Struct das claims (tenant, realm_access.roles, etc.)
internal/middleware/
  auth.go                   # Extrai Bearer, valida JWT, preenche context (tenant, roles, user)
internal/handlers/
  login.go                  # POST /login (body: username, password) → chama auth.Token, retorna tokens
internal/context/context.go # Chaves e helpers de context (tenant, roles, username)
```

## 3. Configuração ([internal/config/config.go](internal/config/config.go))

Variáveis de ambiente (ex.: `.env` ou container):

- `KEYCLOAK_URL` — base (ex.: `http://keycloak:8080` ou `http://localhost:8080`)
- `KEYCLOAK_REALM` — `verttice`
- `KEYCLOAK_CLIENT_ID` — ID do client OIDC do front
- `KEYCLOAK_CLIENT_SECRET` — secret do client (para password grant)
- `KEYCLOAK_JWKS_URL` — derivado de `KEYCLOAK_URL` + `/realms/verttice/protocol/openid-connect/certs` (ou configurável)

Construir URLs do token e do JWKS a partir de `KEYCLOAK_URL` e `KEYCLOAK_REALM`.

## 4. Login (password grant)

- **Handler** `POST /login`: lê `username` e `password` do JSON; não expor tenant no body (tenant vem só do token depois).
- **internal/auth/token.go**:  
  - `ExchangePassword(ctx, username, password) (accessToken, refreshToken string, expiresIn int, err)`  
  - POST para `{KEYCLOAK_URL}/realms/{realm}/protocol/openid-connect/token` com `grant_type=password`, `client_id`, `client_secret`, `username`, `password`.  
  - Retornar `access_token`, `refresh_token`, `expires_in` (e opcionalmente `token_type`) para o cliente.

Tratar 401/400 do Keycloak e devolver erro adequado (sem vazar detalhes).

## 5. Claims e validação JWT

- **internal/auth/claims.go**: struct que implementa `jwt.Claims` (RegisteredClaims) e adiciona:
  - `Tenant []string` (map do claim `tenant`)
  - `RealmAccess struct { Roles []string }` (map de `realm_access.roles`)
  - `PreferredUsername`, `Email`, `Name` (strings)
- **internal/auth/jwks.go**:
  - Inicializar `keyfunc` a partir de `KEYCLOAK_JWKS_URL` (cache automático pelo keyfunc).
  - Função `ValidateAccessToken(tokenString string) (*Claims, error)`: parse JWT, validar assinatura com JWKS, validar `exp`, `iss` (issuer do realm verttice), `aud` se necessário.
  - Retornar `*Claims` preenchido para uso no middleware.

## 6. Middleware de autenticação ([internal/middleware/auth.go](internal/middleware/auth.go))

- Ler header `Authorization: Bearer <access_token>`.
- Se não houver token: 401.
- Chamar `ValidateAccessToken`; se inválido: 401.
- Colocar no context (usando [internal/context](internal/context)): tenant (primeiro elemento de `claims.Tenant` ou lista), roles (`realm_access.roles`), preferred_username, email, name.
- Próximos handlers leem tenant/roles do context, **nunca** do body/query.

## 7. Context ([internal/context/context.go](internal/context/context.go))

- Tipo chave privado para evitar colisões.
- Funções: `WithTenant(ctx, tenant)`, `Tenant(ctx)`, `WithRoles(ctx, roles)`, `Roles(ctx)`, `WithUser(ctx, username, email, name)`, `User(ctx)`.
- Helpers: `HasRole(ctx, role string)`, `IsVertticeAdmin(ctx)`, `IsClientAdmin(ctx)` (úteis para regras client-admin).

## 8. Regras client-admin (base para uso futuro)

- **Sempre** obter tenant e roles do context (extraídos do JWT no middleware), nunca do body.
- Em qualquer endpoint que crie/edite/delete usuários de um grupo:
  - Se o usuário tem apenas `client-admin`: verificar se o tenant do context é o mesmo do grupo alvo; caso contrário, 403.
  - Se tem `verttice-admin`: permitir qualquer grupo.
- Não implementar ainda os endpoints de gestão de usuários; apenas deixar a base (context + helpers) e documentar essa regra em comentário ou doc interna.

## 9. Rotas e main ([cmd/server/main.go](cmd/server/main.go))

- `POST /login` — handler de login (sem middleware de JWT).
- Grupo de rotas protegidas (ex.: `/api`) com `middleware.Auth()`; exemplo `GET /api/me` que devolve tenant e roles do context (útil para testes).
- Servir em porta configurável (ex.: `:8081` ou `PORT`).

## 10. Segurança e boas práticas

- Não logar senha nem access_token completo.
- Client secret apenas em variável de ambiente (nunca em código).
- Em produção: HTTPS; Keycloak em HTTPS; CORS alinhado ao front (ex.: `http://localhost:3000`).
- Tratar expiração do JWKS cache (keyfunc já lida com isso).

## Ordem de implementação sugerida

1. **config** — struct e leitura de env.  
2. **auth/claims** — struct de claims.  
3. **auth/jwks** — keyfunc + `ValidateAccessToken`.  
4. **auth/token** — `ExchangePassword`.  
5. **context** — chaves e helpers.  
6. **middleware/auth** — Bearer + validação + preenchimento do context.  
7. **handlers/login** — POST /login.  
8. **handlers/me** (opcional) — GET /api/me para validar middleware.  
9. **main** — wire de rotas, middleware e servidor.

Nenhuma alteração no [docker-compose.yaml](docker-compose.yaml) é obrigatória para desenvolvimento (backend pode rodar no host apontando para `http://localhost:8080`). Se quiser rodar o backend no Compose depois, basta adicionar um service `auth` e variáveis de ambiente.
