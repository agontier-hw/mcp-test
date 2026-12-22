# fake-oauth-mcp

Minimal MCP server to test OAuth `authorization_code` against any OpenID Connect provider issuing JWT access tokens.

```sh
npm install
ISSUER=https://idp.example.com npm start
```

The MCP endpoint is `/mcp`. Tools: `whoami` (token claims) and `echo`.

| Variable | Default | |
|---|---|---|
| `ISSUER` | required | Exact `iss` of the tokens |
| `AUDIENCE` | not checked | Expected `aud` |
| `SCOPES` | `openid profile` | Scopes advertised to the client |
| `PORT` | `8080` | |
