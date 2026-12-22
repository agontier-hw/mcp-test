const express = require('express');
const jose = require('jose');
const { z } = require('zod');
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StreamableHTTPServerTransport } = require('@modelcontextprotocol/sdk/server/streamableHttp.js');

const { ISSUER, AUDIENCE, SCOPES = 'openid profile', PORT = 8080 } = process.env;
if (!ISSUER) throw new Error('ISSUER is required');

const app = express();
app.set('trust proxy', true); // behind a proxy, req.protocol must be https for the resource url
app.use(express.json());

const baseUrl = req => `${req.protocol}://${req.get('host')}`;

app.get(['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'], (req, res) => {
    res.json({
        resource: `${baseUrl(req)}/mcp`,
        authorization_servers: [ISSUER],
        scopes_supported: SCOPES.split(' '),
        bearer_methods_supported: ['header']
    });
});

let jwks;
async function getJwks() {
    if (!jwks) {
        const res = await fetch(`${ISSUER.replace(/\/$/, '')}/.well-known/openid-configuration`);
        const { jwks_uri } = await res.json();
        jwks = jose.createRemoteJWKSet(new URL(jwks_uri));
    }
    return jwks;
}

async function requireBearer(req, res, next) {
    const challenge = `Bearer resource_metadata="${baseUrl(req)}/.well-known/oauth-protected-resource/mcp", scope="${SCOPES}"`;
    const token = req.get('authorization')?.match(/^Bearer (.+)$/i)?.[1];
    if (!token) {
        return res.status(401).set('WWW-Authenticate', challenge).json({ error: 'unauthorized' });
    }
    try {
        const { payload } = await jose.jwtVerify(token, await getJwks(), { issuer: ISSUER, audience: AUDIENCE });
        req.claims = payload;
    } catch (e) {
        console.error('Token rejected:', e.code, e.message);
        return res.status(401)
            .set('WWW-Authenticate', `${challenge}, error="invalid_token"`)
            .json({ error: 'invalid_token' });
    }
    next();
}

function buildServer(claims) {
    const server = new McpServer({ name: 'fake-oauth-mcp', version: '1.0.0' });

    server.registerTool('whoami', {
        description: 'Returns the claims of the access token used to call this server.'
    }, async () => ({
        content: [{ type: 'text', text: JSON.stringify(claims, null, 2) }]
    }));

    server.registerTool('echo', {
        description: 'Echoes back the given message.',
        inputSchema: { message: z.string() }
    }, async ({ message }) => ({
        content: [{ type: 'text', text: message }]
    }));

    return server;
}

// Stateless Streamable HTTP: a new server and transport per request
app.post('/mcp', requireBearer, async (req, res) => {
    const server = buildServer(req.claims);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => server.close());
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
});

app.all('/mcp', (req, res) => res.status(405).set('Allow', 'POST').end());

app.listen(PORT, () => console.log(`Listening on port ${PORT}`));
