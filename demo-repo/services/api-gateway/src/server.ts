import https from 'node:https';
import { readFileSync } from 'node:fs';
import express from 'express';
import pino from 'pino';
import { requestId } from './middleware/requestId.js';
import { requireAuth } from './auth/jwt.js';

const log = pino({ name: 'api-gateway' });
const app = express();

app.use(express.json({ limit: '256kb' }));
app.use(requestId);

app.get('/healthz', (_req, res) => res.json({ ok: true }));

app.use('/v1', requireAuth);
app.post('/v1/payments', async (req, res) => {
  const upstream = await fetch(`${process.env.PAYMENTS_URL}/payments`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-request-id': res.locals.requestId },
    body: JSON.stringify(req.body),
  });
  res.status(upstream.status).json(await upstream.json());
});

const tlsOptions: https.ServerOptions = {
  key: readFileSync(process.env.TLS_KEY_PATH ?? '/etc/harbor/tls/tls.key'),
  cert: readFileSync(process.env.TLS_CERT_PATH ?? '/etc/harbor/tls/tls.crt'),
  minVersion: 'TLSv1.2',
  ecdhCurve: 'prime256v1:secp384r1',
  ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384',
  honorCipherOrder: true,
};

const port = Number(process.env.PORT ?? 8443);
https.createServer(tlsOptions, app).listen(port, () => {
  log.info({ port }, 'api-gateway listening');
});
