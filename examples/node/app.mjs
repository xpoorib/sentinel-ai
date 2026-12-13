import express from 'express';
import { createClient, sentinelMiddleware } from '@sentinel/node';

const client = createClient({
  endpoint: process.env.SENTINEL_ENDPOINT,
  token: process.env.SENTINEL_APPLICATION_TOKEN,
  allowInsecureLocalhost: process.env.SENTINEL_ALLOW_LOCAL_HTTP === 'true',
});
const app = express();
app.use(sentinelMiddleware(client, reason => console.error('Sentinel reporting failed:', reason)));
app.get('/health', (_req, res) => res.json({status:'ok'}));
app.listen(3001, '127.0.0.1', () => console.log('Example running on 127.0.0.1:3001'));
