import express from 'express';
import { router as ordersRouter } from './orders';

export const app = express();

app.use(express.json());
app.use('/api/v1', ordersRouter);

app.get('/health', (_req, res) => res.json({ status: 'ok' }));

if (require.main === module) {
  const port = Number(process.env['PORT'] ?? 3000);
  app.listen(port, () => {
    console.log(`api listening on :${port}`);
  });
}
