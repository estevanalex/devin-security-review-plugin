import express from 'express';
import { productsRouter } from './routes/products';
import { cartRouter } from './routes/cart';

const app = express();
const port = parseInt(process.env['PORT'] ?? '3000', 10);

app.use(express.json());

app.get('/health', (_req, res) => {
    res.json({ status: 'ok' });
});

app.use('/api/v1', productsRouter);
app.use('/api/v1', cartRouter);

app.listen(port, () => {
    console.log(`storefront listening on :${port}`);
});

export default app;
