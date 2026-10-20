import { Pool } from 'pg';

const connectionString = process.env['DB_URL'];

if (!connectionString) {
    throw new Error('DB_URL environment variable is required');
}

export const db = new Pool({ connectionString });
