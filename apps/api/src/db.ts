import pg from 'pg';
export type Database = Pick<pg.Pool, 'query' | 'connect'>;
export function createPool(connectionString: string): pg.Pool {
  if (!connectionString) throw new Error('DATABASE_URL is required');
  return new pg.Pool({ connectionString });
}

export async function transaction<T>(db: Database, work: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}
