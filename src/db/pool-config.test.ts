import { describe, expect, it } from 'vitest';
import pg from 'pg';
import { poolConfig } from './pool-config.js';

/** What pg connects with, without connecting. */
function connection(url: string) {
  const { host, port, user, password, database, ssl } = new pg.Client(poolConfig({ DATABASE_URL: url })) as pg.Client & { ssl: unknown };
  return { host, port, user, password, database, ssl };
}

describe('poolConfig', () => {
  it('connects as before to a plain URL', () => {
    const plain = { host: 'db', port: 5432, user: 'postgres', password: 'changeme', database: 'heretix', ssl: false };
    expect(connection('postgresql://postgres:changeme@db:5432/heretix')).toEqual(plain);
    expect(connection('postgresql://postgres:changeme@db/heretix?schema=public')).toEqual(plain);
    expect(connection('postgresql://postgres:changeme@db/heretix?sslmode=disable')).toEqual(plain);
  });

  it('decodes the user, the password and the database name', () => {
    expect(connection('postgresql://a%40b:p%40ss%2Fw%23rd%251@db/my%20db')).toMatchObject({ user: 'a@b', password: 'p@ss/w#rd%1', database: 'my db' });
  });

  it.each(['require', 'verify-full'])('uses TLS and checks the certificate with sslmode=%s', (mode) => {
    const { ssl } = connection(`postgresql://u:p@db/d?sslmode=${mode}`);
    expect(ssl).toBeTruthy();
    expect(ssl).not.toHaveProperty('rejectUnauthorized', false);
  });

  it('uses TLS without checking the certificate with sslmode=no-verify', () => {
    expect(connection('postgresql://u:p@db/d?sslmode=no-verify').ssl).toEqual({ rejectUnauthorized: false });
  });

  it('refuses to start without a DATABASE_URL', () => {
    expect(() => poolConfig({})).toThrow('DATABASE_URL is not set');
    expect(() => poolConfig({ DATABASE_URL: '' })).toThrow('DATABASE_URL is not set');
  });

  it('takes the pool size from DATABASE_POOL_MAX', () => {
    expect(poolConfig({ DATABASE_URL: 'postgresql://db/d' }).max).toBe(20);
    expect(poolConfig({ DATABASE_URL: 'postgresql://db/d', DATABASE_POOL_MAX: '5' }).max).toBe(5);
  });
});
