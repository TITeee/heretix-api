import { describe, it, expect } from 'vitest';
import { envWithoutApiKeys, envWithoutSecrets } from './child-env.js';

const settings = {
  PATH: '/usr/bin', HOME: '/home/heretix', TMPDIR: '/tmp', NODE_ENV: 'production',
  HTTPS_PROXY: 'http://proxy:3128', NO_PROXY: 'db', NODE_EXTRA_CA_CERTS: '/ca.pem', GIT_SSL_CAINFO: '/ca.pem',
};
const sources = {
  DATABASE_URL: 'x', NVD_API_KEY: 'x', WORDFENCE_API_KEY: 'x', CISCO_CLIENT_ID: 'id', CISCO_CLIENT_SECRET: 'x',
};
const apiKeys = { API_KEY: 'x', ADMIN_API_KEY: 'x' };

describe('envWithoutSecrets', () => {
  it('drops every credential and keeps the settings a program needs', () => {
    const env = envWithoutSecrets({ ...settings, ...sources, ...apiKeys, POSTGRES_PASSWORD: 'x', TEST_DATABASE_URL: 'x', github_token: 'x' });
    expect(env).toEqual({ ...settings, CISCO_CLIENT_ID: 'id' });
  });
});

describe('envWithoutApiKeys', () => {
  it("drops this API's own keys only", () => {
    expect(envWithoutApiKeys({ ...settings, ...sources, ...apiKeys })).toEqual({ ...settings, ...sources });
  });
});
