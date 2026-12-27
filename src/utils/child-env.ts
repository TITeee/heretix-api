const SECRET_NAME = /KEY|SECRET|PASSWORD|TOKEN|DATABASE_URL/i;

/**
 * The environment for a program that needs none of this API's credentials (the browser,
 * git). Everything else stays: PATH, a proxy, certificate settings.
 *
 * It keeps credentials out of what the program may log or report. It is not a barrier
 * against a program taken over: that one runs as the same user, and can read this
 * process's own environment.
 */
export function envWithoutSecrets(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(env).filter(([name]) => !SECRET_NAME.test(name)));
}

/**
 * The environment for an import job: the database and the sources' credentials, but not
 * the keys that clients call this API with, which no import uses.
 */
export function envWithoutApiKeys(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(env).filter(([name]) => name !== 'API_KEY' && name !== 'ADMIN_API_KEY'));
}
