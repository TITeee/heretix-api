import axios, { type AxiosRequestConfig } from 'axios';

/** What is left of a failed request: why it failed, and nothing of what was sent. */
export class SecretRequestError extends Error {
  constructor(
    message: string,
    /** Node's or axios' code, e.g. ECONNRESET. */
    readonly code?: string,
    /** The HTTP status, when there was an answer. */
    readonly status?: number,
  ) {
    super(message);
    this.name = 'SecretRequestError';
  }
}

/**
 * Sends a request that carries a secret (an API key, a client secret, a bearer token) and returns
 * the answer's body. Every such request goes through here, for two reasons:
 *
 * - axios follows redirects, and drops only the headers it knows (Authorization, Cookie): a key in
 *   another header, or a secret in the body, goes along to wherever the redirect points. None is
 *   followed here.
 * - axios attaches the whole request to its errors, so logging one writes the secret to the log.
 *   The error thrown here has the message, code and status only, and no `cause`.
 */
export async function secretRequest<T>(config: AxiosRequestConfig): Promise<T> {
  try {
    return (await axios.request<T>({ ...config, maxRedirects: 0 })).data;
  } catch (err) {
    if (!axios.isAxiosError(err)) throw new SecretRequestError(err instanceof Error ? err.message : 'The request failed');
    const status = err.response?.status;
    throw new SecretRequestError(
      status && status >= 300 && status < 400
        ? `${err.message}: a redirect, which is not followed because the request carries a secret`
        : err.message,
      err.code,
      status,
    );
  }
}
