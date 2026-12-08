import type {IncomingMessage} from 'node:http';
import {Strategy} from 'passport-strategy';
import {parseAuthorizationScheme} from './authorization.ts';

/**
 * Verify a Bearer token. Resolve with the user on success, or `false` when
 * the token is invalid. A rejection is treated as a server error.
 */
export type BearerVerify<User> = (token: string) => Promise<User | false>;

export interface BearerStrategyOptions {
  /** Strategy name used with `passport.authenticate()`. Defaults to `bearer`. */
  name?: string;
}

export type BearerAuthorization =
  | {kind: 'token'; token: string}
  | {kind: 'challenge'}
  | {kind: 'malformed'};

// b64token syntax (RFC 6750, section 2.1)
const tokenPattern = /^[A-Za-z0-9\-._~+/]+=*$/u;

/**
 * Parse an `Authorization` header for a Bearer token (RFC 6750).
 *
 * - `challenge`: no header, or another scheme
 * - `malformed`: Bearer scheme, but the token is missing or not a valid b64token
 *
 * Only the `Authorization` header is read; tokens in the query string or
 * request body are not accepted.
 */
export function parseBearerAuthorization(header: string | undefined): BearerAuthorization {
  const scheme = parseAuthorizationScheme(header, 'Bearer');

  if (scheme.kind !== 'credentials') {
    return scheme;
  }

  if (!tokenPattern.test(scheme.credentials)) {
    return {kind: 'malformed'};
  }

  return {kind: 'token', token: scheme.credentials};
}

/** Passport strategy for HTTP Bearer token authentication. */
export class BearerStrategy<User> extends Strategy {
  readonly name: string;
  // Not #private: passport runs authenticate() on Object.create(strategy), which cannot see #private fields
  private readonly verify: BearerVerify<User>;

  constructor(verify: BearerVerify<User>, {name = 'bearer'}: BearerStrategyOptions = {}) {
    super();
    this.name = name;
    this.verify = verify;
  }

  override authenticate(req: IncomingMessage): void {
    const authorization = parseBearerAuthorization(req.headers.authorization);

    if (authorization.kind === 'challenge') {
      // No error code when the request carries no token (RFC 6750, section 3.1)
      this.fail('Bearer', 401);
      return;
    }

    if (authorization.kind === 'malformed') {
      this.fail('Bearer error="invalid_request"', 400);
      return;
    }

    this.verify(authorization.token)
      .then(user => {
        if (user === false) {
          this.fail('Bearer error="invalid_token"', 401);
          return;
        }

        this.success(user);
      })
      .catch((err: unknown) => {
        this.error(err instanceof Error ? err : new Error(String(err)));
      });
  }
}
