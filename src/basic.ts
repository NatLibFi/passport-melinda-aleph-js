import type {IncomingMessage} from 'node:http';
import {Strategy} from 'passport-strategy';
import {parseAuthorizationScheme} from './authorization.ts';

/**
 * Verify Basic credentials. Resolve with the user on success, or `false` when
 * the credentials are invalid. A rejection is treated as a server error.
 */
export type BasicVerify<User> = (username: string, password: string) => Promise<User | false>;

export interface BasicStrategyOptions {
  /** Strategy name used with `passport.authenticate()`. Defaults to `basic`. */
  name?: string;
}

export type BasicAuthorization =
  | {kind: 'credentials'; username: string; password: string}
  | {kind: 'challenge'}
  | {kind: 'malformed'};

/**
 * Parse an `Authorization` header for HTTP Basic credentials (RFC 7617).
 *
 * - `challenge`: no header, another scheme, or an empty username/password
 * - `malformed`: Basic scheme, but the credentials cannot be parsed
 *
 * The user-id ends at the first colon; the password may contain colons.
 */
export function parseBasicAuthorization(header: string | undefined): BasicAuthorization {
  const scheme = parseAuthorizationScheme(header, 'Basic');

  if (scheme.kind !== 'credentials') {
    return scheme;
  }

  const decoded = Buffer.from(scheme.credentials, 'base64').toString('utf8');
  const separator = decoded.indexOf(':');

  if (separator === -1) {
    return {kind: 'malformed'};
  }

  const username = decoded.slice(0, separator);
  const password = decoded.slice(separator + 1);

  if (!username || !password) {
    return {kind: 'challenge'};
  }

  return {kind: 'credentials', username, password};
}

// RFC 7617 requires a realm in the Basic challenge (there is a single protection space here);
// charset tells clients the credentials are decoded as UTF-8 (RFC 7617, section 2.1)
const challenge = 'Basic realm="Melinda", charset="UTF-8"';

/** Passport strategy for HTTP Basic authentication. */
export class BasicStrategy<User> extends Strategy {
  readonly name: string;
  // Not #private: passport runs authenticate() on Object.create(strategy), which cannot see #private fields
  private readonly verify: BasicVerify<User>;

  constructor(verify: BasicVerify<User>, {name = 'basic'}: BasicStrategyOptions = {}) {
    super();
    this.name = name;
    this.verify = verify;
  }

  override authenticate(req: IncomingMessage): void {
    const authorization = parseBasicAuthorization(req.headers.authorization);

    if (authorization.kind === 'challenge') {
      this.fail(challenge, 401);
      return;
    }

    if (authorization.kind === 'malformed') {
      this.fail(400);
      return;
    }

    this.verify(authorization.username, authorization.password)
      .then(user => {
        if (user === false) {
          this.fail(challenge, 401);
          return;
        }

        this.success(user);
      })
      .catch((err: unknown) => {
        this.error(err instanceof Error ? err : new Error(String(err)));
      });
  }
}
