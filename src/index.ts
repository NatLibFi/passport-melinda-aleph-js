import {readFileSync} from 'fs';
import passport from 'passport';
import type {PassportStatic} from 'passport';
import {v4 as uuid} from 'uuid';
import createDebugLogger from 'debug';
import {BasicStrategy} from './basic.ts';
import {BearerStrategy} from './bearer.ts';
import {createService, isCompleteAlephOptions, type AlephOptions, type MelindaUser} from './service.ts';
import {Error as AuthenticationError} from '@natlibfi/melinda-commons';

export type {AlephOptions, MelindaUser} from './service.ts';
export {createAlephOptions} from './service.ts';

/**
 * A local user record. Requires an id and a password, and may carry any of the
 * MelindaUser profile fields (displayName, name, emails, organization, authorization).
 */
export interface LocalUser extends Partial<Omit<MelindaUser, 'id'>> {
  id: string;
  password: string;
}

/** A local user record without its password, as returned by the bearer strategy. */
export type LocalUserWithoutPassword = Omit<LocalUser, 'password'>;

/** Middleware returned by {@link passport.authenticate}. */
type AuthenticateMiddleware = ReturnType<PassportStatic['authenticate']>;

export interface AlephPassportMiddlewares {
  kind: 'aleph';
  credentials: AuthenticateMiddleware;
}

export interface LocalPassportMiddlewares {
  kind: 'local';
  credentials: AuthenticateMiddleware;
  token: AuthenticateMiddleware;
}

export type PassportMiddlewares = AlephPassportMiddlewares | LocalPassportMiddlewares;

export interface GeneratePassportMiddlewaresOptions {
  /** May be incomplete: without a complete Aleph config, local users are used (development and test only). */
  alephOptions?: Partial<AlephOptions>;
  localUsers?: string;
}

/** Basic strategy authenticating against Aleph. Throws on construction when a config field is empty or missing. */
export class AlephStrategy extends BasicStrategy<MelindaUser> {
  constructor(options: AlephOptions) {
    const {authenticate} = createService(options);

    super(async (username, password) => {
      try {
        return await authenticate({username, password});
      } catch (err) {
        if (err instanceof AuthenticationError) {
          return false;
        }

        throw err;
      }
    }, {name: 'melinda'});
  }
}

/**
 * Build the passport authentication middlewares for Melinda.
 *
 * When a valid `alephOptions` object is provided, the real Aleph strategy is
 * registered. Otherwise, if `localUsers` is a string and the process is running
 * in a development or test environment, a local-file based basic + bearer
 * strategy is registered (local users are only allowed for development and
 * automated tests).
 *
 * The `localUsers` string is either a `file://` path to a JSON file, or a
 * stringified JSON array of {@link LocalUser} records.
 */
export function generatePassportMiddlewares({alephOptions, localUsers}: GeneratePassportMiddlewaresOptions): PassportMiddlewares {
  const debug = createDebugLogger('@natlibfi/passport-melinda-aleph:generatePassportMiddlewares');

  if (alephOptions && isCompleteAlephOptions(alephOptions)) {
    return initAlephMiddleware(alephOptions);
  }

  // Local users are only allowed for development purposes and automated tests
  const isDevelopmentEnvironment = process.env['NODE_ENV'] === 'development';
  const isTestEnvironment = process.env['NODE_ENV'] === 'test';
  const allowLocalUsers = isDevelopmentEnvironment || isTestEnvironment;

  if (allowLocalUsers && typeof localUsers === 'string') {
    return initLocalMiddlewares(localUsers);
  }

  throw new Error('No configuration for passport strategies');

  function initAlephMiddleware(options: AlephOptions): PassportMiddlewares {
    passport.use(new AlephStrategy(options));
    debug('enabling Aleph (melinda) passport strategy');

    return {
      kind: 'aleph',
      credentials: passport.authenticate('melinda', {session: false})
    };
  }

  function initLocalMiddlewares(localUsersConfig: string): PassportMiddlewares {
    const users = parseLocalUsers(localUsersConfig);
    const localSessions = new Map<string, LocalUserWithoutPassword>();

    passport.use(new BasicStrategy(async (reqUsername, reqPassword) => {
      const user = users.find(({id, password}) => reqUsername === id && reqPassword === password);
      return user ? getOrCreateToken(user) : false;
    }));
    passport.use(new BearerStrategy(async reqToken => localSessions.get(reqToken) ?? false));

    debug('enabling local passport strategy');

    return {
      kind: 'local',
      credentials: passport.authenticate('basic', {session: false}),
      token: passport.authenticate('bearer', {session: false})
    };

    function getOrCreateToken(user: LocalUser): string {
      const existingToken = [...localSessions].find(([, session]) => session.id === user.id)?.[0];

      if (existingToken) {
        return existingToken;
      }

      const newToken = uuid().replace(/-/gu, '');
      localSessions.set(newToken, removePassword(user));

      return newToken;
    }
  }
}

/** Parse a `localUsers` config string (`file://…` path or stringified JSON) into user records. */
function parseLocalUsers(localUsersConfig: string): LocalUser[] {
  if (localUsersConfig.startsWith('file://')) {
    const str = readFileSync(localUsersConfig.replace(/^file:\/\//u, ''), 'utf8');
    return parse(str);
  }

  return parse(localUsersConfig);

  function parse(str: string): LocalUser[] {
    let data: unknown;
    try {
      data = JSON.parse(str);
    } catch {
      throw new Error('Could not parse local users');
    }

    if (!Array.isArray(data)) {
      throw new Error('local users must be an array');
    }

    const users = data.filter(isLocalUser);
    if (users.length !== data.length) {
      throw new Error('Each local user must be an object with string "id" and "password" fields');
    }
    return users;
  }
}

function isLocalUser(value: unknown): value is LocalUser {
  return typeof value === 'object' && value !== null
    && 'id' in value && typeof value['id'] === 'string'
    && 'password' in value && typeof value['password'] === 'string';
}

/** Return a copy of a local user with the password field removed. */
export function removePassword(user: LocalUser): LocalUserWithoutPassword {
  const {password: _password, ...userWithoutPassword} = user;
  return userWithoutPassword;
}
