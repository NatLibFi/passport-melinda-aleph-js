import assert from 'node:assert';
import http from 'node:http';
import type {AddressInfo} from 'node:net';
import {after, before, describe, it} from 'node:test';
import {AlephStrategy, createAlephOptions, generatePassportMiddlewares, removePassword, type AlephOptions, type LocalUser} from '../src/index.ts';

const alephOptions: AlephOptions = {
  xServiceURL: 'https://example.invalid',
  userLibrary: 'foo',
  ownAuthzURL: 'https://example.invalid',
  ownAuthzApiKey: 'bar' // njsscan-ignore: node_api_key
};

describe('generatePassportMiddlewares', () => {
  it('Should initialize with local users from file', () => {
    const middlewares = generatePassportMiddlewares({
      localUsers: 'file://test-fixtures/localUsers.json'
    });

    assert.equal(typeof middlewares, 'object');
    assert.equal(middlewares.kind, 'local');
    assert.equal(Object.hasOwn(middlewares, 'credentials'), true);
    assert.equal(Object.hasOwn(middlewares, 'token'), true);
  });

  it('Should initialize with local users from stringified JSON', () => {
    const middlewares = generatePassportMiddlewares({
      localUsers: '[{"id": "foo", "password": "foo"}]'
    });

    assert.equal(typeof middlewares, 'object');
    assert.equal(middlewares.kind, 'local');
    assert.equal(Object.hasOwn(middlewares, 'credentials'), true);
    assert.equal(Object.hasOwn(middlewares, 'token'), true);
  });

  it('Should initialize with Aleph config', () => {
    const middlewares = generatePassportMiddlewares({alephOptions});

    assert.equal(typeof middlewares, 'object');
    assert.equal(middlewares.kind, 'aleph');
    assert.equal(Object.hasOwn(middlewares, 'credentials'), true);
    assert.equal(Object.hasOwn(middlewares, 'token'), false);
  });

  it('Should throw when no configuration is provided', () => {
    assert.throws(
      () => generatePassportMiddlewares({}),
      {message: 'No configuration for passport strategies'}
    );
  });

  it('Should throw when Aleph config is incomplete', () => {
    const incomplete: Partial<AlephOptions> = {xServiceURL: 'https://example.invalid'};

    assert.throws(
      () => generatePassportMiddlewares({alephOptions: incomplete}),
      {message: 'No configuration for passport strategies'}
    );
  });

  it('Should not enable local users outside development or test', () => {
    const original = process.env['NODE_ENV'];
    process.env['NODE_ENV'] = 'production';

    try {
      assert.throws(
        () => generatePassportMiddlewares({localUsers: '[{"id": "foo", "password": "foo"}]'}),
        {message: 'No configuration for passport strategies'}
      );
    } finally {
      process.env['NODE_ENV'] = original;
    }
  });
});

describe('createAlephOptions', () => {
  it('Should return the validated options for a complete input', () => {
    const options = createAlephOptions(alephOptions);

    assert.equal(options.xServiceURL, alephOptions.xServiceURL);
    assert.equal(options.userLibrary, alephOptions.userLibrary);
    assert.equal(options.ownAuthzURL, alephOptions.ownAuthzURL);
    assert.equal(options.ownAuthzApiKey, alephOptions.ownAuthzApiKey);
  });

  it('Should throw for incomplete input', () => {
    const incomplete: Partial<AlephOptions> = {xServiceURL: 'https://example.invalid'};

    assert.throws(
      () => createAlephOptions(incomplete),
      {message: 'Incomplete Aleph options: "xServiceURL", "userLibrary", "ownAuthzURL" and "ownAuthzApiKey" must be non-empty strings'}
    );
  });

  it('Should throw for empty fields', () => {
    const empty: AlephOptions = {xServiceURL: '', userLibrary: 'foo', ownAuthzURL: 'https://example.invalid', ownAuthzApiKey: 'bar'};

    assert.throws(() => createAlephOptions(empty));
  });
});

describe('AlephStrategy', () => {
  it('Should construct with complete raw options', () => {
    assert.equal(new AlephStrategy(alephOptions).name, 'melinda');
  });

  it('Should throw on construction when options are incomplete', () => {
    // Simulates an untyped (JavaScript) caller
    const incomplete = {xServiceURL: 'https://example.invalid'} as AlephOptions;
    assert.throws(() => new AlephStrategy(incomplete), {message: /^Incomplete Aleph options/u});
  });

  it('Should throw on construction when a field is empty', () => {
    assert.throws(() => new AlephStrategy({...alephOptions, ownAuthzApiKey: ''}), {message: /^Incomplete Aleph options/u});
  });
});

describe('removePassword', () => {
  it('Should remove the password field', () => {
    const user: LocalUser = {id: 'foo', password: 'bar'};
    const result = removePassword(user);

    assert.equal(Object.hasOwn(result, 'password'), false);
  });

  it('Should keep the id and other profile fields', () => {
    const user: LocalUser = {id: 'foo', password: 'bar', displayName: 'Foo Bar', authorization: ['admin']};
    const result = removePassword(user);

    assert.deepEqual(result, {id: 'foo', displayName: 'Foo Bar', authorization: ['admin']});
  });

  it('Should not mutate the original user', () => {
    const user: LocalUser = {id: 'foo', password: 'bar'};
    const result = removePassword(user);

    assert.notEqual(result, user);
    assert.deepEqual(user, {id: 'foo', password: 'bar'});
  });
});

describe('local middlewares over HTTP', () => {
  let baseURL = '';
  let server: http.Server;

  before(async () => {
    // Strategies are registered on the global passport instance, so register right before use
    const middlewares = generatePassportMiddlewares({localUsers: '[{"id": "foo", "password": "b:ar", "displayName": "Foo"}]'});
    if (middlewares.kind !== 'local') {
      throw new Error('Expected local middlewares');
    }
    const {credentials, token} = middlewares;

    server = http.createServer((req, res) => {
      const middleware = req.url === '/token' ? token : credentials;
      middleware(req, res, () => {
        res.end(JSON.stringify((req as http.IncomingMessage & {user?: unknown}).user));
      });
    });

    await new Promise<void>(resolve => server.listen(0, resolve));
    baseURL = `http://localhost:${(server.address() as AddressInfo).port}`;
  });

  after(() => {
    server.close();
  });

  const request = (path: string, authorization?: string) =>
    fetch(`${baseURL}${path}`, {headers: authorization ? {authorization} : {}});

  it('Should issue a token for valid credentials and accept it as Bearer', async () => {
    const basic = await request('/credentials', `Basic ${btoa('foo:b:ar')}`);
    assert.equal(basic.status, 200);
    const issuedToken: unknown = await basic.json();
    assert.equal(typeof issuedToken, 'string');

    const bearer = await request('/token', `Bearer ${String(issuedToken)}`);
    assert.equal(bearer.status, 200);
    assert.deepEqual(await bearer.json(), {id: 'foo', displayName: 'Foo'});
  });

  it('Should challenge invalid credentials', async () => {
    const response = await request('/credentials', `Basic ${btoa('foo:wrong')}`);
    assert.equal(response.status, 401);
    assert.equal(response.headers.get('www-authenticate'), 'Basic realm="Melinda", charset="UTF-8"');
  });

  it('Should reject unknown tokens', async () => {
    const response = await request('/token', 'Bearer unknown');
    assert.equal(response.status, 401);
    assert.equal(response.headers.get('www-authenticate'), 'Bearer error="invalid_token"');
  });

  it('Should not resolve tokens to inherited object members', async () => {
    for (const token of ['toString', 'constructor', 'hasOwnProperty']) {
      const response = await request('/token', `Bearer ${token}`);
      assert.equal(response.status, 401, token);
    }
  });
});
