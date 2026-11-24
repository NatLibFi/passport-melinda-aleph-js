import assert from 'node:assert';
import {describe, it} from 'node:test';
import {createAlephOptions, generatePassportMiddlewares, removePassword, type AlephOptionsInput, type LocalUser} from '../src/index.ts';

const alephOptions: AlephOptionsInput = {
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
    const incomplete: AlephOptionsInput = {xServiceURL: 'https://example.invalid'};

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
    const incomplete: AlephOptionsInput = {xServiceURL: 'https://example.invalid'};

    assert.throws(
      () => createAlephOptions(incomplete),
      {message: 'Incomplete Aleph options: "xServiceURL", "userLibrary", "ownAuthzURL" and "ownAuthzApiKey" must be non-empty strings'}
    );
  });

  it('Should throw for empty fields', () => {
    const empty: AlephOptionsInput = {xServiceURL: '', userLibrary: 'foo', ownAuthzURL: 'https://example.invalid', ownAuthzApiKey: 'bar'};

    assert.throws(() => createAlephOptions(empty));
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
