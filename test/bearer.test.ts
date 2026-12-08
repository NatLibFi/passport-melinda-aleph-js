import assert from 'node:assert';
import {describe, it} from 'node:test';
import {BearerStrategy, parseBearerAuthorization, type BearerVerify} from '../src/bearer.ts';
import {runStrategy} from './strategyHarness.ts';

describe('parseBearerAuthorization', () => {
  it('Should parse the token', () => {
    assert.deepEqual(parseBearerAuthorization('Bearer abc123'), {kind: 'token', token: 'abc123'});
  });

  it('Should accept the scheme case-insensitively', () => {
    assert.deepEqual(parseBearerAuthorization('bearer abc123'), {kind: 'token', token: 'abc123'});
  });

  it('Should accept all b64token characters', () => {
    const token = 'aZ09-._~+/==';
    assert.deepEqual(parseBearerAuthorization(`Bearer ${token}`), {kind: 'token', token});
  });

  it('Should challenge when the header is missing', () => {
    assert.deepEqual(parseBearerAuthorization(undefined), {kind: 'challenge'});
    assert.deepEqual(parseBearerAuthorization(''), {kind: 'challenge'});
  });

  it('Should challenge on another scheme', () => {
    assert.deepEqual(parseBearerAuthorization('Basic Zm9vOmJhcg=='), {kind: 'challenge'});
    assert.deepEqual(parseBearerAuthorization('NotBearer abc'), {kind: 'challenge'});
  });

  it('Should report malformed tokens', () => {
    assert.deepEqual(parseBearerAuthorization('Bearer'), {kind: 'malformed'});
    assert.deepEqual(parseBearerAuthorization('Bearer abc def'), {kind: 'malformed'});
    assert.deepEqual(parseBearerAuthorization('Bearer ab=c'), {kind: 'malformed'});
    assert.deepEqual(parseBearerAuthorization('Bearer a"b'), {kind: 'malformed'});
  });
});

describe('BearerStrategy', () => {
  const run = <User>(verify: BearerVerify<User>, authorization?: string) =>
    runStrategy(new BearerStrategy(verify), authorization);

  it('Should default the name to bearer and accept a custom name', () => {
    const verify: BearerVerify<never> = () => Promise.resolve(false);
    assert.equal(new BearerStrategy(verify).name, 'bearer');
    assert.equal(new BearerStrategy(verify, {name: 'token'}).name, 'token');
  });

  it('Should succeed with the verified user', async () => {
    const outcome = await run(token => Promise.resolve({token}), 'Bearer abc123');
    assert.deepEqual(outcome, {action: 'success', user: {token: 'abc123'}});
  });

  it('Should challenge with invalid_token when verify rejects the token', async () => {
    const outcome = await run(() => Promise.resolve(false), 'Bearer abc123');
    assert.deepEqual(outcome, {action: 'fail', args: ['Bearer error="invalid_token"', 401]});
  });

  it('Should challenge without an error code when the header is missing', async () => {
    const outcome = await run(() => assert.fail('verify should not be called'));
    assert.deepEqual(outcome, {action: 'fail', args: ['Bearer', 401]});
  });

  it('Should fail with invalid_request on a malformed token', async () => {
    const outcome = await run(() => assert.fail('verify should not be called'), 'Bearer abc def');
    assert.deepEqual(outcome, {action: 'fail', args: ['Bearer error="invalid_request"', 400]});
  });

  it('Should error when verify throws', async () => {
    const outcome = await run(() => Promise.reject(new Error('boom')), 'Bearer abc123');
    assert.equal(outcome.action, 'error');
    assert.equal(outcome.action === 'error' && outcome.err.message, 'boom');
  });
});
