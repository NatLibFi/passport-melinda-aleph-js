import assert from 'node:assert';
import {describe, it} from 'node:test';
import {BasicStrategy, parseBasicAuthorization, type BasicVerify} from '../src/basic.ts';
import {runStrategy} from './strategyHarness.ts';

const encode = (value: string) => Buffer.from(value, 'utf8').toString('base64');

describe('parseBasicAuthorization', () => {
  it('Should parse username and password', () => {
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode('foo:bar')}`), {kind: 'credentials', username: 'foo', password: 'bar'});
  });

  it('Should keep colons in the password', () => {
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode('foo:b:a:r')}`), {kind: 'credentials', username: 'foo', password: 'b:a:r'});
  });

  it('Should accept the scheme case-insensitively', () => {
    assert.equal(parseBasicAuthorization(`basic ${encode('foo:bar')}`).kind, 'credentials');
  });

  it('Should decode UTF-8 credentials', () => {
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode('ölli:pässi')}`), {kind: 'credentials', username: 'ölli', password: 'pässi'});
  });

  it('Should challenge when the header is missing', () => {
    assert.deepEqual(parseBasicAuthorization(undefined), {kind: 'challenge'});
    assert.deepEqual(parseBasicAuthorization(''), {kind: 'challenge'});
  });

  it('Should challenge on another scheme', () => {
    assert.deepEqual(parseBasicAuthorization('Bearer abc'), {kind: 'challenge'});
    assert.deepEqual(parseBasicAuthorization(`NotBasic ${encode('foo:bar')}`), {kind: 'challenge'});
  });

  it('Should challenge on empty username or password', () => {
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode(':bar')}`), {kind: 'challenge'});
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode('foo:')}`), {kind: 'challenge'});
  });

  it('Should report malformed credentials', () => {
    assert.deepEqual(parseBasicAuthorization('Basic'), {kind: 'malformed'});
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode('foobar')}`), {kind: 'malformed'});
    assert.deepEqual(parseBasicAuthorization(`Basic ${encode('foo:bar')} extra`), {kind: 'malformed'});
  });
});

describe('BasicStrategy', () => {
  const run = <User>(verify: BasicVerify<User>, authorization?: string) =>
    runStrategy(new BasicStrategy(verify), authorization);

  it('Should default the name to basic and accept a custom name', () => {
    const verify: BasicVerify<never> = () => Promise.resolve(false);
    assert.equal(new BasicStrategy(verify).name, 'basic');
    assert.equal(new BasicStrategy(verify, {name: 'melinda'}).name, 'melinda');
  });

  it('Should succeed with the verified user', async () => {
    const outcome = await run(
      (username, password) => Promise.resolve({username, password}),
      `Basic ${encode('foo:b:ar')}`
    );
    assert.deepEqual(outcome, {action: 'success', user: {username: 'foo', password: 'b:ar'}});
  });

  it('Should challenge when verify rejects the credentials', async () => {
    const outcome = await run(() => Promise.resolve(false), `Basic ${encode('foo:bar')}`);
    assert.deepEqual(outcome, {action: 'fail', args: ['Basic realm="Melinda", charset="UTF-8"', 401]});
  });

  it('Should challenge without calling verify when the header is missing', async () => {
    const outcome = await run(() => assert.fail('verify should not be called'));
    assert.deepEqual(outcome, {action: 'fail', args: ['Basic realm="Melinda", charset="UTF-8"', 401]});
  });

  it('Should fail with 400 on malformed credentials', async () => {
    const outcome = await run(() => assert.fail('verify should not be called'), `Basic ${encode('foobar')}`);
    assert.deepEqual(outcome, {action: 'fail', args: [400]});
  });

  it('Should error when verify throws', async () => {
    const outcome = await run(() => Promise.reject(new Error('boom')), `Basic ${encode('foo:bar')}`);
    assert.equal(outcome.action, 'error');
    assert.equal(outcome.action === 'error' && outcome.err.message, 'boom');
  });
});
