import type {IncomingMessage} from 'node:http';
import type {Strategy} from 'passport-strategy';

export type Outcome =
  | {action: 'success'; user: unknown}
  | {action: 'fail'; args: unknown[]}
  | {action: 'error'; err: Error};

/**
 * Run a strategy's authenticate() the way passport does: on an object that
 * inherits from the registered instance, with success/fail/error attached.
 */
export function runStrategy(registered: Strategy, authorization?: string): Promise<Outcome> {
  return new Promise(resolve => {
    const strategy: Strategy = Object.create(registered);
    strategy.success = user => resolve({action: 'success', user});
    strategy.fail = (...args: unknown[]) => resolve({action: 'fail', args});
    strategy.error = err => resolve({action: 'error', err});

    const req = {headers: authorization === undefined ? {} : {authorization}} as IncomingMessage;
    strategy.authenticate(req as Parameters<Strategy['authenticate']>[0]);
  });
}
