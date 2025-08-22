import { LogLevel } from 'fastify';
import { Instance } from '..';
import { Models } from '../secureAuthPlugin';
import { ruleCheck } from './ruleCheck';

export function getClients({
  modelClients,
  instance,
  logLevel,
}: {
  modelClients?: // eslint-disable-next-line @typescript-eslint/no-explicit-any
  | ((args: Record<string, any>) => any)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    | ((args: Record<string, any>) => any)[];
  instance?: Instance;
  logLevel?: LogLevel;
}) {
  if (!modelClients) {
    return {};
  }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let models: Record<string, any> = {};
  if (Array.isArray(modelClients)) {
    modelClients.forEach((modelClient) => {
      models = {
        ...models,
        ...modelClient({
          instance,
          logLevel: logLevel,
          middlewares: [ruleCheck],
        }),
      };
    });
  } else {
    models = modelClients({
      instance,
      logLevel: logLevel,
      middlewares: [ruleCheck],
    });
  }
  return models as Models;
}
