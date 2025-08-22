import { Instance } from '..';

export async function getSocket(_payload: undefined, instance: Instance) {
  const { logger, request } = instance;
  logger?.debug(instance, 'getSocket');

  const queryToken = request.queryToken!.token;
  if (!queryToken) {
    return { error: 'queryToken not provided' };
  }

  return {
    server: `ws://${request.domain}:${process.env.WS_PORT}/ws/${queryToken}`,
    process: 'connectSocket',
  };
}
