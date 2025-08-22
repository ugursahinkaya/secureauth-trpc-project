import { Instance } from '..';
import { cryptoLib } from '../crypto';

export async function logout(instance: Instance) {
  const { logger, reply, auth } = instance;

  logger?.debug('logout');

  reply.clearCookie('accessToken');
  reply.clearCookie('queryToken');

  const queryToken = instance.request.queryToken?.token;
  const deviceToken = instance.request.deviceToken!;
  cryptoLib.keyMap.delete(`${queryToken}SCR`);

  await auth.deviceToken.push({
    where: { token: deviceToken.token },
    data: {
      queryToken: { delete: true },
      user: { disconnect: true },
      accessToken: {
        [deviceToken.accessToken?.scope === 'LOGIN' ? 'delete' : 'disconnect']:
          true,
      },
    },
    ruleCheck: 'DISABLED',
  });

  reply.status(202);
  return;
}
