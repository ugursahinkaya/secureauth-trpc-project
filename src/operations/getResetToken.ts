import { Instance } from '..';
import { checkRequest, return202 } from '../helpers';

export async function getResetToken(_payload: undefined, instance: Instance) {
  if (checkRequest(instance) !== true) {
    return;
  }
  const { logger, request, auth } = instance;
  const { deviceToken } = request;

  logger?.debug(request, 'getResetToken');

  if (!deviceToken?.user) {
    return return202({ error: 'unauthorized' }, instance);
  }

  const { item: user } = await auth.user.get({
    where: { userName: deviceToken.user.userName },
    select: { id: 1 },
    include: { resetToken: true },
    ruleCheck: 'DISABLED',
  });

  if (!user || !user.resetToken) {
    return return202({ error: 'unpermitted' }, instance);
  }
  return {
    token: user.resetToken.token,
  };
}
