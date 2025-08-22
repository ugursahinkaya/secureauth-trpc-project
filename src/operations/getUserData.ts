import { Instance } from '..';
import { checkRequest, return202 } from '../helpers';

export async function getUserData(
  payload: { userAccessToken: string },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }

  const { logger, auth } = instance;
  logger?.debug(payload, 'getUserData');

  const { accessToken } = instance.request;

  if (!accessToken || accessToken.scope !== 'AUTH_PROVIDER') {
    return return202({ error: 'invalid accessToken' }, instance);
  }
  const { item } = await auth.accessToken.get({
    where: { token: payload.userAccessToken },
    include: {
      user: true,
    },
    ruleCheck: 'DISABLED',
  });

  if (!item.user) {
    return return202({ error: 'user not found' }, instance);
  }

  const { firstName, lastName, userName } = item.user;
  return { firstName, lastName, userName };
}
