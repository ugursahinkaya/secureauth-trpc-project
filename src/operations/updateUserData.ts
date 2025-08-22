import { User } from '@ugursahinkaya/secure-server-auth';
import { PushDataElement } from '@ugursahinkaya/ts-mongo-types';

import { checkRequest, return202 } from '../helpers';

import { Instance } from '..';
import { hashString } from '../utils';

export async function updateUserData(
  payload: Partial<PushDataElement<User>> & {
    newUserName?: string;
    password2?: string;
  },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }
  const { logger, request, auth } = instance;
  const { accessToken, user } = request;

  logger?.debug('updateUserData');

  if (
    accessToken?.scope !== 'AUTH_PROVIDER' ||
    user?.userName !== payload.userName
  ) {
    return return202({ error: 'permission denied' }, instance);
  }

  if (!payload.userName) {
    return return202({ error: 'userName not found' }, instance);
  }

  if (payload.password) {
    if (payload.password !== payload.password2) {
      return return202({ error: "passwords don't match" }, instance);
    }
    payload.password = await hashString(payload.password);
  }
  delete payload.password2;

  if (payload.newUserName) {
    const count = await auth.user.count({
      where: { userName: payload.newUserName },
      ruleCheck: 'DISABLED',
    });
    if (count > 0) {
      return return202({ error: 'username already exists' }, instance);
    }
    payload.userName = payload.newUserName;
    delete payload.newUserName;
  }

  return await auth.user
    .push({
      where: { userName: payload.userName },
      data: payload,
      ruleCheck: 'DISABLED',
    })
    .catch((e: string) => {
      logger?.error('updateUserData', e);
      return return202({ error: 'an error occured' }, instance);
    })
    .then(() => {
      return { status: 'ok' };
    });
}
