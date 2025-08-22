import { Instance } from '..';
import { checkRequest, upsertAccessTokenForLogin } from '../helpers';

import { hashString } from '../utils';
export async function register(
  payload: {
    userName: string;
    firstName: string;
    lastName: string;
    password: string;
    password2: string;
  },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }
  const { logger, request, reply, auth } = instance;
  const { deviceToken, encrypted } = request;

  logger?.debug('register');
  if (payload.password !== payload.password2) {
    reply.status(422);
    return {
      error: "passwords don't match",
    };
  }

  const { item: user } = await auth.user.get({
    where: { userName: payload.userName },
    ruleCheck: 'DISABLED',
  });

  if (user) {
    reply.status(400);
    return {
      error: 'user already exists',
    };
  }

  const { next } = await auth.user.push({
    data: {
      userName: payload.userName,
      firstName: payload.firstName,
      lastName: payload.lastName,
      password: await hashString(payload.password),
      device: { connect: { id: deviceToken!.id } },
    },
    upsert: true,
    ruleCheck: 'DISABLED',
  });

  const newUser = next();
  if (!newUser) {
    throw new Error('user not found (unexpected)');
  }
  const { userName, firstName, lastName } = newUser;
  if (encrypted === false) {
    return { userName, firstName, lastName };
  }
  if (!newUser.id) {
    reply.status(400);
    return {
      error: 'not saved',
    };
  }
  const { refreshToken } = await upsertAccessTokenForLogin(request, newUser.id);

  return { refreshToken: refreshToken.token };
}
