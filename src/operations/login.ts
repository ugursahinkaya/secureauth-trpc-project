import { Instance } from '..';
import { checkRequest, return202, upsertAccessTokenForLogin } from '../helpers';

import { ACCESS_TOKEN_LIFETIME } from '../env';
import { checkHashString, hashString } from '../utils';
export async function login(
  payload: { userName: string; password: string },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }

  const { logger, request, reply, auth } = instance;

  logger?.debug('login');

  const queryToken = instance.request.queryToken!.token;

  const { item: user } = await auth.user.get({
    where: { userName: payload.userName },
    select: {
      password: 1,
      id: 1,
      userName: 1,
      firstName: 1,
      lastName: 1,
    },
    include: { accessToken: true },
    ruleCheck: 'DISABLED',
  });
  if (!user) {
    if (instance.operations.ldapLogin) {
      const ldapUserExist = await instance.operations.ldapLogin(
        payload.userName,
        payload.password,
      );
      if (ldapUserExist) {
        const { next } = await auth.user.push({
          data: {
            // TODO: username should be unique. Make sure to check if it is unique whithin the system, not just in the LDAP
            userName: payload.userName,
            firstName: 'LDAP',
            lastName: 'USER',
            password: await hashString(payload.password),
            device: {
              connect: { id: instance.request.deviceToken!.id },
            },
          },
          upsert: true,
          ruleCheck: 'DISABLED',
        });
        return {
          userName: next().userName,
          process: 'ldap_page',
        };
      }
    }

    return return202({ error: 'user not found' }, instance);
  }
  const valid = await checkHashString(payload.password, user.password);
  if (!valid) {
    return return202({ error: 'invalid credentials' }, instance);
  }
  const { accessToken } = await upsertAccessTokenForLogin(request, user.id);

  reply.cookie('accessToken', accessToken.token, {
    maxAge: ACCESS_TOKEN_LIFETIME,
    httpOnly: true,
  });

  const { userName, firstName, lastName } = user;
  if (
    !user.accessToken?.find(
      (token: { id: string }) => accessToken.id === token.id,
    )
  ) {
    await auth.user.push({
      data: {
        accessToken: {
          connect: { id: accessToken.id },
        },
        device: { connect: { id: instance.request.deviceToken!.id } },
      },
      where: { id: user.id },
      ruleCheck: 'DISABLED',
    });
  }

  return {
    userName,
    firstName,
    lastName,
    refreshToken: accessToken.refreshToken?.[0]?.token,
    queryToken,
    process: 'loggedIn',
  };
}
