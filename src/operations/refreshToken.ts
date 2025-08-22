import { Instance } from '..';
import { ACCESS_TOKEN_LIFETIME, QUERY_TOKEN_LIFETIME } from '../env';
import { checkRequest, return202 } from '../helpers';

export async function refreshToken(
  payload: { refreshToken: string },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }

  const { logger, request, reply, auth } = instance;
  const { deviceToken, queryToken } = request.cookies;

  logger?.debug('refreshToken');

  const { item: refreshToken } = await auth.refreshToken.get({
    where: { token: payload.refreshToken },
    include: { accessToken: true },
    ruleCheck: 'DISABLED',
  });

  if (!refreshToken || !refreshToken.accessToken?.user) {
    return return202({ error: 'invalid refreshToken' }, instance);
  }

  const { next } = await auth.accessToken.push({
    data: {
      where: { refreshToken: { token: payload.refreshToken } },
      scope: 'LOGIN',
      expiresAt: new Date(Date.now() + ACCESS_TOKEN_LIFETIME),
      refreshToken: { connect: { token: payload.refreshToken } },
      device: { connect: { token: deviceToken } },
    },
    ruleCheck: 'DISABLED',
  });

  const { item: token } = await auth.accessToken.get({
    where: { id: next().id },
    select: { token: 1, expiryDate: 1, user: 1 },
    ruleCheck: 'DISABLED',
  });
  const accessToken = token;

  if (accessToken.user) {
    await auth.queryToken.push({
      where: { token: queryToken },
      data: {
        expiresAt: new Date(Date.now() + QUERY_TOKEN_LIFETIME),
        device: { connect: { token: deviceToken } },
      },
      ruleCheck: 'DISABLED',
    });
    reply.cookie('accessToken', accessToken.token, {
      maxAge: ACCESS_TOKEN_LIFETIME,
      httpOnly: true,
    });
    return {
      refreshToken: payload.refreshToken,
      accessToken: accessToken.token,
      expiryDate: accessToken.expiryDate,
      queryToken,
    };
  }
  return return202({ error: 'invalid accessToken' }, instance);
}
