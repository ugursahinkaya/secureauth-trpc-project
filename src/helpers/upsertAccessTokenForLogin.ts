import { Instance } from '..';
import { ACCESS_TOKEN_LIFETIME, REFRESH_TOKEN_LIFETIME } from '../env';

export async function upsertAccessTokenForLogin(
  request: Instance['request'],
  userId: string,
) {
  const { deviceToken, instance } = request;
  const { auth } = instance;
  if (!deviceToken) {
    throw new Error('deviceToken is not defined');
  }

  await auth.accessToken.delete({
    where: {
      device: { id: deviceToken.id },
    },
    refreshToken: 'delete',
    user: 'disconnect',
    device: 'disconnect',
    ruleCheck: 'DISABLED',
  });

  const { next: getUpsertedAccessToken } = await auth.accessToken.push({
    where: { device: { id: deviceToken.id } },
    data: {
      device: { connect: { id: deviceToken.id } },
      user: { connect: { id: userId } },
      expiresAt: new Date(Date.now() + ACCESS_TOKEN_LIFETIME),
      scope: 'LOGIN',
    },
    upsert: true,
    ruleCheck: 'DISABLED',
  });

  const accessToken = getUpsertedAccessToken();
  if (!accessToken) {
    throw new Error('accessToken not found');
  }

  const { next: getUpsertedRefreshToken } = await auth.refreshToken.push({
    data: {
      expiresAt: new Date(Date.now() + REFRESH_TOKEN_LIFETIME),
      accessToken: {
        connect: { id: accessToken.id },
      },
      device: {
        connect: { id: deviceToken.id },
      },
    },
    upsert: true,
    ruleCheck: 'DISABLED',
  });

  const refreshToken = getUpsertedRefreshToken();

  if (!refreshToken) {
    throw new Error('refreshToken not found');
  }

  return { accessToken, refreshToken };
}
