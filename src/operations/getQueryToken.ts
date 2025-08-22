import { Instance } from '..';
import { generateKey } from '../crypto';
import { ACCESS_TOKEN_LIFETIME, QUERY_TOKEN_LIFETIME } from '../env';
import { upsertAccessTokenForLogin } from '../helpers';

export async function getQueryToken(
  payload: { clientPublicKey: string },
  instance: Instance,
) {
  const { logger, reply, auth, request } = instance;
  const { cookies } = request;
  logger?.debug(instance, 'getQueryToken');

  const queryToken = request.queryToken!.token;
  const accessToken = cookies.accessToken;
  const deviceToken = request.deviceToken!;
  if (!queryToken) {
    return { error: 'queryToken not provided' };
  }
  if (!payload.clientPublicKey) {
    return { error: 'clientPublicKey not provided' };
  }
  const publicKey = await generateKey(queryToken, payload.clientPublicKey);

  if (accessToken) {
    const { item: existingAccessToken } = await auth.accessToken.get({
      where: { token: accessToken },
      include: {
        user: true,
      },
      select: { token: 1 },
      ruleCheck: 'DISABLED',
    });

    if (existingAccessToken && existingAccessToken.user) {
      await auth.queryToken.push({
        where: { token: queryToken },
        data: {
          expiresAt: new Date(Date.now() + QUERY_TOKEN_LIFETIME),
          device: {
            connect: { id: deviceToken.id },
          },
        },
        ruleCheck: 'DISABLED',
      });

      const { accessToken: newAccessToken } = await upsertAccessTokenForLogin(
        instance.request,
        existingAccessToken.user.id,
      );

      reply.cookie('accessToken', newAccessToken.token, {
        maxAge: ACCESS_TOKEN_LIFETIME,
        httpOnly: true,
      });

      return {
        serverPublicKey: publicKey,
        queryToken: queryToken,
        process: 'loginOrRegister',
      };
    } else {
      reply.status(400);
      return { error: 'invalid accessToken' };
    }
  }

  return {
    serverPublicKey: publicKey,
    process: 'loginOrRegister',
  };
}
