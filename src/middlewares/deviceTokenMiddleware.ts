import { FastifyReply, FastifyRequest } from 'fastify';

import { DEVCE_TOKEN_LIFETIME } from '../env';

export async function deviceTokenMiddleware(
  request: FastifyRequest,
  reply: FastifyReply,
) {
  // eslint-disable-next-line no-console
  console.log('deviceTokenMiddleware');
  if (!request.context?.instance) {
    return;
  }
  const { logger, auth } = request.context.instance;

  logger?.warn(request.cookies, [
    'deviceTokenMiddleware',
    `${request.routeOptions.url}`,
  ]);

  const token =
    request.cookies.deviceToken ||
    (request.body as { deviceToken: string }).deviceToken;

  if (!token) {
    reply.status(400);
    throw new Error('deviceToken must be provided');
  }

  request.context.deviceToken =
    (await getDeviceToken(token)) ?? (await upsertDeviceToken(token));

  if (!request.context.deviceToken) {
    reply.status(500);
    throw new Error('deviceToken not found (unexpected)');
  }
  reply.cookie('deviceToken', request.context.deviceToken.token, {
    maxAge: DEVCE_TOKEN_LIFETIME,
    httpOnly: true,
    path: '/',
  });
  logger?.trace(request.context.deviceToken, [
    'deviceTokenMiddleware',
    `${request.routeOptions.url}`,
    'context.deviceToken',
  ]);

  const { ip, referer, userAgent } = request.context.deviceToken;
  if (
    !(
      ip === request.ip &&
      referer === `${request.headers.referer || request.headers.referrer}` &&
      userAgent === request.headers['user-agent']
    )
  ) {
    reply.status(403);
    throw new Error('invalid deviceToken');
  }

  async function getDeviceToken(token: string) {
    const { item: existingDeviceToken } = await auth.deviceToken.get({
      where: { token },
      include: { accessToken: true, user: true },
      select: { ip: 1, token: 1, id: 1, referer: 1, userAgent: 1 },
      ruleCheck: 'DISABLED',
    });
    return existingDeviceToken;
  }

  async function upsertDeviceToken(token: string) {
    const { next } = await auth.deviceToken.push({
      where: { token },
      data: {
        userAgent: request.headers['user-agent'] ?? '',
        ip: request.ip,
        referer: `${request.headers.referer || request.headers.referrer}`,
        token,
        expiresAt: new Date(Date.now() + DEVCE_TOKEN_LIFETIME),
        accessToken: request.cookies.accessToken
          ? { connect: { token: request.cookies.accessToken } }
          : undefined,
      },
      upsert: true,
      ruleCheck: 'DISABLED',
    });
    return next();
  }
}
