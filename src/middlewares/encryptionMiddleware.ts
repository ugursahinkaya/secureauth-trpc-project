import { FastifyReply, FastifyRequest } from 'fastify';

import { cryptoLib } from '../crypto';

export async function encryptionMiddleware(
  request: FastifyRequest,
  reply: FastifyReply,
) {
  // eslint-disable-next-line no-console
  console.log('encryptionMiddleware');
  if (!request.context?.instance) {
    return;
  }
  const { logger } = request.context.instance;

  logger?.warn(request.cookies, [
    'encryptionMiddleware',
    `${request.routeOptions.url}`,
  ]);

  if (
    request.routeOptions.url === '/getQueryToken' ||
    !request.context.encrypted
  ) {
    return;
  }
  if (!request.cookies.queryToken) {
    throw new Error('qureyToken must be provided');
  }

  await cryptoLib
    .decryptBuffer(
      request.body as ArrayBuffer,
      true,
      request.cookies.queryToken,
    )
    .then((decrypted) => {
      reply.header('Content-Type', 'application/octet-stream');
      request.body = decrypted;
      return;
    })
    .catch((error) => {
      console.log(
        'decrypt error',
        error,
        cryptoLib.keyMap.keys(),
        request.cookies.queryToken,
      );
      reply.status(403);
      return reply.send();
    });
}
