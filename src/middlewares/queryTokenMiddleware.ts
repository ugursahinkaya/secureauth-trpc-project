import { FastifyReply, FastifyRequest } from 'fastify';
import { QUERY_TOKEN_LIFETIME } from 'src/env';
import { renewQueryToken, validateQueryToken } from '../helpers';

export async function queryTokenMiddleware(
  request: FastifyRequest,
  reply: FastifyReply,
) {
  // eslint-disable-next-line no-console
  console.log('queryTokenMiddleware');
  if (!request.context?.instance) {
    return;
  }
  const { logger } = request.context.instance;

  logger?.warn(request.cookies, [
    'queryTokenMiddleware',
    `${request.routeOptions.url}`,
  ]);

  if (request.routeOptions.url === '/getQueryToken') {
    // eslint-disable-next-line no-console
    console.log(111, '/getQueryToken');
    await renewQueryToken(request);
    // eslint-disable-next-line no-console
    console.log(111, 'queryToken', request.context.queryToken!.token);
    reply.cookie('queryToken', request.context.queryToken!.token, {
      maxAge: QUERY_TOKEN_LIFETIME,
      httpOnly: true,
      path: '/',
    });
    return;
  }

  if (!request.context.encrypted) {
    return;
  }

  return await validateQueryToken(request, reply);
}
