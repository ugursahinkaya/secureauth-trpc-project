import { FastifyReply, FastifyRequest } from 'fastify';
import { getQueryTokenByCookie } from './getQueryTokenByCookie';
import { renewQueryToken } from './renewQueryToken';

export async function validateQueryToken(
  request: FastifyRequest,
  reply: FastifyReply,
) {
  const queryToken = await getQueryTokenByCookie(request);
  if (
    !queryToken ||
    !queryToken.device ||
    request.context.deviceToken?.token !== queryToken.device.token
  ) {
    reply.status(202);
    return reply.send({ error: 'invalid query token' });
  }
  request.context.queryToken = queryToken;
  return await renewQueryToken(request);
}
