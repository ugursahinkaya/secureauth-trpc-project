import { FastifyRequest } from 'fastify';
import { QueryToken } from '../secureAuthPlugin';

export async function getQueryTokenByCookie(
  request: FastifyRequest,
): Promise<QueryToken | undefined> {
  const { auth } = request.context.instance;
  const token = request.cookies.queryToken;
  if (!token) {
    return undefined;
  }
  const { item } = await auth.queryToken.get({
    where: { token: request.cookies.queryToken },
    include: { device: true },
    ruleCheck: 'DISABLED',
  });

  return item as QueryToken;
}
