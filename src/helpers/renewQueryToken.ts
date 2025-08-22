import { FastifyRequest } from 'fastify';
import { cryptoLib } from '../crypto';
import { QUERY_TOKEN_LIFETIME } from '../env';
export async function renewQueryToken(request: FastifyRequest) {
  const oldToken = request.cookies.queryToken;
  const { auth } = request.context.instance;
  const { deviceToken } = request.context;

  if (oldToken) {
    await auth.queryToken.delete({
      where: { token: oldToken },
      ruleCheck: 'DISABLED',
    });
  }

  if (!deviceToken) {
    throw new Error('deviceToken is not defined');
  }

  const { next } = await auth.queryToken.push({
    data: {
      expiresAt: new Date(Date.now() + QUERY_TOKEN_LIFETIME),
      device: { connect: { id: deviceToken.id } },
    },
    upsert: true,
    ruleCheck: 'DISABLED',
  });
  request.context.queryToken = next();

  if (!request.context.queryToken) {
    throw new Error('queryToken not found (2)');
  }

  if (oldToken) {
    const secret = cryptoLib.keyMap.get(`${oldToken}SCR`);
    if (secret) {
      cryptoLib.keyMap.set(`${request.context.queryToken.token}SCR`, secret);
      cryptoLib.keyMap.delete(`${oldToken}SCR`);
      cryptoLib.keyMap.delete(`${oldToken}PRV`);
      cryptoLib.keyMap.delete(`${oldToken}PBL`);
    }
  }
}
