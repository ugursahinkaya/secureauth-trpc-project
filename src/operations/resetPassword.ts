import { Instance } from '..';
import { checkRequest } from '../helpers';
import { checkHashString, hashString } from '../utils';

export async function resetPassword(
  payload: {
    token: string;
    password: string;
    password2: string;
  },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }
  const { logger, reply, auth } = instance;

  logger?.debug('resetPassword');

  const { key } = instance.request.query;
  if (!key) {
    return {
      error: 'invaid credentials',
    };
  }
  if (payload.password !== payload.password2) {
    reply.status(422);
    return {
      error: "passwords don't match",
    };
  }
  const { item: token } = await auth.resetToken.get({
    where: { token: payload.token },
    include: { user: true },
    select: { resetKey: 1, token: 1, expiresAt: 1, id: 1 },
    ruleCheck: 'DISABLED',
  });

  if (!token || !token.user) {
    return {
      error: 'invaid credentials',
    };
  }

  const valid = await checkHashString(key, token.resetKey);
  if (!valid) {
    return {
      error: 'invalid credentials',
    };
  }

  await auth.resetToken.delete({
    where: { token: token.id },
    user: 'disconnect',
    ruleCheck: 'DISABLED',
  });

  if (token.expiresAt < new Date()) {
    return {
      error: 'token expired',
    };
  }

  return auth.user
    .push({
      where: { id: token.user.id },
      data: {
        password: await hashString(payload.password),
      },
      ruleCheck: 'DISABLED',
    })
    .then(() => {
      return { status: 'ok', data: 'password_page' };
    })
    .catch(() => {
      instance.reply.status(500);
      return {
        error: 'an error occured',
      };
    });
}
