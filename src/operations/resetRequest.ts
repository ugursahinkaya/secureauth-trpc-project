import { Instance } from '..';
import { RESET_TOKEN_LIFETIME } from '../env';
import { checkRequest, return202 } from '../helpers';
import { hashString } from '../utils';

export async function resetRequest(
  payload: {
    user: string;
  },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }
  const { logger, reply, operations, auth } = instance;

  logger?.debug('resetRequest');

  const { item: user } = await auth.user.get({
    where: { userName: payload.user },
    select: { id: 1 },
    include: { resetToken: true },
    ruleCheck: 'DISABLED',
  });
  if (!user) {
    return return202(
      {
        error: 'invalid credentials',
      },
      instance,
    );
  }
  const resetKey = Math.random().toString().slice(2, 8);
  if (user.resetToken) {
    await auth.resetToken.delete({
      where: { id: user.resetToken.id },
      user: 'disconnect',
      ruleCheck: 'DISABLED',
    });
  }

  await auth.resetToken.push({
    data: {
      expiresAt: new Date(Date.now() + RESET_TOKEN_LIFETIME),
      resetKey: await hashString(resetKey),
      user: { connect: { id: user.id } },
    },
    upsert: true,
    ruleCheck: 'DISABLED',
  });

  if (!operations.sendPasswordResetCode) {
    logger?.fatal(
      'sendPasswordResetCode operation not provided. This should be defined for validation',
    );
    instance.reply.status(500);
    return {
      error: 'an error occured',
    };
  }

  return operations
    .sendPasswordResetCode(resetKey)
    .then(() => {
      return { status: 'ok', data: 'reset_password_page', resetKey: resetKey };
    })
    .catch(() => {
      reply.status(500);
      return {
        error: 'an error occured',
      };
    });
}
