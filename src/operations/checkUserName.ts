import { Instance } from '..';
import { checkRequest, return202 } from '../helpers';

export async function checkUserName(
  payload: { userName: string; register?: boolean },
  instance: Instance,
) {
  if (checkRequest(instance) !== true) {
    return;
  }
  const { auth } = instance;
  const { item: user } = await auth.user.get({
    where: { userName: payload.userName },
    ruleCheck: 'DISABLED',
  });

  return !user
    ? return202(
        { error: 'user not found', process: 'loginOrRegister' },
        instance,
      )
    : { status: 'ok', data: 'password_page' };
}
