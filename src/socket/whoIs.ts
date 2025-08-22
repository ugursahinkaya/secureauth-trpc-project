import { MongoClientApi as AuthClient } from '@ugursahinkaya/secure-server-auth';

export async function whoIs(queryToken: string, authApi: AuthClient) {
  const { item: token } = await authApi.queryToken.get({
    where: { token: queryToken },
    select: { id: 1 },
    ruleCheck: 'DISABLED',
  });
  if (!token) {
    return { error: 'token not found' };
  }
  const res = await authApi.deviceToken.get({
    where: { queryToken: { id: token.id } },
    include: { user: true },
    ruleCheck: 'DISABLED',
  });

  if (!res.item?.user) {
    return { error: 'user not found' };
  }
  const { userName, firstName, lastName } = res.item.user;
  return { userName, firstName, lastName };
}
