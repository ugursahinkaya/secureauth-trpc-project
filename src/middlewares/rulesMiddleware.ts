import { Rule } from '@ugursahinkaya/secure-server-auth';
import { FastifyReply, FastifyRequest } from 'fastify';

import { RequestContext } from '..';
export async function rulesMiddleware(
  request: FastifyRequest,
  reply: FastifyReply,
) {
  // eslint-disable-next-line no-console
  console.log('rulesMiddleware');
  if (!request.context?.instance) {
    return;
  }
  const { logger } = request.context.instance;

  logger?.warn(request.cookies, [
    'rulesMiddleware',
    `${request.routeOptions.url}`,
  ]);
  if (request.routeOptions.url === '/getQueryToken') {
    return;
  }
  const context = request.context;

  const { route } = context;
  const { operations, auth } = context.instance;

  logger?.warn(route, ['rulesMiddleware', `${request.routeOptions.url}`]);

  if (!operations) {
    reply.status(400);
    throw new Error('operations not provided');
  }

  if (!route) {
    reply.status(400);
    throw new Error('request misconfigured');
  }

  const { list: rules } = await auth.rule.pull({
    where: { operation: route.name },
    ruleCheck: 'DISABLED',
  });

  if (!rules.every((rule) => checkRule(context, rule as Rule))) {
    reply.status(403);
    throw new Error('permission denied');
  }

  return context;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function parseCondition(rule: Rule): Promise<[string, any]> {
  switch (rule.kind) {
    case 'user':
      return ['user', rule.user];
    case 'userGroup':
      return ['userGroup', rule.group];
    case 'requestProtocol':
      return ['requestProtocol', rule.protocol];
    case 'userRole':
      return ['userRole', rule.role];
    case 'domain':
      return ['domain', rule.domain];
    default:
      return [rule.kind, undefined];
  }
}

type RuleOperation = (
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  payload: any,
  context: RequestContext,
) => boolean | Promise<boolean>;

const ruleOperations: Record<string, RuleOperation> = {
  any: () => true,
  user: (idList: string[], context: RequestContext) =>
    !context.user ? false : idList.some((id) => context.user!.id === id),

  userRole: (role: string, context: RequestContext) =>
    !context.user ? false : context.user.role === role,

  requestProtocol: (protocol: string, context: RequestContext) =>
    protocol === 'any' ? true : protocol === context.protocol,

  domain: (domain: string, context: RequestContext) =>
    domain === context.domain,

  userGroup: async (idList: string[], context: RequestContext) =>
    !context.user
      ? false
      : (context.user.group?.some((group) => idList.includes(group.id)) ??
        false),
};

async function checkRule(context: RequestContext, rule: Rule) {
  if (rule.type === 'deny') {
    if (rule.kind === 'any') {
      return false;
    }
  }
  const [operation, param] = await parseCondition(rule);
  const ruleOp = ruleOperations[operation];
  if (ruleOp) {
    return await ruleOp(param, context);
  }
  return false;
}
