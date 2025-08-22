import { OperationMiddlewareArgs } from '@ugursahinkaya/mongo-client';
import { Rule } from '../../secureAuthPlugin';

export async function processRule(
  rule: Rule,
  args: OperationMiddlewareArgs,
  ruleCheck: 'DISABLED' | 'LOOSE' | 'NORMAL' | 'STRICT' | 'HARD',
) {
  const { payload, instance, model, method } = args;
  const { user, domain, protocol, route } = instance.request;

  if (rule.kind === 'ANY') {
    return rule.type === 'DENY' ? -100 : 100;
  }

  if (!rule.kind) {
    instance.logger?.fatal({ rule, args }, [
      'WRONG RULE',
      'rule.kind is not defined',
    ]);
    throw new Error('access denied (0)');
  }

  if (rule.side && rule.side !== 'BACKEND') {
    return 101;
  }

  const checkList = {
    REQUEST_PROTOCOL: 'protocol',
    DOMAIN: 'domain',
    USER: 'user',
    USER_ROLE: 'role',
    USER_GROUP: 'group',
    ROUTE: 'route',
  };

  for (const [kind, field] of Object.entries(checkList)) {
    if (rule.kind === kind) {
      if (!rule[field as keyof Rule]) {
        instance.logger?.fatal({ rule, args }, [
          'WRONG RULE',
          `rule kind selected ${kind} but ${field} is not defined`,
        ]);
        throw new Error('access denied (0)');
      }
      const isValid = (() => {
        switch (kind) {
          case 'USER':
            return rule.user === user?.id ? 102 : -102;
          case 'USER_ROLE':
            return rule.role === user?.role ? 103 : -103;
          case 'USER_GROUP':
            return user?.group?.some((group: { id: string }) =>
              rule.group?.some((rg) => group.id === rg.id),
            )
              ? 104
              : -104;
          case 'DOMAIN':
            return rule.domain === domain ? 105 : -105;
          case 'ROUTE':
            return rule.route === route.path ? 106 : -106;
          case 'REQUEST_PROTOCOL':
            return rule.protocol === protocol ? 107 : -107;
          default:
            return -108;
        }
      })();

      return isValid ? (rule.type !== 'DENY' ? 109 : -109) : -110;
    }
  }

  if (rule[method as keyof Rule] === true && rule.model === model) {
    return rule.type === 'DENY' ? -111 : 111;
  }

  if (rule.operation) {
    const operation =
      instance.operations[rule.operation as keyof typeof instance.operations];
    if (operation) {
      const result = await operation(payload, instance);
      return result
        ? rule.type === 'ALLOW'
          ? 113
          : -113
        : rule.type === 'DENY'
          ? 114
          : -114;
    }
  }

  return ruleCheck === 'LOOSE' ? 115 : -115;
}
