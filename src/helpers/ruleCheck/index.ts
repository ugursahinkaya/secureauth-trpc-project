import { OperationMiddleware } from '@ugursahinkaya/mongo-client';
import { Rule } from '../../secureAuthPlugin';
import { processRule } from './processRule';

export const ruleCheck: OperationMiddleware = async (args) => {
  const { payload, instance, model } = args;
  const ruleCheck = payload?.ruleCheck ?? 'NORMAL';
  if (ruleCheck === 'DISABLED') {
    return;
  }

  if (!instance) {
    throw new Error('access denied (0)');
  }
  const { auth } = instance;
  const { list: rules } = await auth.rule.pull({
    where: {
      //@ts-expect-error TODO:
      $or: [
        { model },
        { protocol: instance.request.protocol.toUpperCase() },
        { domain: instance.request.domain },
        { side: 'BACKEND' },
      ],
    },
    sort: { priority: 1 },
    ruleCheck: 'DISABLED',
  });

  if (rules.length === 0 && payload?.ruleCheck !== 'LOOSE') {
    throw new Error('access denied (1)');
  }

  for (const rule of rules) {
    const res = await processRule(rule as Rule, args, ruleCheck);
    if (res < 0) {
      throw new Error(`access denied (${res})`);
    }
    if (rule.type === 'ALLOW') {
      return;
    }
  }
};
