/* eslint-disable @typescript-eslint/no-explicit-any */
import fastifyCookie from '@fastify/cookie';
import { LogLevel, Logger } from '@ugursahinkaya/logger';
import {
  AccessToken,
  MongoClientApi as AuthClient,
  DeviceToken,
  QueryToken,
  User,
  useMongoClient as useAuthClient,
} from '@ugursahinkaya/secure-server-auth';
import { PickIncluded, PickSelected } from '@ugursahinkaya/ts-mongo-types';
import { FastifyPluginCallback, FastifyRequest } from 'fastify';
import { Instance, MongoClientType, RequestContext, Route } from '.';
import { encrypt } from './crypto';
import { DEVCE_TOKEN_LIFETIME, QUERY_TOKEN_LIFETIME } from './env';
import {
  checkStatus,
  contentParser,
  getClients,
  registerRoutes,
  ruleCheck,
} from './helpers';
import {
  deviceTokenMiddleware,
  encryptionMiddleware,
  queryTokenMiddleware,
} from './middlewares';
import {
  checkUserName,
  getQueryToken,
  getResetToken,
  getSocket,
  getUserData,
  login,
  logout,
  refreshToken,
  register,
  resetPassword,
  resetRequest,
  updateUserData,
} from './operations';
export * from '@ugursahinkaya/secure-server-auth';
export const SecureAuthPlugin: FastifyPluginCallback<{
  logLevel?: LogLevel;

  operations?: Record<string, (...args: any[]) => Promise<any> | any>;
  encrypt?: boolean;
  routes?: Route[];
  modelClients?: MongoClientType | MongoClientType[];
  crud?: {
    enabled: boolean;
    prefix?: string;
  };
}> = (fastify, options) => {
  const authClient = useAuthClient({
    logLevel: options.logLevel,
    middlewares: [ruleCheck],
  });
  const models = (fastify.context.models = getClients({
    modelClients: options.modelClients,
    logLevel: options.logLevel,
  }));

  fastify.register(fastifyCookie);
  fastify.context.logger = options.logLevel
    ? new Logger('fastify-auth-plugin', '#dd77ff', options.logLevel)
    : undefined;
  fastify.context.operations = options.operations ?? {};
  fastify.context.encrypt = options.encrypt !== false;
  fastify.context.auth = authClient;
  fastify.context.models = models;

  fastify.setErrorHandler(async (error, request, reply) => {
    fastify.context.logger?.error(error.stack as string);
    fastify.context.logger?.error(
      {
        user: request.context?.user?.userName ?? 'null',
        payload: request.body,
      },
      [request.ip, request.url, `"${error.message}"`],
    );
    //@ts-expect-error TODO:
    reply.final = true;
    reply.status(401);
    if (!request.context?.queryToken) {
      return reply.send({ error: error.message });
    }
    reply.send(
      await encrypt({ error: error.message }, request.context.queryToken.token),
    );
  });

  fastify.addContentTypeParser('application/octet-stream', contentParser);
  fastify.addHook('preHandler', (request, _reply, done) => {
    const route = fastify.context?.routes?.get(request.url!);
    if (!route) {
      return done();
    }
    const encrypted = route.encrypted !== false && options.encrypt !== false;
    request.cookies = Object.fromEntries(
      Object.entries(request.cookies).filter(
        ([, value]) => value !== 'undefined',
      ),
    );

    fastify.context.auth = authClient;
    request.context = {
      domain: request.hostname,
      protocol: request.protocol.toUpperCase() as RequestContext['protocol'],
      route,
      encrypted,
      instance: fastify.context,
      cookies: request.cookies,
      path: request.url,
      query: request.query ?? ({} as Record<string, unknown>),
    };
    done();
  });

  if (options.encrypt != false) {
    [
      deviceTokenMiddleware,
      encryptionMiddleware,
      queryTokenMiddleware,
      //rulesMiddleware,
    ].forEach((middleware) => {
      fastify.addHook(
        'preHandler',
        middleware as (req: FastifyRequest) => ReturnType<typeof middleware>,
      );
    });
  } else {
    fastify.addHook(
      'preHandler',
      deviceTokenMiddleware as (
        req: FastifyRequest,
      ) => ReturnType<typeof deviceTokenMiddleware>,
    );
  }

  fastify.addHook(
    'onSend',

    async (request, reply, payload: Record<string, any>) => {
      // eslint-disable-next-line no-console
      console.log('onSend', request.url, payload);
      if (!request.context?.instance) {
        return payload;
      }
      //@ts-expect-error TODO:
      if (reply.final) return payload;
      //@ts-expect-error TODO:
      reply.final = true;
      await checkStatus(request, reply);
      if (request.context.queryToken?.token) {
        reply.cookie('queryToken', request.context.queryToken.token, {
          maxAge: QUERY_TOKEN_LIFETIME,
          httpOnly: true,
          path: '/',
        });
      } else {
        reply.clearCookie('queryToken');
      }
      if (request.context.deviceToken?.token) {
        reply.cookie('deviceToken', request.context.deviceToken.token, {
          maxAge: DEVCE_TOKEN_LIFETIME,
          httpOnly: true,
          path: '/',
        });
      } else {
        reply.clearCookie('deviceToken');
      }
      if (request.context.encrypted) {
        if (!request.context.queryToken) {
          return reply.status(401).send({ error: 'queryToken not found (3)' });
        }
        if (reply.statusCode === 204) {
          return reply.send();
        } else {
          return await encrypt(payload, request.context.queryToken.token);
        }
      }
      return payload;
    },
  );

  registerRoutes(
    fastify,
    Object.entries({
      getQueryToken,
      refreshToken,
      getUserData,
      checkUserName,
      login,
      logout,
      register,
      resetPassword,
      resetRequest,
      getResetToken,
      updateUserData,
      getSocket,
    }).map(([name, handler]) => ({
      name,
      handler,
      method: 'POST' as Route['method'],
      path: `/${name}`,
      encrypted: name === 'getQueryToken' ? false : true,
      ruleCheck: 'DISABLED',
    })) as Route[],
    options.logLevel,
    options.modelClients,
  );

  if (options.routes) {
    registerRoutes(
      fastify,
      options.routes,
      options.logLevel,
      options.modelClients,
    );
  }

  if (options.crud && fastify.context.models) {
    const modelRoutes: Route[] = Object.entries(fastify.context.models).flatMap(
      ([modelName, model]) => {
        return Object.entries(model).map(([operation]) => {
          const kebabCase = modelName
            .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
            .toLowerCase();
          const name = `${operation}${kebabCase}`;
          let path = `/${operation}/${kebabCase}`;
          if (options.crud?.prefix) {
            path = `/${options.crud?.prefix}` + path;
          }
          return {
            name,
            handler: async (payload: any, instance: Instance) => {
              const models = getClients({
                modelClients: options.modelClients,
                instance,
              });
              fastify.context.models = models;
              delete payload.ruleCheck;
              //@ts-expect-error TODO:
              return await models[modelName][operation](payload);
            },
            method: 'POST',
            path,
          };
        });
      },
    ) as Route[];
    registerRoutes(
      fastify,
      modelRoutes,
      options.logLevel,
      options.modelClients,
    );
  }
};

export type RuleCheckMode = 'DISABLED' | 'LOOSE' | 'NORMAL' | 'STRICT' | 'HARD';
// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface Models {}

declare module 'fastify' {
  interface RouteShorthandOptions {
    encrypt?: boolean;
    ruleCheck?: RuleCheckMode;
  }

  interface RequestRouteOptions {
    encrypt?: true;
    ruleCheck?: RuleCheckMode;
  }
}

declare module '@ugursahinkaya/ts-mongo-types' {
  interface OperationExtraArgs {
    ruleCheck?: RuleCheckMode;
  }
}

declare module '.' {
  interface Instance {
    models: Models;
  }
  interface Route {
    ruleCheck?: RuleCheckMode;
  }
  interface RequestContext {
    deviceToken?:
      | DeviceToken
      | (PickIncluded<DeviceToken, { accessToken: true; user: true }> &
          PickSelected<
            DeviceToken,
            { ip: 1; token: 1; id: 1; referer: 1; userAgent: 1 }
          >);
    queryToken?: QueryToken;
    accessToken?: AccessToken;
    user?: User;
  }
  interface ServerContext {
    auth: AuthClient;

    operations: Record<string, (...args: any[]) => Promise<any> | any>;
    encrypt: boolean;
    models: Models;
  }
}
