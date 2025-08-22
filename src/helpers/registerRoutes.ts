import { LogLevel } from '@ugursahinkaya/logger';
import { useMongoClient as useAuthClient } from '@ugursahinkaya/secure-server-auth';
import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { Instance, MongoClientType, Route } from '..';
import { getClients } from './getModelClients';
export function registerRoutes(
  fastify: FastifyInstance,
  routeList: Route[],
  logLevel?: LogLevel,
  modelClients?: MongoClientType | MongoClientType[],
) {
  routeList.forEach((route) => {
    fastify.context.routes.set(route.path, route);
    fastify[route.method.toLowerCase() as 'post'](
      route.path,
      { ruleCheck: route.ruleCheck, encrypt: route.encrypted },
      async (request, reply) => {
        return await route.handler(
          request.body,
          setInstance(fastify, request, reply, logLevel, modelClients),
        );
      },
    );
  });
}

export function setInstance(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  logLevel?: LogLevel,
  modelClients?: MongoClientType | MongoClientType[],
) {
  request.context.instance.auth = useAuthClient({
    logLevel: logLevel,
    instance: { ...fastify.context, request: request.context },
  });

  const { status, cookie, clearCookie } = reply;
  const instance = {
    request: request.context,
    ...fastify.context,
    reply: {
      status,
      cookie,
      clearCookie,
      request: { raw: { headers: request.raw.headers } },
      server: { parseCookie: fastify.parseCookie },
    },
  } as Instance;
  request.context.instance.models = getClients({
    modelClients: modelClients,
    instance,
  });
  return instance;
}
