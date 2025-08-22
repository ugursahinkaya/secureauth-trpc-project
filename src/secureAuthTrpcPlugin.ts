import fp from 'fastify-plugin'
import { fastifyTRPCPlugin } from '@trpc/server/adapters/fastify'
import type { FastifyPluginAsync } from 'fastify'

import { SecureAuthPlugin } from './secureAuthPlugin'
import { appRouter } from './trpc/router'
import { createContext } from './trpc/context'

export const SecureAuthTrpcPlugin: FastifyPluginAsync<{prefix?: string, encrypt?: boolean, logLevel?: string}> = fp(async (fastify, opts) => {
  const prefix = opts.prefix ?? '/trpc'

  await fastify.register(SecureAuthPlugin, {
    logLevel: opts.logLevel as any,
    encrypt: opts.encrypt !== false,
    routes: [],
  } as any)

  await fastify.register(fastifyTRPCPlugin, {
    prefix,
    useWSS: true,
    trpcOptions: {
      router: appRouter,
      createContext({ req, res }) {
        return createContext({ req: req as any, reply: res as any })
      },
    },
  })
})
