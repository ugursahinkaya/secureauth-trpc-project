import { initTRPC } from '@trpc/server'
import type { Ctx } from './context'
import { z } from 'zod'

const t = initTRPC.context<Ctx>().create()

export const appRouter = t.router({
  ping: t.procedure.query(() => 'pong'),
  sum: t.procedure.input(z.object({ a: z.number(), b: z.number() }))
             .query(({ input }) => input.a + input.b),
})

export type AppRouter = typeof appRouter
