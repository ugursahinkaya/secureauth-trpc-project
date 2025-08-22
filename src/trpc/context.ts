import type { FastifyRequest, FastifyReply } from 'fastify'

export type Ctx = {
  req: FastifyRequest
  reply: FastifyReply
  user?: any
  tokens?: Record<string, any>
  encrypted?: boolean
  instance?: any
}

export async function createContext({ req, reply }: { req: FastifyRequest; reply: FastifyReply }): Promise<Ctx> {
  const rc = (req as any).context ?? {}
  return {
    req,
    reply,
    user: rc.user,
    tokens: req.cookies as any,
    encrypted: rc.encrypted,
    instance: rc.instance,
  }
}
