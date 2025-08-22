import { FastifyReply, FastifyRequest } from 'fastify';

export async function checkStatus(
  _request: FastifyRequest,
  reply: FastifyReply,
) {
  if (reply.statusCode === 202 || reply.statusCode === 403) {
    /* await logout({
      ...request.context.instance,
      request: request.context,
      reply,
    } as Instance);
     */
  }
}
