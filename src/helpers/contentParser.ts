import { FastifyRequest } from 'fastify';
import { IncomingMessage } from 'http';

export function contentParser(
  _request: FastifyRequest,
  payload: IncomingMessage,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  done: (...args: any[]) => void,
) {
  const chunks: Uint8Array[] = [];
  payload.on('data', (chunk) => chunks.push(chunk));
  payload.on('end', () => {
    done(null, Buffer.concat(chunks));
  });
}
