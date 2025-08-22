import { LogLevel } from '@ugursahinkaya/shared-types';
import { FastifyPluginCallback } from 'fastify';
import { SecureSocketServer } from '.';

export const SecureSocketServerPlugin: FastifyPluginCallback<{
  logLevel?: LogLevel;
  authProvider?: string;
}> = (fastify) => {
  const secureSocketServer = new SecureSocketServer();
  secureSocketServer.init();
  fastify.server.on('upgrade', async (request, socket, head) => {
    if (!request.url) {
      socket.destroy();
      return;
    }
    const regex = /^\/ws\/.+$/;

    if (regex.test(request.url) && secureSocketServer.init()) {
      secureSocketServer.wss?.handleUpgrade(request, socket, head, (ws) => {
        secureSocketServer.wss?.emit('connection', ws, request);
      });
    } else {
      socket.destroy();
    }
  });
};
