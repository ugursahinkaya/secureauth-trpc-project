import { Instance } from '..';

export function return202(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  message: { error: string } & Record<string, any>,
  instance: Instance,
) {
  instance.reply.status(202);
  return message;
}
