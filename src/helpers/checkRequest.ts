import { Instance } from '..';
import { logout } from '../operations/logout';

export function checkRequest(instance: Instance) {
  if (!instance.request) {
    throw new Error('request not found');
  }
  if (!instance.request) {
    void logout(instance);
    throw new Error('context not found');
  }
  if (!instance.request.deviceToken) {
    void logout(instance);
    throw new Error('deviceToken not found');
  }
  if (instance.request.encrypted !== true) {
    return true;
  }
  if (!instance.request.queryToken) {
    void logout(instance);
    throw new Error('queryToken not found (1)');
  }
  return true;
}
