import bcrypt from 'bcryptjs';

const defaultSaltRounds = 14;

export async function hashString(
  password: string,
  saltRounds: number = defaultSaltRounds,
): Promise<string> {
  const salt = await bcrypt.genSalt(saltRounds);
  const hashedString = await bcrypt.hash(password, salt);
  return hashedString;
}
export async function checkHashString(
  plainString: string,
  hashedString: string,
): Promise<boolean> {
  return bcrypt.compare(plainString, hashedString);
}

export function getTomorrowDate(): Date {
  const tomorrow = new Date();
  tomorrow.setDate(tomorrow.getDate() + 1);
  return tomorrow;
}
