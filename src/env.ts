import dotenv from 'dotenv';

dotenv.config();
export const REFRESH_TOKEN_LIFETIME = parseInt(
  process.env.REFRESH_TOKEN_LIFETIME ?? '604800000', // 7 days
);
export const RESET_TOKEN_LIFETIME = parseInt(
  process.env.RESET_TOKEN_LIFETIME ?? '86400000', // 24 hours
);
export const DEVCE_TOKEN_LIFETIME = parseInt(
  process.env.DEVCE_TOKEN_LIFETIME ?? '86400000', // 24 hours
);
export const ACCESS_TOKEN_LIFETIME = parseInt(
  process.env.ACCESS_TOKEN_LIFETIME ?? '1440000', // 24 hours
);
export const QUERY_TOKEN_LIFETIME = parseInt(
  process.env.QUERY_TOKEN_LIFETIME ?? '60000', // 1 minute
);
