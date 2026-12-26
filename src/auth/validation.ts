
import { AuthError } from './errors';
import type {
  AuthErrorCode,
  TelegramInitData,
  TelegramUser,
} from './types';

const TOKEN_REGEX = /^[a-f0-9]{64}$/i;
const HASH_REGEX = /^[a-f0-9]{64}$/i;
const MAX_INIT_DATA_LENGTH = 8192;

export function validateInitDataFormat(
  initData: unknown
): string {
  if (
    typeof initData !== 'string' ||
    initData.length === 0 ||
    initData.length > MAX_INIT_DATA_LENGTH
  ) {
    throw new AuthError('VALIDATION_ERROR');
  }

  return initData;
}

export function validateToken(token: unknown): string {
  if (
    typeof token !== 'string' ||
    !TOKEN_REGEX.test(token)
  ) {
    throw new AuthError('INVALID_TOKEN');
  }

  return token;
}

export function validateTelegramHash(hash: unknown): string {
  if (
    typeof hash !== 'string' ||
    !HASH_REGEX.test(hash)
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  return hash.toLowerCase();
}

export function validateAuthDate(
  authDate: unknown,
  maxAge: number
): number {
  if (
    typeof authDate !== 'number' ||
    !Number.isSafeInteger(authDate) ||
    authDate <= 0 ||
    !Number.isSafeInteger(maxAge) ||
    maxAge <= 0
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  const now = Math.floor(Date.now() / 1000);

  if (authDate > now + 30) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  if (now - authDate > maxAge) {
    throw new AuthError('INIT_DATA_EXPIRED');
  }

  return authDate;
}

export function validateTelegramUser(
  user: unknown
): TelegramUser {
  if (
    typeof user !== 'object' ||
    user === null ||
    Array.isArray(user)
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  const value = user as Record<string, unknown>;

  if (
    typeof value.id !== 'number' ||
    !Number.isSafeInteger(value.id) ||
    value.id <= 0 ||
    typeof value.first_name !== 'string' ||
    value.first_name.length === 0 ||
    value.first_name.length > 256
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  if (
    value.last_name !== undefined &&
    (typeof value.last_name !== 'string' ||
      value.last_name.length > 256)
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  if (
    value.username !== undefined &&
    (typeof value.username !== 'string' ||
      value.username.length > 64)
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  if (
    value.language_code !== undefined &&
    (typeof value.language_code !== 'string' ||
      value.language_code.length > 16)
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  if (
    value.is_premium !== undefined &&
    typeof value.is_premium !== 'boolean'
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  if (
    value.allows_write_to_pm !== undefined &&
    typeof value.allows_write_to_pm !== 'boolean'
  ) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  return {
    id: String(value.id),
    first_name: value.first_name,
    ...(value.last_name !== undefined && {
      last_name: value.last_name,
    }),
    ...(value.username !== undefined && {
      username: value.username,
    }),
    ...(value.language_code !== undefined && {
      language_code: value.language_code,
    }),
    ...(value.is_premium !== undefined && {
      is_premium: value.is_premium,
    }),
    ...(value.allows_write_to_pm !== undefined && {
      allows_write_to_pm: value.allows_write_to_pm,
    }),
  };
}

export function validateTelegramInitData(
  data: URLSearchParams
): TelegramInitData {
  const hash = validateTelegramHash(data.get('hash'));

  let user: TelegramUser;

  try {
    const rawUser = data.get('user');

    if (!rawUser) {
      throw new Error();
    }

    user = validateTelegramUser(JSON.parse(rawUser));
  } catch {
    throw new AuthError('INVALID_INIT_DATA');
  }

  const rawAuthDate = data.get('auth_date');

  if (!rawAuthDate || !/^\d+$/.test(rawAuthDate)) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  const authDate = validateAuthDate(
    Number(rawAuthDate),
    300
  );

  return {
    user,
    auth_date: authDate,
    hash,
  };
}

export function validateRequestBody<T>(
  body: unknown,
  requiredFields: (keyof T)[]
): asserts body is T {
  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body)
  ) {
    throw new AuthError('VALIDATION_ERROR');
  }

  const value = body as Record<string, unknown>;

  for (const field of requiredFields) {
    if (
      value[String(field)] === undefined ||
      value[String(field)] === null
    ) {
      throw new AuthError('VALIDATION_ERROR');
    }
  }
}

export function validateAuthErrorCode(
  code: unknown
): AuthErrorCode {
  const codes: AuthErrorCode[] = [
    'INVALID_INIT_DATA',
    'INIT_DATA_EXPIRED',
    'INVALID_TOKEN',
    'SESSION_EXPIRED',
    'SESSION_REVOKED',
    'USER_BANNED',
    'UNAUTHORIZED',
    'RATE_LIMITED',
    'VALIDATION_ERROR',
    'INTERNAL_ERROR',
  ];

  if (
    typeof code !== 'string' ||
    !codes.includes(code as AuthErrorCode)
  ) {
    throw new AuthError('VALIDATION_ERROR');
  }

  return code as AuthErrorCode;
}
