
import { AuthError } from './errors';
import {
  validateInitDataFormat,
  validateTelegramInitData,
} from './validation';
import type {
  TelegramAuthResult,
  TelegramUser,
} from './types';

const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, '0'))
    .join('');
}

async function createHmac(
  key: Uint8Array,
  data: string
): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    {
      name: 'HMAC',
      hash: 'SHA-256',
    },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign(
    'HMAC',
    cryptoKey,
    encoder.encode(data)
  );

  return new Uint8Array(signature);
}

function safeCompare(a: string, b: string): boolean {
  if (a.length !== b.length) return false;

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

function createDataCheckString(
  params: URLSearchParams
): string {
  return Array.from(params.entries())
    .filter(([key]) => key !== 'hash')
    .map(([key, value]) => `${key}=${value}`)
    .sort()
    .join('\n');
}

async function createTelegramSecret(
  botToken: string
): Promise<Uint8Array> {
  return createHmac(
    encoder.encode('WebAppData'),
    botToken
  );
}

async function verifyTelegramHash(
  params: URLSearchParams,
  botToken: string,
  receivedHash: string
): Promise<boolean> {
  const secretKey = await createTelegramSecret(botToken);

  const calculatedHash = toHex(
    await createHmac(
      secretKey,
      createDataCheckString(params)
    )
  );

  return safeCompare(
    calculatedHash,
    receivedHash.toLowerCase()
  );
}

export async function verifyTelegramInitData(
  initData: unknown,
  botToken: string
): Promise<TelegramAuthResult> {
  if (!botToken || botToken.length < 20) {
    throw new AuthError('INTERNAL_ERROR');
  }

  const rawInitData = validateInitDataFormat(initData);
  const params = new URLSearchParams(rawInitData);

  if (params.getAll('hash').length !== 1) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  const validated = validateTelegramInitData(params);

  const isValid = await verifyTelegramHash(
    params,
    botToken,
    validated.hash
  );

  if (!isValid) {
    throw new AuthError('INVALID_INIT_DATA');
  }

  const user: TelegramUser = validated.user;

  return {
    user,
    auth_date: validated.auth_date,
  };
}
