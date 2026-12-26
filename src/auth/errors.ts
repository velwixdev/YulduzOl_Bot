
import type { AuthErrorCode, AuthErrorResponse } from './types';

export const AUTH_ERRORS: Record<
  AuthErrorCode,
  { message: string; status: number }
> = {
  INVALID_INIT_DATA: {
    message: 'Invalid Telegram authentication data',
    status: 401,
  },
  INIT_DATA_EXPIRED: {
    message: 'Telegram authentication data expired',
    status: 401,
  },
  INVALID_TOKEN: {
    message: 'Invalid access token',
    status: 401,
  },
  SESSION_EXPIRED: {
    message: 'Session expired',
    status: 401,
  },
  SESSION_REVOKED: {
    message: 'Session has been revoked',
    status: 401,
  },
  USER_BANNED: {
    message: 'Account is restricted',
    status: 403,
  },
  UNAUTHORIZED: {
    message: 'Authentication required',
    status: 401,
  },
  RATE_LIMITED: {
    message: 'Too many requests',
    status: 429,
  },
  VALIDATION_ERROR: {
    message: 'Invalid request data',
    status: 400,
  },
  INTERNAL_ERROR: {
    message: 'Internal server error',
    status: 500,
  },
};

export class AuthError extends Error {
  public readonly code: AuthErrorCode;
  public readonly status: number;

  constructor(code: AuthErrorCode) {
    const error = AUTH_ERRORS[code];

    super(error.message);

    this.name = 'AuthError';
    this.code = code;
    this.status = error.status;
  }

  toResponse(): AuthErrorResponse {
    return {
      success: false,
      error: {
        code: this.code,
        message: this.message,
      },
    };
  }
}

export function isAuthError(error: unknown): error is AuthError {
  return error instanceof AuthError;
}

export function getAuthErrorResponse(error: unknown): {
  body: AuthErrorResponse;
  status: number;
} {
  if (isAuthError(error)) {
    return {
      body: error.toResponse(),
      status: error.status,
    };
  }

  const fallback = new AuthError('INTERNAL_ERROR');

  return {
    body: fallback.toResponse(),
    status: fallback.status,
  };
}

export function throwAuthError(code: AuthErrorCode): never {
  throw new AuthError(code);
}
