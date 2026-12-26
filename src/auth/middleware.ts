
import type { MiddlewareHandler } from 'hono';
import { AuthError } from './errors';
import { getSession } from './session';
import { validateToken } from './validation';
import type {
  AuthBindings,
  AuthContext,
  AuthUser,
  UserRole,
} from './types';

export type AuthEnv = {
  Bindings: AuthBindings;
  Variables: {
    auth: AuthContext;
  };
};

interface SessionUser {
  id: string;
  telegram_id: string;
  role: UserRole;
  is_banned: number;
  created_at: number;
}

export const authMiddleware: MiddlewareHandler<AuthEnv> = async (
  c,
  next
) => {
  const authorization = c.req.header('Authorization');

  if (!authorization) {
    throw new AuthError('UNAUTHORIZED');
  }

  const match = authorization.match(/^Bearer ([a-f0-9]{64})$/i);

  if (!match) {
    throw new AuthError('INVALID_TOKEN');
  }

  const token = validateToken(match[1]);
  const session = await getSession(c.env, token);

  const result = await c.env.DB.prepare(`
    SELECT
      id,
      telegram_id,
      role,
      is_banned,
      created_at
    FROM users
    WHERE id = ?
    LIMIT 1
  `).bind(session.user_id).first<SessionUser>();

  if (!result) {
    throw new AuthError('UNAUTHORIZED');
  }

  if (result.is_banned === 1) {
    throw new AuthError('USER_BANNED');
  }

  const user: AuthUser = {
    id: result.id,
    telegram_id: result.telegram_id,
    role: result.role,
    is_banned: result.is_banned === 1,
    created_at: result.created_at,
  };

  const auth: AuthContext = {
    user,
    session,
  };

  c.set('auth', auth);

  await next();
};

export const adminMiddleware: MiddlewareHandler<AuthEnv> = async (
  c,
  next
) => {
  const auth = c.get('auth');

  if (
    auth.user.role !== 'admin' &&
    auth.user.role !== 'super_admin'
  ) {
    throw new AuthError('UNAUTHORIZED');
  }

  await next();
};

export const superAdminMiddleware: MiddlewareHandler<AuthEnv> = async (
  c,
  next
) => {
  const auth = c.get('auth');

  if (auth.user.role !== 'super_admin') {
    throw new AuthError('UNAUTHORIZED');
  }

  await next();
};
