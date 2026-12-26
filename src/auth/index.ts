
import { Hono } from 'hono';
import { AuthError, getAuthErrorResponse } from './errors';
import { verifyTelegramInitData } from './telegram';
import {
  createSession,
  getSession,
  refreshSession,
  revokeSession,
  revokeAllSessions,
} from './session';
import { authMiddleware } from './middleware';
import { enforceRateLimit } from './rate-limit';
import { validateRequestBody } from './validation';
import type {
  AuthBindings,
  AuthResponse,
  TelegramUser,
} from './types';

type Env = {
  Bindings: AuthBindings;
  Variables: {
    auth: import('./types').AuthContext;
  };
};

const auth = new Hono<Env>();

const SESSION_DURATION = 72 * 60 * 60;
const INIT_DATA_MAX_AGE = 300;
const LOGIN_LIMIT = 5;
const LOGIN_WINDOW = 60;

function getClientIp(c: Parameters<typeof auth.post>[1] extends never ? never : any): string {
  return (
    c.req.header('CF-Connecting-IP') ||
    c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ||
    'unknown'
  );
}

async function readBody(c: any): Promise<Record<string, unknown>> {
  try {
    const body: unknown = await c.req.json();
    validateRequestBody<Record<string, unknown>>(body, []);
    return body as Record<string, unknown>;
  } catch {
    throw new AuthError('VALIDATION_ERROR');
  }
}

auth.onError((error, c) => {
  const result = getAuthErrorResponse(error);

  return c.json(result.body, result.status as 400);
});

auth.post('/telegram', async c => {
  const ip = getClientIp(c);

  await enforceRateLimit(c.env.DB, {
    identifier: `login:${ip}`,
    config: {
      window_seconds: LOGIN_WINDOW,
      max_requests: LOGIN_LIMIT,
    },
  });

  const body = await readBody(c);
  const initData = body.initData;

  if (typeof initData !== 'string') {
    throw new AuthError('VALIDATION_ERROR');
  }

  const telegram = await verifyTelegramInitData(
    initData,
    c.env.BOT_TOKEN
  );

  const now = Math.floor(Date.now() / 1000);

  const existingUser = await c.env.DB.prepare(`
    SELECT id
    FROM users
    WHERE telegram_id = ?
    LIMIT 1
  `).bind(telegram.user.id).first<{ id: string }>();

  const userId = existingUser?.id ?? crypto.randomUUID();

  await c.env.DB.prepare(`
    INSERT INTO users (
      id,
      telegram_id,
      first_name,
      last_name,
      username,
      language_code,
      is_premium,
      allows_write_to_pm,
      created_at,
      updated_at,
      last_login_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(telegram_id) DO UPDATE SET
      first_name = excluded.first_name,
      last_name = excluded.last_name,
      username = excluded.username,
      language_code = excluded.language_code,
      is_premium = excluded.is_premium,
      allows_write_to_pm = excluded.allows_write_to_pm,
      updated_at = excluded.updated_at,
      last_login_at = excluded.last_login_at
  `).bind(
    userId,
    telegram.user.id,
    telegram.user.first_name,
    telegram.user.last_name ?? null,
    telegram.user.username ?? null,
    telegram.user.language_code ?? null,
    telegram.user.is_premium ? 1 : 0,
    telegram.user.allows_write_to_pm === undefined
      ? null
      : telegram.user.allows_write_to_pm
        ? 1
        : 0,
    now,
    now,
    now
  ).run();

  const user = await c.env.DB.prepare(`
    SELECT
      id,
      telegram_id,
      role,
      is_banned,
      created_at
    FROM users
    WHERE telegram_id = ?
    LIMIT 1
  `).bind(telegram.user.id).first<{
    id: string;
    telegram_id: string;
    role: 'user' | 'admin' | 'super_admin';
    is_banned: number;
    created_at: number;
  }>();

  if (!user) {
    throw new AuthError('INTERNAL_ERROR');
  }

  if (user.is_banned === 1) {
    throw new AuthError('USER_BANNED');
  }

  const activeSessions = await c.env.DB.prepare(`
    SELECT COUNT(*) AS total
    FROM sessions
    WHERE user_id = ?
      AND revoked_at IS NULL
      AND expires_at > ?
  `).bind(user.id, now).first<{ total: number }>();

  if ((activeSessions?.total ?? 0) >= 5) {
    throw new AuthError('RATE_LIMITED');
  }

  const created = await createSession(c.env, {
    user_id: user.id,
    token_hash: '',
    expires_at: now + SESSION_DURATION,
  });

  const response: AuthResponse = {
    success: true,
    user: {
      id: user.id,
      telegram_id: user.telegram_id,
      role: user.role,
      is_banned: false,
      created_at: user.created_at,
    },
    session: {
      access_token: created.token,
      token_type: 'Bearer',
      expires_in: SESSION_DURATION,
      expires_at: created.session.expires_at,
    },
  };

  return c.json(response, 200);
});

auth.get('/me', authMiddleware, async c => {
  const { user, session } = c.get('auth');

  return c.json({
    success: true,
    user,
    session: {
      id: session.session_id,
      expires_at: session.expires_at,
    },
  });
});

auth.post('/refresh', authMiddleware, async c => {
  const authorization = c.req.header('Authorization');
  const token = authorization?.replace(/^Bearer /, '');

  if (!token) {
    throw new AuthError('UNAUTHORIZED');
  }

  const refreshed = await refreshSession(
    c.env,
    token,
    c.get('auth').user.id
  );

  return c.json({
    success: true,
    session: {
      access_token: refreshed.token,
      token_type: 'Bearer',
      expires_in: SESSION_DURATION,
      expires_at: refreshed.session.expires_at,
    },
  });
});

auth.post('/logout', authMiddleware, async c => {
  const { session_id } = c.get('auth').session;

  await revokeSession(
    c.env,
    session_id,
    c.get('auth').user.id
  );

  return c.json({ success: true });
});

auth.post('/logout-all', authMiddleware, async c => {
  await revokeAllSessions(
    c.env,
    c.get('auth').user.id
  );

  return c.json({ success: true });
});

auth.get('/sessions', authMiddleware, async c => {
  const userId = c.get('auth').user.id;

  const result = await c.env.DB.prepare(`
    SELECT
      id,
      created_at,
      last_used_at,
      expires_at,
      ip_address,
      user_agent
    FROM sessions
    WHERE user_id = ?
      AND revoked_at IS NULL
      AND expires_at > ?
    ORDER BY created_at DESC
  `).bind(
    userId,
    Math.floor(Date.now() / 1000)
  ).all();

  return c.json({
    success: true,
    sessions: result.results,
  });
});

export default auth;
