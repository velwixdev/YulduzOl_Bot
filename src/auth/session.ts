
import { AuthError } from './errors';
import type {
  AuthBindings,
  AuthSession,
  CreateSessionInput,
  Session,
} from './types';

const SESSION_DURATION = 72 * 60 * 60;
const TOKEN_BYTES = 32;

export function generateToken(): string {
  const bytes = crypto.getRandomValues(
    new Uint8Array(TOKEN_BYTES)
  );

  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, '0'))
    .join('');
}

export async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(token)
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, '0'))
    .join('');
}

export async function createSession(
  env: AuthBindings,
  input: CreateSessionInput
): Promise<{ token: string; session: Session }> {
  const token = generateToken();
  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + SESSION_DURATION;

  const id = crypto.randomUUID();

  await env.DB.prepare(`
    INSERT INTO sessions (
      id,
      user_id,
      token_hash,
      expires_at,
      created_at,
      last_used_at,
      revoked_at,
      ip_address,
      user_agent
    )
    VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
  `).bind(
    id,
    input.user_id,
    tokenHash,
    expiresAt,
    now,
    now,
    input.ip_address ?? null,
    input.user_agent ?? null
  ).run();

  const session: Session = {
    id,
    user_id: input.user_id,
    token_hash: tokenHash,
    expires_at: expiresAt,
    created_at: now,
    last_used_at: now,
    revoked_at: null,
    ip_address: input.ip_address ?? null,
    user_agent: input.user_agent ?? null,
  };

  return { token, session };
}

export async function getSession(
  env: AuthBindings,
  token: string
): Promise<AuthSession> {
  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);

  const session = await env.DB.prepare(`
    SELECT
      s.id AS session_id,
      s.user_id,
      s.expires_at,
      u.telegram_id,
      u.role,
      u.is_banned,
      s.revoked_at
    FROM sessions s
    INNER JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
    LIMIT 1
  `).bind(tokenHash).first<{
    session_id: string;
    user_id: string;
    expires_at: number;
    telegram_id: string;
    role: AuthSession['role'];
    is_banned: number;
    revoked_at: number | null;
  }>();

  if (!session) {
    throw new AuthError('INVALID_TOKEN');
  }

  if (session.revoked_at !== null) {
    throw new AuthError('SESSION_REVOKED');
  }

  if (session.expires_at <= now) {
    throw new AuthError('SESSION_EXPIRED');
  }

  if (session.is_banned === 1) {
    throw new AuthError('USER_BANNED');
  }

  await env.DB.prepare(`
    UPDATE sessions
    SET last_used_at = ?
    WHERE id = ?
  `).bind(now, session.session_id).run();

  return {
    session_id: session.session_id,
    user_id: session.user_id,
    telegram_id: session.telegram_id,
    role: session.role,
    expires_at: session.expires_at,
  };
}

export async function revokeSession(
  env: AuthBindings,
  sessionId: string,
  userId: string
): Promise<void> {
  const now = Math.floor(Date.now() / 1000);

  const result = await env.DB.prepare(`
    UPDATE sessions
    SET revoked_at = ?
    WHERE id = ?
      AND user_id = ?
      AND revoked_at IS NULL
  `).bind(now, sessionId, userId).run();

  if (result.meta.changes === 0) {
    throw new AuthError('SESSION_REVOKED');
  }
}

export async function revokeAllSessions(
  env: AuthBindings,
  userId: string
): Promise<void> {
  const now = Math.floor(Date.now() / 1000);

  await env.DB.prepare(`
    UPDATE sessions
    SET revoked_at = ?
    WHERE user_id = ?
      AND revoked_at IS NULL
  `).bind(now, userId).run();
}

export async function refreshSession(
  env: AuthBindings,
  token: string,
  userId: string
): Promise<{ token: string; session: Session }> {
  const tokenHash = await hashToken(token);
  const now = Math.floor(Date.now() / 1000);

  const existing = await env.DB.prepare(`
    SELECT id, expires_at, revoked_at
    FROM sessions
    WHERE token_hash = ?
      AND user_id = ?
    LIMIT 1
  `).bind(tokenHash, userId).first<{
    id: string;
    expires_at: number;
    revoked_at: number | null;
  }>();

  if (!existing) {
    throw new AuthError('INVALID_TOKEN');
  }

  if (existing.revoked_at !== null) {
    throw new AuthError('SESSION_REVOKED');
  }

  if (existing.expires_at <= now) {
    throw new AuthError('SESSION_EXPIRED');
  }

  const newToken = generateToken();
  const newTokenHash = await hashToken(newToken);
  const newExpiresAt = now + SESSION_DURATION;

  const newId = crypto.randomUUID();

  const result = await env.DB.prepare(`
    UPDATE sessions
    SET
      id = ?,
      token_hash = ?,
      created_at = ?,
      last_used_at = ?,
      expires_at = ?
    WHERE id = ?
      AND user_id = ?
      AND revoked_at IS NULL
      AND expires_at > ?
  `).bind(
    newId,
    newTokenHash,
    now,
    now,
    newExpiresAt,
    existing.id,
    userId,
    now
  ).run();

  if (result.meta.changes !== 1) {
    throw new AuthError('INVALID_TOKEN');
  }

  const session = await env.DB.prepare(`
    SELECT
      id,
      user_id,
      token_hash,
      expires_at,
      created_at,
      last_used_at,
      revoked_at,
      ip_address,
      user_agent
    FROM sessions
    WHERE id = ?
    LIMIT 1
  `).bind(newId).first<Session>();

  if (!session) {
    throw new AuthError('INTERNAL_ERROR');
  }

  return {
    token: newToken,
    session,
  };
}

export async function cleanupExpiredSessions(
  env: AuthBindings
): Promise<number> {
  const now = Math.floor(Date.now() / 1000);

  const result = await env.DB.prepare(`
    DELETE FROM sessions
    WHERE expires_at <= ?
       OR revoked_at IS NOT NULL
  `).bind(now).run();

  return result.meta.changes;
}
