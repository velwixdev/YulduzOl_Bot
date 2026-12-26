
import { AuthError } from './errors';
import type { RateLimitResult } from './types';

export interface RateLimitConfig {
  window_seconds: number;
  max_requests: number;
}

export interface RateLimitOptions {
  identifier: string;
  config: RateLimitConfig;
}

export async function checkRateLimit(
  db: D1Database,
  options: RateLimitOptions
): Promise<RateLimitResult> {
  const { identifier, config } = options;

  if (
    !identifier ||
    identifier.length > 256 ||
    !Number.isSafeInteger(config.window_seconds) ||
    config.window_seconds <= 0 ||
    !Number.isSafeInteger(config.max_requests) ||
    config.max_requests <= 0
  ) {
    throw new AuthError('VALIDATION_ERROR');
  }

  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - config.window_seconds;

  await db.prepare(`
    DELETE FROM auth_login_attempts
    WHERE attempted_at <= ?
  `).bind(windowStart).run();

  const result = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM auth_login_attempts
    WHERE identifier = ?
      AND attempted_at > ?
  `).bind(identifier, windowStart).first<{ total: number }>();

  const total = result?.total ?? 0;
  const allowed = total < config.max_requests;

  if (allowed) {
    await db.prepare(`
      INSERT INTO auth_login_attempts (
        identifier,
        attempted_at,
        success
      )
      VALUES (?, ?, 0)
    `).bind(identifier, now).run();
  }

  return {
    allowed,
    remaining: Math.max(0, config.max_requests - total - (allowed ? 1 : 0)),
    reset_at: now + config.window_seconds,
  };
}

export async function enforceRateLimit(
  db: D1Database,
  options: RateLimitOptions
): Promise<RateLimitResult> {
  const result = await checkRateLimit(db, options);

  if (!result.allowed) {
    throw new AuthError('RATE_LIMITED');
  }

  return result;
}
