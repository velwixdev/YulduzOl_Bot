
export interface TelegramUser {
  id: string;
  first_name: string;
  last_name?: string;
  username?: string;
  language_code?: string;
  is_premium?: boolean;
  allows_write_to_pm?: boolean;
}

export interface TelegramInitData {
  user: TelegramUser;
  auth_date: number;
  query_id?: string;
  hash: string;
}

export interface AuthUser {
  id: string;
  telegram_id: string;
  role: UserRole;
  is_banned: boolean;
  created_at: number;
}

export type UserRole = 'user' | 'admin' | 'super_admin';

export interface Session {
  id: string;
  user_id: string;
  token_hash: string;
  expires_at: number;
  created_at: number;
  last_used_at: number | null;
  revoked_at: number | null;
  ip_address: string | null;
  user_agent: string | null;
}

export interface AuthSession {
  session_id: string;
  user_id: string;
  telegram_id: string;
  role: UserRole;
  expires_at: number;
}

export interface CreateSessionInput {
  user_id: string;
  token_hash: string;
  expires_at: number;
  ip_address?: string | null;
  user_agent?: string | null;
}

export interface AuthContext {
  user: AuthUser;
  session: AuthSession;
}

export interface TelegramAuthResult {
  user: TelegramUser;
  auth_date: number;
}

export interface TokenPair {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  expires_at: number;
}

export interface AuthResponse {
  success: true;
  user: AuthUser;
  session: TokenPair;
}

export interface AuthErrorResponse {
  success: false;
  error: {
    code: AuthErrorCode;
    message: string;
  };
}

export type AuthErrorCode =
  | 'INVALID_INIT_DATA'
  | 'INIT_DATA_EXPIRED'
  | 'INVALID_TOKEN'
  | 'SESSION_EXPIRED'
  | 'SESSION_REVOKED'
  | 'USER_BANNED'
  | 'UNAUTHORIZED'
  | 'RATE_LIMITED'
  | 'VALIDATION_ERROR'
  | 'INTERNAL_ERROR';

export interface AuthConfig {
  session_duration: number;
  init_data_max_age: number;
  max_sessions_per_user: number;
}

export interface AuthBindings {
  BOT_TOKEN: string;
  DB: D1Database;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  reset_at: number;
}

export interface TelegramInitDataValidation {
  valid: boolean;
  user?: TelegramUser;
  auth_date?: number;
  error?: AuthErrorCode;
}
