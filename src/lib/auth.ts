// ============================================================================
// AgentFlow — NextAuth v4 Configuration (Production)
// JWT-based sessions, credentials provider, role injection,
// login lockout, token revocation, and audit logging.
// ============================================================================

import type { AuthOptions, Session } from "next-auth";
import type { JWT } from "next-auth/jwt";
import CredentialsProvider from "next-auth/providers/credentials";
import { compareSync } from "bcryptjs";
import { findUserByEmail } from "./rbac";
import type { UserRole } from "./rbac";
import { recordAudit } from "./audit";
import { logger } from "./logger";
import { metrics } from "./metrics";
import { stateStore } from "./state-store";

// Augment NextAuth types
declare module "next-auth" {
  interface User {
    role: UserRole;
  }
  interface Session {
    user: {
      id: string;
      email: string;
      name: string;
      role: UserRole;
    };
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    role: UserRole;
    userId: string;
    jti: string;
    iat: number;
  }
}

// ── Login Lockout ──────────────────────────────────────────────────────────

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes

async function isLockedOut(email: string): Promise<boolean> {
  const key = `lockout:${email.toLowerCase()}`;
  const entry = await stateStore.get<{ attempts: number; lockedUntil: number }>(key);
  if (!entry) return false;
  if (entry.lockedUntil > Date.now()) return true;
  // Lockout expired — reset
  await stateStore.delete(key);
  return false;
}

async function recordFailedAttempt(email: string): Promise<void> {
  const key = `lockout:${email.toLowerCase()}`;
  const entry = (await stateStore.get<{ attempts: number; lockedUntil: number }>(key)) || { attempts: 0, lockedUntil: 0 };
  entry.attempts++;
  if (entry.attempts >= MAX_FAILED_ATTEMPTS) {
    entry.lockedUntil = Date.now() + LOCKOUT_DURATION_MS;
    logger.warn("Login lockout activated", { email: email.toLowerCase(), durationMs: LOCKOUT_DURATION_MS });
    metrics.loginLockoutsTotal.inc();
  }
  await stateStore.set(key, entry, LOCKOUT_DURATION_MS);
}

async function clearFailedAttempts(email: string): Promise<void> {
  await stateStore.delete(`lockout:${email.toLowerCase()}`);
}

// ── Token Revocation (Blacklist) ──────────────────────────────────────────
// Enables immediate session invalidation without rotating NEXTAUTH_SECRET.
// Blacklisted JTIs are stored in the shared state store (survives restarts in
// Redis mode, works across multiple instances).

/** Revoke a specific JWT by its JTI */
export async function revokeToken(jti: string): Promise<void> {
  // Store for 4h (matches session maxAge)
  await stateStore.set(`revoked:${jti}`, true, 4 * 60 * 60 * 1000);
  logger.info("Token revoked", { jti });
}

/** Check if a token has been revoked */
export async function isTokenRevoked(jti: string): Promise<boolean> {
  return (await stateStore.get(`revoked:${jti}`)) === true;
}

/** Revoke all tokens for a user (by storing user-level revocation timestamp) */
export async function revokeAllTokens(userId: string): Promise<void> {
  await stateStore.set(`revoked-user:${userId}`, Date.now(), 4 * 60 * 60 * 1000);
  logger.info("All tokens revoked for user", { userId });
}

/** Check if a user's tokens issued before a certain time are revoked */
export async function isUserTokenRevoked(userId: string, issuedAt: number): Promise<boolean> {
  const revokedAt = await stateStore.get<number>(`revoked-user:${userId}`);
  if (revokedAt === null || revokedAt === undefined) return false;
  return issuedAt <= Math.floor(revokedAt / 1000);
}

// ============================================================================
// Auth Options
// ============================================================================

export const authOptions: AuthOptions = {
  providers: [
    CredentialsProvider({
      name: "AgentFlow",
      credentials: {
        email: { label: "Email", type: "email", placeholder: "admin@agentflow.io" },
        password: { label: "Password", type: "password" },
      },
      async authorize(credentials) {
        if (!credentials?.email || !credentials?.password) return null;
        const email = credentials.email;
        const password = credentials.password;

        // Check lockout
        if (await isLockedOut(email)) {
          logger.warn("Login attempt during lockout", { email });
          metrics.loginFailureTotal.inc();
          return null;
        }

        const user = findUserByEmail(email);
        if (!user) {
          await recordFailedAttempt(email);
          metrics.loginFailureTotal.inc();
          recordAudit({
            user_id: "unknown",
            user_email: email,
            user_role: "unknown",
            action: "auth.login_failed",
            resource: "session",
            details: "User not found",
            ip_address: "unknown",
            user_agent: "unknown",
          });
          return null;
        }

        const isValid = compareSync(password, user.password_hash);
        if (!isValid) {
          await recordFailedAttempt(email);
          metrics.loginFailureTotal.inc();
          recordAudit({
            user_id: user.id,
            user_email: user.email,
            user_role: user.role,
            action: "auth.login_failed",
            resource: "session",
            details: "Invalid password",
            ip_address: "unknown",
            user_agent: "unknown",
          });
          return null;
        }

        // Success — clear lockout and record audit
        await clearFailedAttempts(email);
        metrics.loginSuccessTotal.inc();
        recordAudit({
          user_id: user.id,
          user_email: user.email,
          user_role: user.role,
          action: "auth.login_success",
          resource: "session",
          details: "User authenticated successfully",
          ip_address: "unknown",
          user_agent: "unknown",
        });

        return {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
        };
      },
    }),
  ],
  session: {
    strategy: "jwt",
    maxAge: 4 * 60 * 60, // 4 hours (production-hardened, reduced from 24h)
  },
  pages: {
    signIn: "/login",
  },
  callbacks: {
    async jwt({ token, user }: { token: JWT; user?: { id: string; role: UserRole } }) {
      if (user) {
        token.role = user.role;
        token.userId = user.id;
        token.jti = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
        token.iat = Math.floor(Date.now() / 1000);
      }

      // Check token revocation on every request
      if (token.jti && await isTokenRevoked(token.jti)) {
        logger.info("Revoked token rejected", { jti: token.jti, userId: token.userId });
        throw new Error("Token has been revoked");
      }

      // Check user-level revocation
      if (token.userId && token.iat && await isUserTokenRevoked(token.userId, token.iat)) {
        logger.info("User-revoked token rejected", { userId: token.userId, iat: token.iat });
        throw new Error("All sessions for this user have been revoked");
      }

      return token;
    },
    async session({ session, token }: { session: Session; token: JWT }) {
      if (session.user) {
        (session.user as { role: UserRole }).role = token.role;
        (session.user as { id: string }).id = token.userId;
      }
      return session;
    },
  },
  secret: process.env.NEXTAUTH_SECRET || process.env.AUTH_SECRET || "agentflow-enterprise-secret-change-in-production",
};

// ── Startup Validation ─────────────────────────────────────────────────────
// Only enforce at server runtime — `next build` sets NODE_ENV=production but
// is not a running server. NEXT_PHASE is set during build/generate phases.
const isBuildPhase = process.env.NEXT_PHASE === "phase-production-build" ||
                     process.env.NEXT_PHASE === "phase-production-server";
if (!process.env.NEXTAUTH_SECRET && !process.env.AUTH_SECRET) {
  if (process.env.NODE_ENV === "production" && !isBuildPhase) {
    logger.error("FATAL: NEXTAUTH_SECRET is not set. Refusing to start in production with an insecure fallback.");
    process.exit(1);
  }
  if (!isBuildPhase) {
    logger.warn("⚠️ NEXTAUTH_SECRET is not set — using insecure fallback. Set NEXTAUTH_SECRET in production!");
  }
}
