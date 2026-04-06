// ============================================================================
// AgentFlow — NextAuth v4 Configuration (Production)
// JWT-based sessions, credentials provider, role injection,
// login lockout, and audit logging.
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

interface LockoutEntry {
  attempts: number;
  lockedUntil: number;
}

const loginAttempts = new Map<string, LockoutEntry>();

function isLockedOut(email: string): boolean {
  const entry = loginAttempts.get(email.toLowerCase());
  if (!entry) return false;
  if (entry.lockedUntil > Date.now()) return true;
  // Lockout expired — reset
  loginAttempts.delete(email.toLowerCase());
  return false;
}

function recordFailedAttempt(email: string): void {
  const key = email.toLowerCase();
  const entry = loginAttempts.get(key) || { attempts: 0, lockedUntil: 0 };
  entry.attempts++;
  if (entry.attempts >= MAX_FAILED_ATTEMPTS) {
    entry.lockedUntil = Date.now() + LOCKOUT_DURATION_MS;
    logger.warn("Login lockout activated", { email: key, durationMs: LOCKOUT_DURATION_MS });
    metrics.loginLockoutsTotal.inc();
  }
  loginAttempts.set(key, entry);
}

function clearFailedAttempts(email: string): void {
  loginAttempts.delete(email.toLowerCase());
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

        // Check lockout
        if (isLockedOut(credentials.email)) {
          logger.warn("Login attempt during lockout", { email: credentials.email });
          metrics.loginFailureTotal.inc();
          return null;
        }

        const user = findUserByEmail(credentials.email);
        if (!user) {
          recordFailedAttempt(credentials.email);
          metrics.loginFailureTotal.inc();
          recordAudit({
            user_id: "unknown",
            user_email: credentials.email,
            user_role: "unknown",
            action: "auth.login_failed",
            resource: "session",
            details: "User not found",
            ip_address: "unknown",
            user_agent: "unknown",
          });
          return null;
        }

        const isValid = compareSync(credentials.password, user.password_hash);
        if (!isValid) {
          recordFailedAttempt(credentials.email);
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
        clearFailedAttempts(credentials.email);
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

// ── Startup Warning ────────────────────────────────────────────────────────
if (!process.env.NEXTAUTH_SECRET && !process.env.AUTH_SECRET) {
  logger.warn("⚠️ NEXTAUTH_SECRET is not set — using insecure fallback. Set NEXTAUTH_SECRET in production!");
}
