import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// ---------------------------------------------------------------------------
// AgentFlow — Enterprise Middleware
// Handles: Correlation IDs, Auth, API key, CORS, CSP, Security Headers
// ---------------------------------------------------------------------------

const API_KEY = process.env.AGENTFLOW_API_KEY || "";
const API_KEY_PREVIOUS = process.env.AGENTFLOW_API_KEY_PREVIOUS || ""; // rotation support
const ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || "*").split(",").map((o) => o.trim());
const AUTH_ENABLED = process.env.AUTH_ENABLED !== "false";

// Routes that don't require authentication
const PUBLIC_PATHS = [
  "/login",
  "/api/auth",
  "/api/health",
  "/api/metrics",
];

// Routes that use API key auth instead of session
const API_KEY_PATHS = [
  "/api/ingest",
  "/api/v1/ingest",
];

function generateRequestId(): string {
  const ts = Date.now().toString(36);
  const rand = Math.random().toString(36).slice(2, 10);
  return `req-${ts}-${rand}`;
}

function corsHeaders(origin: string | null): Record<string, string> {
  const allowedOrigin =
    ALLOWED_ORIGINS.includes("*") ? "*" :
    (origin && ALLOWED_ORIGINS.includes(origin)) ? origin : "";

  return {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, X-Request-ID, Idempotency-Key",
    "Access-Control-Max-Age": "86400",
    "Access-Control-Expose-Headers": "X-Request-ID, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After",
  };
}

function isPublicPath(pathname: string): boolean {
  return PUBLIC_PATHS.some((p) => pathname === p || pathname.startsWith(p + "/"));
}

function isApiKeyPath(pathname: string): boolean {
  return API_KEY_PATHS.some((p) => pathname === p);
}

function isValidApiKey(provided: string): boolean {
  if (!API_KEY) return true; // no key configured = open
  if (provided === API_KEY) return true;
  if (API_KEY_PREVIOUS && provided === API_KEY_PREVIOUS) return true; // rotation window
  return false;
}

export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const origin = request.headers.get("origin");
  const cors = corsHeaders(origin);

  // ── Request Correlation ID ──────────────────────────────────────────────
  const requestId = request.headers.get("x-request-id") || generateRequestId();

  // ── CORS Preflight ────────────────────────────────────────────────────
  if (request.method === "OPTIONS") {
    return new NextResponse(null, {
      status: 204,
      headers: { ...cors, "X-Request-ID": requestId },
    });
  }

  // ── API Key Authentication (ingest endpoints) ────────────────────────
  if (isApiKeyPath(pathname) && API_KEY) {
    const authHeader = request.headers.get("authorization");
    const apiKeyHeader = request.headers.get("x-api-key");

    const providedKey =
      authHeader?.startsWith("Bearer ") ? authHeader.slice(7) :
      apiKeyHeader || "";

    if (!isValidApiKey(providedKey)) {
      return NextResponse.json(
        { success: false, error: "Unauthorized. Provide a valid API key via Authorization: Bearer <key> or X-API-Key header." },
        { status: 401, headers: { ...cors, "X-Request-ID": requestId } }
      );
    }
  }

  // ── Session Authentication (dashboard + admin endpoints) ─────────────
  if (AUTH_ENABLED && !isPublicPath(pathname) && !isApiKeyPath(pathname)) {
    const sessionToken =
      request.cookies.get("authjs.session-token")?.value ||
      request.cookies.get("__Secure-authjs.session-token")?.value ||
      request.cookies.get("next-auth.session-token")?.value ||
      request.cookies.get("__Secure-next-auth.session-token")?.value;

    if (!sessionToken) {
      if (pathname.startsWith("/api/")) {
        return NextResponse.json(
          { error: "Authentication required" },
          { status: 401, headers: { ...cors, "X-Request-ID": requestId } }
        );
      }
      const loginUrl = new URL("/login", request.url);
      loginUrl.searchParams.set("callbackUrl", pathname);
      return NextResponse.redirect(loginUrl);
    }
  }

  // ── Response with Security Headers ──────────────────────────────────
  const response = NextResponse.next();

  // Correlation ID
  response.headers.set("X-Request-ID", requestId);

  // CORS
  for (const [key, value] of Object.entries(cors)) {
    if (value) response.headers.set(key, value);
  }

  // Security headers
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("X-XSS-Protection", "1; mode=block");
  response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  response.headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  // Content-Security-Policy
  response.headers.set(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      "style-src 'self' 'unsafe-inline' fonts.googleapis.com",
      "font-src 'self' fonts.gstatic.com",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; ")
  );

  // HSTS in production
  if (process.env.NODE_ENV === "production") {
    response.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  }

  return response;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|public).*)",
  ],
};
