"use client";

import { useState } from "react";
import { signIn } from "next-auth/react";
import { motion } from "framer-motion";
import { Zap, Lock, Mail, Eye, EyeOff, AlertTriangle } from "lucide-react";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      const result = await signIn("credentials", {
        email,
        password,
        redirect: false,
      });

      if (result?.error) {
        setError("Invalid email or password");
      } else {
        window.location.href = "/";
      }
    } catch {
      setError("Authentication service unavailable");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-black relative overflow-hidden">
      {/* Background grid effect */}
      <div className="absolute inset-0 bg-[linear-gradient(rgba(139,92,246,0.03)_1px,transparent_1px),linear-gradient(90deg,rgba(139,92,246,0.03)_1px,transparent_1px)] bg-[size:60px_60px]" />
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] bg-violet-500/5 rounded-full blur-[120px]" />

      <motion.div
        initial={{ opacity: 0, y: 20, scale: 0.95 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.5, ease: "easeOut" }}
        className="relative z-10 w-full max-w-md mx-4"
      >
        {/* Brand */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center gap-3 mb-4">
            <div className="p-2.5 rounded-xl bg-violet-500/10 border border-violet-500/20">
              <Zap className="text-violet-400" size={24} />
            </div>
            <div className="text-left">
              <h1 className="text-2xl font-bold tracking-tight text-white">
                AgentFlow
              </h1>
              <p className="text-[10px] text-gray-600 uppercase tracking-[0.2em] font-mono">
                Enterprise Security Platform
              </p>
            </div>
          </div>
          <p className="text-sm text-gray-500">
            Sign in to your account
          </p>
        </div>

        {/* Login card */}
        <div className="glass-panel p-8 space-y-6">
          <form onSubmit={handleSubmit} className="space-y-5">
            {/* Error */}
            {error && (
              <motion.div
                initial={{ opacity: 0, y: -8 }}
                animate={{ opacity: 1, y: 0 }}
                className="flex items-center gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20"
              >
                <AlertTriangle size={14} className="text-red-400 shrink-0" />
                <span className="text-xs text-red-300">{error}</span>
              </motion.div>
            )}

            {/* Email */}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-gray-400 flex items-center gap-1.5">
                <Mail size={12} />
                Email
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@agentflow.io"
                required
                autoFocus
                className="w-full bg-black/60 border border-white/10 rounded-lg px-4 py-2.5 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-violet-500/30 focus:ring-1 focus:ring-violet-500/20 transition-all"
              />
            </div>

            {/* Password */}
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-gray-400 flex items-center gap-1.5">
                <Lock size={12} />
                Password
              </label>
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  required
                  className="w-full bg-black/60 border border-white/10 rounded-lg px-4 py-2.5 pr-10 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-violet-500/30 focus:ring-1 focus:ring-violet-500/20 transition-all"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300 transition-colors"
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {/* Submit */}
            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:opacity-50 disabled:cursor-not-allowed text-white text-sm font-medium transition-all duration-200 flex items-center justify-center gap-2"
            >
              {loading ? (
                <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              ) : (
                <>
                  <Lock size={14} />
                  Sign In
                </>
              )}
            </button>
          </form>

          {/* Demo credentials — only shown when NEXT_PUBLIC_SHOW_DEMO_CREDS=true */}
          {process.env.NEXT_PUBLIC_SHOW_DEMO_CREDS === "true" && (
          <div className="pt-4 border-t border-white/5">
            <p className="text-[10px] text-gray-600 uppercase tracking-wider mb-2 text-center">
              Demo Credentials
            </p>
            <div className="grid grid-cols-2 gap-2 text-[11px]">
              <button
                type="button"
                onClick={() => { setEmail("admin@agentflow.io"); setPassword("agentflow2026"); }}
                className="p-2 rounded-lg bg-black/40 border border-white/5 hover:border-violet-500/20 transition-colors text-left"
              >
                <span className="text-violet-400 font-medium">Admin</span>
                <p className="text-gray-600 font-mono mt-0.5">admin@agentflow.io</p>
              </button>
              <button
                type="button"
                onClick={() => { setEmail("viewer@agentflow.io"); setPassword("viewer2026"); }}
                className="p-2 rounded-lg bg-black/40 border border-white/5 hover:border-gray-500/20 transition-colors text-left"
              >
                <span className="text-gray-400 font-medium">Viewer</span>
                <p className="text-gray-600 font-mono mt-0.5">viewer@agentflow.io</p>
              </button>
            </div>
          </div>
          )}
        </div>

        {/* Footer */}
        <p className="text-center text-[10px] text-gray-700 mt-6">
          Powered by Timeplus Proton — Real-time Streaming SQL
        </p>
      </motion.div>
    </div>
  );
}
