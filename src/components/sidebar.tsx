"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useSession, signOut } from "next-auth/react";
import {
  LayoutDashboard, Bot, ShieldCheck, List, Bell, Settings,
  Zap, ChevronLeft, ChevronRight, Wifi, WifiOff, LogOut, User,
} from "lucide-react";
import { useState, useEffect, useCallback } from "react";
import { motion } from "framer-motion";
import { useSidebar } from "@/lib/sidebar-context";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/agents", label: "Agents", icon: Bot },
  { href: "/security", label: "Security", icon: ShieldCheck },
  { href: "/traces", label: "Traces", icon: List },
  { href: "/alerts", label: "Alerts", icon: Bell },
  { href: "/settings", label: "Settings", icon: Settings, adminOnly: false },
] as const;

export default function Sidebar() {
  const pathname = usePathname();
  const { collapsed, toggle } = useSidebar();
  const { data: session } = useSession();
  const [protonStatus, setProtonStatus] = useState<"connected" | "disconnected" | "checking">("checking");

  const checkHealth = useCallback(async () => {
    try {
      const res = await fetch("/api/health");
      if (!res.ok) { setProtonStatus("disconnected"); return; }
      const data = await res.json();
      if (data.store_mode === "memory") {
        setProtonStatus("connected");
      } else {
        setProtonStatus(data.proton_connected ? "connected" : "disconnected");
      }
    } catch {
      setProtonStatus("disconnected");
    }
  }, []);

  useEffect(() => {
    checkHealth();
    const interval = setInterval(checkHealth, 10_000);
    return () => clearInterval(interval);
  }, [checkHealth]);

  const userRole = session?.user?.role || "viewer";
  const roleColors: Record<string, string> = {
    admin: "text-red-400 bg-red-500/10 border-red-500/20",
    operator: "text-blue-400 bg-blue-500/10 border-blue-500/20",
    viewer: "text-gray-400 bg-gray-500/10 border-gray-500/20",
  };

  return (
    <aside
      className={`sidebar fixed top-0 left-0 h-screen z-40 flex flex-col transition-all duration-300 ${
        collapsed ? "w-16" : "w-60"
      }`}
    >
      {/* Brand */}
      <div className="flex items-center gap-2.5 px-4 py-5 border-b border-white/[0.04]">
        <div className="p-1.5 rounded-lg bg-violet-500/10 border border-violet-500/20 shrink-0">
          <Zap className="text-violet-400" size={18} />
        </div>
        {!collapsed && (
          <motion.div initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} className="overflow-hidden">
            <h1 className="text-base font-bold tracking-tight text-white leading-none">AgentFlow</h1>
            <p className="text-[9px] text-gray-600 uppercase tracking-[0.15em] font-mono mt-0.5">Enterprise</p>
          </motion.div>
        )}
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-4 space-y-1">
        {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
          const isActive = href === "/" ? pathname === "/" : pathname.startsWith(href);
          return (
            <Link key={href} href={href} className={`sidebar-link ${isActive ? "active" : ""}`} title={collapsed ? label : undefined}>
              <Icon size={18} className="shrink-0" />
              {!collapsed && <motion.span initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="truncate">{label}</motion.span>}
              {isActive && !collapsed && (
                <motion.div layoutId="nav-indicator" className="ml-auto w-1.5 h-1.5 rounded-full bg-violet-400"
                  transition={{ type: "spring", stiffness: 350, damping: 30 }} />
              )}
            </Link>
          );
        })}
      </nav>

      {/* Collapse toggle */}
      <div className="px-3 py-3 border-t border-white/[0.04]">
        <button onClick={toggle} className="sidebar-link w-full justify-center" title={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
          {!collapsed && <span className="text-xs">Collapse</span>}
        </button>
      </div>

      {/* User info + Sign out */}
      {!collapsed && session?.user && (
        <div className="px-4 py-3 border-t border-white/[0.04]">
          <div className="flex items-center gap-2.5 mb-2">
            <div className="w-7 h-7 rounded-full bg-violet-500/10 border border-violet-500/20 flex items-center justify-center shrink-0">
              <User size={14} className="text-violet-400" />
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-xs text-white font-medium truncate">{session.user.name || session.user.email}</p>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span className={`text-[9px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded border ${roleColors[userRole]}`}>
                  {userRole}
                </span>
              </div>
            </div>
          </div>
          <button
            onClick={() => signOut({ callbackUrl: "/login" })}
            className="sidebar-link w-full text-red-400/60 hover:text-red-400 hover:bg-red-500/5"
          >
            <LogOut size={14} />
            <span className="text-xs">Sign Out</span>
          </button>
        </div>
      )}

      {/* Connection indicator */}
      {!collapsed && (
        <div className="px-4 py-3 border-t border-white/[0.04]">
          <div className="flex items-center gap-2">
            {protonStatus === "connected" ? (
              <>
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
                </span>
                <span className="text-[10px] text-emerald-400/70 font-mono">Connected</span>
              </>
            ) : protonStatus === "disconnected" ? (
              <>
                <WifiOff size={10} className="text-red-400" />
                <span className="text-[10px] text-red-400/70 font-mono">Disconnected</span>
              </>
            ) : (
              <>
                <Wifi size={10} className="text-gray-500 animate-pulse" />
                <span className="text-[10px] text-gray-500 font-mono">Checking…</span>
              </>
            )}
          </div>
        </div>
      )}
    </aside>
  );
}
