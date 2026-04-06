"use client";

import { SessionProvider } from "next-auth/react";
import Sidebar from "@/components/sidebar";
import ErrorBoundary from "@/components/error-boundary";
import { SidebarProvider, useSidebar } from "@/lib/sidebar-context";

function DashboardContent({ children }: { children: React.ReactNode }) {
  const { collapsed } = useSidebar();

  return (
    <div className="flex min-h-screen">
      <Sidebar />
      <main
        className="flex-1 transition-all duration-300"
        style={{ marginLeft: collapsed ? 64 : 240 }}
      >
        <div className="p-6 lg:p-8 max-w-[1600px] mx-auto">
          <ErrorBoundary fallbackTitle="Dashboard Error">
            {children}
          </ErrorBoundary>
        </div>
      </main>
    </div>
  );
}

export default function DashboardLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <SessionProvider>
      <SidebarProvider>
        <DashboardContent>{children}</DashboardContent>
      </SidebarProvider>
    </SessionProvider>
  );
}
