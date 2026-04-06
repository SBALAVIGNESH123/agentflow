import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import ToastContainer from "@/components/toast";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "AgentFlow — AI Agent Observability & Security",
  description:
    "Real-time AI agent monitoring, security scoring, and threat detection powered by Timeplus Proton streaming SQL engine.",
  keywords: [
    "AI agent observability",
    "LLM monitoring",
    "agent security",
    "Timeplus Proton",
    "OpenTelemetry",
    "streaming SQL",
  ],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${geistSans.variable} ${geistMono.variable} h-full antialiased dark`}
    >
      <body className="min-h-full flex flex-col bg-black text-gray-100">
        {children}
        <ToastContainer />
      </body>
    </html>
  );
}
