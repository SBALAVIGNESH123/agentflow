"use client";

interface PageHeaderProps {
  title: string;
  subtitle?: string;
  traceCount: number;
  connected?: boolean;
  children?: React.ReactNode;
}

export default function PageHeader({
  title,
  subtitle,
  traceCount,
  connected = true,
  children,
}: PageHeaderProps) {
  return (
    <header className="flex items-center justify-between pb-4 border-b border-white/5 mb-6">
      <div>
        <h1 className="text-xl lg:text-2xl font-bold tracking-tight text-white">
          {title}
        </h1>
        {subtitle && (
          <p className="text-gray-500 mt-1 text-xs font-mono">{subtitle}</p>
        )}
      </div>
      <div className="flex gap-3 items-center">
        {children}
        <div className="glass-panel px-3 py-1.5 flex items-center gap-2 text-xs">
          <span className="text-gray-400">Traces:</span>
          <span className="text-white font-mono font-bold tabular-nums">
            {traceCount.toLocaleString()}
          </span>
        </div>
        <div className="glass-panel px-3 py-1.5 flex items-center gap-2">
          <span className="relative flex h-2.5 w-2.5">
            <span className={`animate-ping absolute inline-flex h-full w-full rounded-full ${connected ? 'bg-emerald-400' : 'bg-red-400'} opacity-75`} />
            <span className={`relative inline-flex rounded-full h-2.5 w-2.5 ${connected ? 'bg-emerald-500' : 'bg-red-500'}`} />
          </span>
          <span className={`text-xs font-medium ${connected ? 'text-emerald-400' : 'text-red-400'}`}>
            {connected ? 'Live' : 'Offline'}
          </span>
        </div>
      </div>
    </header>
  );
}
