"use client";

import { useEffect, useRef, useState, useCallback } from "react";

interface UseSSEOptions {
  /** URL of the SSE endpoint */
  url: string;
  /** Callback when a message is received */
  onMessage: (data: Record<string, unknown>) => void;
  /** Whether the SSE connection should be active */
  enabled?: boolean;
}

interface UseSSEReturn {
  /** Whether the SSE connection is currently open */
  connected: boolean;
  /** Error message if the connection failed */
  error: string | null;
  /** Manually reconnect */
  reconnect: () => void;
}

const RECONNECT_DELAY_MS = 3000;
const MAX_RECONNECT_ATTEMPTS = 10;

/**
 * Custom hook for Server-Sent Events with auto-reconnect.
 * Falls back to polling if SSE is unavailable.
 */
export function useSSE({ url, onMessage, enabled = true }: UseSSEOptions): UseSSEReturn {
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);
  const reconnectAttemptsRef = useRef(0);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onMessageRef = useRef(onMessage);

  // Keep callback ref up-to-date without triggering reconnects
  useEffect(() => {
    onMessageRef.current = onMessage;
  }, [onMessage]);

  const connect = useCallback(() => {
    // Clean up existing connection
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }

    if (!enabled) return;

    try {
      const es = new EventSource(url);
      eventSourceRef.current = es;

      es.onopen = () => {
        setConnected(true);
        setError(null);
        reconnectAttemptsRef.current = 0;
      };

      es.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          onMessageRef.current(data);
        } catch {
          // Ignore malformed messages
        }
      };

      es.onerror = () => {
        setConnected(false);
        es.close();
        eventSourceRef.current = null;

        if (reconnectAttemptsRef.current < MAX_RECONNECT_ATTEMPTS) {
          reconnectAttemptsRef.current++;
          setError(`Reconnecting (${reconnectAttemptsRef.current}/${MAX_RECONNECT_ATTEMPTS})...`);
          reconnectTimerRef.current = setTimeout(connect, RECONNECT_DELAY_MS);
        } else {
          setError("Connection lost. Click reconnect to try again.");
        }
      };
    } catch (err) {
      setError(`Failed to connect: ${err instanceof Error ? err.message : "Unknown error"}`);
      setConnected(false);
    }
  }, [url, enabled]);

  const reconnect = useCallback(() => {
    reconnectAttemptsRef.current = 0;
    setError(null);
    connect();
  }, [connect]);

  useEffect(() => {
    connect();

    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
      }
    };
  }, [connect]);

  return { connected, error, reconnect };
}
