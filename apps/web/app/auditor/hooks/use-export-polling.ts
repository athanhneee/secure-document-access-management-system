'use client';

import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from 'react';
import { apiClient } from '@/lib/api-client';
import {
  isRealtimeStreamConnected,
  subscribeRealtimeConnectionStatus,
  subscribeRealtimeEvent,
} from '@/lib/realtime-events';
import {
  findStalledPendingExportJobs,
  formatStalledPendingWarning,
  MAX_PENDING_POLL_WINDOW_MS,
  mergeExportJobHistory,
  normalizeExportJob,
  PENDING_EXPORT_WARNING_THRESHOLD_MS,
} from '../helpers';
import type { ExportFormat, ExportJobItem } from '../types';

export {
  findStalledPendingExportJobs,
  formatStalledPendingWarning,
  MAX_PENDING_POLL_WINDOW_MS,
  PENDING_EXPORT_WARNING_THRESHOLD_MS,
};

export function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  return err instanceof DOMException && err.name === 'AbortError';
}

const DISCONNECTED_POLL_INTERVAL_MS = 15_000;
const CONNECTED_SAFETY_POLL_INTERVAL_MS = 30_000;

const TERMINAL_EXPORT_STATUSES = new Set<string>(['COMPLETED', 'FAILED', 'EXPIRED']);
const NON_TERMINAL_EXPORT_STATUSES = new Set<string>(['PENDING', 'PROCESSING']);

function isTerminalExportRegression(
  currentStatus: string | undefined,
  incomingStatus: string | undefined,
): boolean {
  if (!currentStatus || !incomingStatus) return false;
  return (
    TERMINAL_EXPORT_STATUSES.has(currentStatus) && NON_TERMINAL_EXPORT_STATUSES.has(incomingStatus)
  );
}

/**
 * Thuật toán: Đồng Bộ Tiến Độ Xuất Báo Cáo Thời Gian Thực Qua SSE, Cảnh Báo Timeout `PENDING` 60s & Giới Hạn Polling (`useExportJobsPolling`, BUG-07)
 * Mục đích:
 *   - Cập nhật tức thì qua kênh SSE `EXPORT_JOB_UPDATED` (`PENDING` → `PROCESSING` → `COMPLETED` / `FAILED`).
 *   - Gom đối soát dự phòng về đúng 1 lời gọi `GET /reports/export` (triệt tiêu N+1), tự đối soát khi SSE kết nối lại.
 *   - Cảnh báo rõ ràng sau 60 giây nếu tác vụ vẫn kẹt `PENDING` (Worker tắt) và ngừng polling nền sau cửa sổ tối đa để trình duyệt không xoay vô tận.
 */
export function useExportJobsPolling(
  exportJobs: ExportJobItem[],
  setExportJobs: Dispatch<SetStateAction<ExportJobItem[]>>,
  enabled = true,
): { stalledPendingCount: number; stalledPendingWarning: string | null } {
  const [isSseConnected, setIsSseConnected] = useState(() => isRealtimeStreamConnected());
  const [stalledPendingCount, setStalledPendingCount] = useState(0);
  const [allPendingPollExpired, setAllPendingPollExpired] = useState(false);
  const prevSseRef = useRef(isSseConnected);

  useEffect(() => {
    if (!enabled) return;
    const unsubStatus = subscribeRealtimeConnectionStatus(setIsSseConnected);
    const unsubEvent = subscribeRealtimeEvent<Partial<ExportJobItem> & { id?: string }>(
      'EXPORT_JOB_UPDATED',
      (event) => {
        const fresh = event.payload;
        if (!fresh?.id) return;
        const jobId = String(fresh.id);
        setExportJobs((prev) => {
          const exists = prev.some((job) => job.id === jobId);
          if (!exists) {
            const fallbackFormat = (fresh.format as ExportFormat | undefined) ?? 'CSV';
            return [normalizeExportJob({ ...fresh, id: jobId }, fallbackFormat), ...prev];
          }
          return prev.map((job) => {
            if (job.id !== jobId) return job;
            if (isTerminalExportRegression(job.status, fresh.status)) {
              return job;
            }
            return normalizeExportJob({ ...job, ...fresh, id: jobId }, job.format);
          });
        });
      },
    );

    return () => {
      unsubStatus();
      unsubEvent();
    };
  }, [enabled, setExportJobs]);

  const activeJobs = exportJobs.filter(
    (job) => !job.isExpired && (job.status === 'PENDING' || job.status === 'PROCESSING'),
  );
  const activeJobIdsKey = activeJobs
    .map((job) => `${job.id}:${job.status}:${job.createdAt}`)
    .join(',');

  useEffect(() => {
    if (!enabled || activeJobs.length === 0) {
      // oxlint-disable-next-line react/set-state-in-effect
      setStalledPendingCount(0);
      setAllPendingPollExpired(false);
      return;
    }

    const evaluateStalled = () => {
      const nowMs = Date.now();
      const stalled = findStalledPendingExportJobs(activeJobs, nowMs);
      setStalledPendingCount(stalled.length);
      const hasFreshOrProcessing = activeJobs.some((job) => {
        if (job.status === 'PROCESSING') return true;
        const createdMs = Date.parse(job.createdAt);
        return !Number.isFinite(createdMs) || nowMs - createdMs < MAX_PENDING_POLL_WINDOW_MS;
      });
      setAllPendingPollExpired(!hasFreshOrProcessing);
    };

    evaluateStalled();

    const nowMs = Date.now();
    let nextWakeupMs = Number.POSITIVE_INFINITY;
    for (const job of activeJobs) {
      if (job.status !== 'PENDING') continue;
      const createdMs = Date.parse(job.createdAt);
      if (!Number.isFinite(createdMs)) continue;
      const untilWarn = createdMs + PENDING_EXPORT_WARNING_THRESHOLD_MS - nowMs;
      const untilStop = createdMs + MAX_PENDING_POLL_WINDOW_MS - nowMs;
      if (untilWarn > 0) nextWakeupMs = Math.min(nextWakeupMs, untilWarn);
      else if (untilStop > 0) nextWakeupMs = Math.min(nextWakeupMs, untilStop);
    }

    if (!Number.isFinite(nextWakeupMs)) return;
    const timer = setTimeout(evaluateStalled, Math.max(100, nextWakeupMs + 50));
    return () => clearTimeout(timer);
    // activeJobIdsKey captures id/status/createdAt changes of activeJobs cleanly
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [activeJobIdsKey, enabled]);

  useEffect(() => {
    const sseTransitioned = prevSseRef.current !== isSseConnected;
    prevSseRef.current = isSseConnected;

    if (!enabled || !activeJobIdsKey || allPendingPollExpired) return;

    let ignore = false;
    const controller = new AbortController();

    const syncExportQueue = async () => {
      try {
        const res = await apiClient<
          { data?: Array<Partial<ExportJobItem> & { id: string }> } | ExportJobItem[]
        >('/reports/export', { signal: controller.signal });
        if (ignore) return;
        const rawList = Array.isArray(res) ? res : Array.isArray(res?.data) ? res.data : [];
        const normalized = rawList
          .filter((item): item is Partial<ExportJobItem> & { id: string } => Boolean(item?.id))
          .map((item) => normalizeExportJob(item, (item.format as ExportFormat) || 'CSV'));
        setExportJobs((prev) => mergeExportJobHistory(normalized, prev));
      } catch (err) {
        if (ignore || isAbortError(err, controller.signal)) return;
      }
    };

    if (sseTransitioned || !isSseConnected) {
      void syncExportQueue();
    }

    const pollIntervalMs = isSseConnected
      ? CONNECTED_SAFETY_POLL_INTERVAL_MS
      : DISCONNECTED_POLL_INTERVAL_MS;
    const timer = setInterval(() => {
      void syncExportQueue();
    }, pollIntervalMs);

    return () => {
      ignore = true;
      clearInterval(timer);
      controller.abort();
    };
  }, [activeJobIdsKey, allPendingPollExpired, enabled, isSseConnected, setExportJobs]);

  return {
    stalledPendingCount,
    stalledPendingWarning: formatStalledPendingWarning(stalledPendingCount),
  };
}
