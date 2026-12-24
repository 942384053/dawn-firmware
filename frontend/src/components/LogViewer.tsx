import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy, Download, Search, Terminal } from 'lucide-react';
import type { LogEntry } from '../types/api';
import { copyToClipboard } from '../utils/format';

interface LogViewerProps {
  logs: LogEntry[];
  taskId: string;
  isLive?: boolean;
}

const LEVELS = ['ALL', 'INFO', 'WARN', 'ERROR', 'DEBUG'] as const;

function levelClass(level: string): string {
  const up = level.toUpperCase();
  if (up === 'ERROR') return 'text-rose-400 bg-rose-500/15 border-rose-500/30';
  if (up === 'WARN' || up === 'WARNING') return 'text-amber-300 bg-amber-500/15 border-amber-500/30';
  if (up === 'DEBUG') return 'text-slate-400 bg-slate-700/30 border-slate-700/50';
  return 'text-sky-300 bg-sky-500/15 border-sky-500/30';
}

export const LogViewer: React.FC<LogViewerProps> = ({ logs, taskId, isLive }) => {
  const [levelFilter, setLevelFilter] = useState<string>('ALL');
  const [search, setSearch] = useState('');
  const [autoScroll, setAutoScroll] = useState(true);
  const [copied, setCopied] = useState(false);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((entry) => {
      const lv = entry.level.toUpperCase();
      if (levelFilter !== 'ALL') {
        if (levelFilter === 'WARN' && lv !== 'WARN' && lv !== 'WARNING') return false;
        if (levelFilter !== 'WARN' && lv !== levelFilter) return false;
      }
      if (q) {
        return (
          entry.message.toLowerCase().includes(q) ||
          entry.stage.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [logs, levelFilter, search]);

  useEffect(() => {
    if (autoScroll && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [filtered.length, autoScroll]);

  const formatLogText = () =>
    filtered
      .map(
        (l) =>
          `[${l.timestamp}] [${l.level.toUpperCase().padEnd(5)}] [${l.stage}] ${l.message}`
      )
      .join('\n');

  const handleCopy = async () => {
    const ok = await copyToClipboard(formatLogText());
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  const handleDownload = () => {
    const blob = new Blob([formatLogText()], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${taskId}_execution.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="glass-panel flex flex-col overflow-hidden rounded-xl">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-slate-800/90 bg-slate-900/75 px-4 py-3">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-emerald-400" />
          <span className="text-sm font-semibold text-slate-100">
            执行日志 ({filtered.length}/{logs.length})
          </span>
          {isLive && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
              LIVE SSE
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center rounded-lg border border-slate-800 bg-slate-950/70 p-0.5">
            {LEVELS.map((lv) => (
              <button
                key={lv}
                type="button"
                onClick={() => setLevelFilter(lv)}
                className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition ${
                  levelFilter === lv
                    ? 'bg-sky-500/20 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {lv}
              </button>
            ))}
          </div>

          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="过滤日志..."
              className="w-40 rounded-lg border border-slate-800 bg-slate-950/70 py-1 pl-8 pr-2.5 text-xs text-slate-200 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
            />
          </div>

          <label className="flex cursor-pointer items-center gap-1.5 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-sky-500"
            />
            自动滚动
          </label>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-800/70 px-2.5 py-1 text-xs text-slate-200 hover:border-slate-600 hover:bg-slate-800"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? '已复制' : '复制'}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-800/70 px-2.5 py-1 text-xs text-slate-200 hover:border-slate-600 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            下载
          </button>
        </div>
      </div>

      {/* Terminal Output */}
      <div
        ref={scrollRef}
        className="h-[460px] overflow-y-auto bg-[#050810] p-3 font-mono text-xs leading-6"
      >
        {filtered.length === 0 ? (
          <div className="flex h-full items-center justify-center text-slate-500">
            暂无匹配的日志记录
          </div>
        ) : (
          filtered.map((entry, idx) => {
            const ts = entry.timestamp?.includes('T')
              ? entry.timestamp.split('T')[1]?.replace('Z', '').slice(0, 12)
              : entry.timestamp;
            return (
              <div
                key={`${entry.seq}-${idx}`}
                className="flex items-start gap-2 rounded px-2 py-0.5 hover:bg-slate-900/70"
              >
                <span className="w-8 shrink-0 select-none text-right text-[10px] text-slate-600">
                  {entry.seq || idx + 1}
                </span>
                <span className="shrink-0 text-[11px] text-slate-500">{ts}</span>
                <span
                  className={`w-12 shrink-0 rounded border px-1 text-center text-[10px] font-semibold leading-4 ${levelClass(entry.level)}`}
                >
                  {entry.level.toUpperCase()}
                </span>
                <span className="shrink-0 text-[11px] text-cyan-400/80">[{entry.stage}]</span>
                <span
                  className={`break-all ${
                    entry.level.toUpperCase() === 'ERROR'
                      ? 'text-rose-300'
                      : entry.level.toUpperCase().startsWith('WARN')
                        ? 'text-amber-200'
                        : 'text-slate-200'
                  }`}
                >
                  {entry.message}
                </span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
