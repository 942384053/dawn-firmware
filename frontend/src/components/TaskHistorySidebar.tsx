import React from 'react';
import {
  Clock,
  Cpu,
  History,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import type { TaskSummary } from '../types/api';
import {
  formatBytes,
  formatDuration,
  getDecryptionStatusMeta,
  getStatusMeta,
} from '../utils/format';

interface TaskHistorySidebarProps {
  tasks: TaskSummary[];
  selectedTaskId: string | null;
  searchQuery: string;
  statusFilter: string;
  loading: boolean;
  onSearchChange: (q: string) => void;
  onStatusFilterChange: (status: string) => void;
  onSelectTask: (taskId: string) => void;
  onNewUpload: () => void;
  onRefresh: () => void;
  onDeleteTask: (taskId: string) => void;
}

const STATUS_FILTERS: Array<{ id: string; label: string }> = [
  { id: 'all', label: '全部' },
  { id: 'running', label: '进行中' },
  { id: 'completed', label: '已完成' },
  { id: 'failed', label: '失败' },
];

export const TaskHistorySidebar: React.FC<TaskHistorySidebarProps> = ({
  tasks,
  selectedTaskId,
  searchQuery,
  statusFilter,
  loading,
  onSearchChange,
  onStatusFilterChange,
  onSelectTask,
  onNewUpload,
  onRefresh,
  onDeleteTask,
}) => {
  return (
    <aside className="flex h-full flex-col border-r border-slate-800/90 bg-[#080d18]">
      {/* Header */}
      <div className="border-b border-slate-800/80 p-3.5">
        <div className="mb-2.5 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-sky-400" />
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              任务历史 ({tasks.length})
            </span>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={onRefresh}
              title="刷新任务列表"
              className="rounded-md p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            </button>
            <button
              type="button"
              onClick={onNewUpload}
              className="inline-flex items-center gap-1 rounded-md bg-sky-500/15 px-2.5 py-1 text-[11px] font-semibold text-sky-300 ring-1 ring-sky-500/35 transition hover:bg-sky-500/25"
            >
              <Plus className="h-3.5 w-3.5" />
              上传固件
            </button>
          </div>
        </div>

        {/* Search */}
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="按文件名 / 厂商 / SHA256 搜索..."
            className="w-full rounded-lg border border-slate-800 bg-slate-950/80 py-1.5 pl-8 pr-2.5 text-xs text-slate-200 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
          />
        </div>

        {/* Status Pills */}
        <div className="mt-2 flex items-center gap-1">
          {STATUS_FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => onStatusFilterChange(f.id)}
              className={`flex-1 rounded-md py-1 text-[11px] font-medium transition ${
                statusFilter === f.id
                  ? 'bg-slate-800 text-sky-300 ring-1 ring-sky-500/30'
                  : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Task List */}
      <div className="flex-1 space-y-1.5 overflow-y-auto p-2.5">
        {tasks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800/90 px-4 py-10 text-center text-xs text-slate-500">
            暂无历史分析任务
            <div className="mt-2">
              <button
                type="button"
                onClick={onNewUpload}
                className="text-sky-400 hover:underline"
              >
                立即上传固件 →
              </button>
            </div>
          </div>
        ) : (
          tasks.map((task) => {
            const isSelected = task.id === selectedTaskId;
            const sm = getStatusMeta(task.status);
            const dm = getDecryptionStatusMeta(task.decryption_status);
            const isRunning = task.status === 'running' || task.status === 'queued';

            return (
              <div
                key={task.id}
                onClick={() => onSelectTask(task.id)}
                className={`group relative cursor-pointer rounded-xl border p-3 transition ${
                  isSelected
                    ? 'border-sky-500/50 bg-sky-500/10 shadow-sm'
                    : 'border-slate-800/80 bg-slate-900/50 hover:border-slate-700 hover:bg-slate-900/90'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className={`h-2 w-2 shrink-0 rounded-full ${sm.dotClass}`} />
                    <span
                      className="truncate font-mono text-xs font-semibold text-slate-100"
                      title={task.filename}
                    >
                      {task.filename}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDeleteTask(task.id);
                    }}
                    title="删除任务"
                    className="shrink-0 rounded p-1 text-slate-500 opacity-0 transition hover:bg-rose-500/15 hover:text-rose-400 group-hover:opacity-100"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>

                {/* Vendor / Format */}
                <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px]">
                  <span className="rounded bg-slate-800/90 px-1.5 py-0.5 text-slate-300">
                    {task.detected_vendor || 'Unknown'}
                  </span>
                  <span className={`rounded border px-1.5 py-0.5 ${dm.className}`}>
                    {dm.shortLabel}
                  </span>
                </div>

                {/* Meta footer */}
                <div className="mt-2 flex items-center justify-between text-[10px] text-slate-400">
                  <span className="font-mono">{formatBytes(task.size)}</span>
                  <div className="flex items-center gap-2.5">
                    {task.elf_count > 0 && (
                      <span className="inline-flex items-center gap-0.5 text-violet-300">
                        <Cpu className="h-3 w-3" />
                        {task.elf_count}
                      </span>
                    )}
                    <span className="inline-flex items-center gap-0.5 font-mono">
                      <Clock className="h-3 w-3 text-slate-500" />
                      {task.duration_ms != null ? formatDuration(task.duration_ms) : `${task.progress}%`}
                    </span>
                  </div>
                </div>

                {/* Progress bar if running */}
                {isRunning && (
                  <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-sky-400 transition-all duration-300"
                      style={{ width: `${Math.max(8, task.progress || 0)}%` }}
                    />
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
};
