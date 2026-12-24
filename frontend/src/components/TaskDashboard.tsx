import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Cpu,
  Download,
  FileArchive,
  FileCode,
  Fingerprint,
  FolderTree,
  HardDrive,
  Hash,
  Loader2,
  Plus,
  ShieldCheck,
  StopCircle,
  Terminal,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import {
  cancelTask,
  fetchMcpReport,
  fetchTaskDetail,
  getDownloadAllUrl,
  getDownloadDecryptedUrl,
  getTaskEventsUrl,
} from '../api/client';
import type { LogEntry, PipelineStep, TaskDetail } from '../types/api';
import {
  copyToClipboard,
  formatBytes,
  formatDuration,
  formatTime,
  getDecryptionStatusMeta,
  getStatusMeta,
  PIPELINE_STAGES,
} from '../utils/format';
import { EntropyChart } from './EntropyChart';
import { FileTreeExplorer } from './FileTreeExplorer';
import { LogViewer } from './LogViewer';
import { PipelineAndSignatures } from './PipelineAndSignatures';

interface TaskDashboardProps {
  taskId: string;
  onTaskUpdated: () => void;
  onDeleteTask: (taskId: string) => void;
  onNewUpload: () => void;
}

type DashboardTab = 'overview' | 'pipeline' | 'files' | 'logs';

export const TaskDashboard: React.FC<TaskDashboardProps> = ({
  taskId,
  onTaskUpdated,
  onDeleteTask,
  onNewUpload,
}) => {
  const [task, setTask] = useState<TaskDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [liveMessage, setLiveMessage] = useState<string>('');
  const [copiedHash, setCopiedHash] = useState<'md5' | 'sha256' | null>(null);

  // MCP report modal
  const [mcpOpen, setMcpOpen] = useState(false);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpJson, setMcpJson] = useState<string>('');
  const [mcpCopied, setMcpCopied] = useState(false);

  const eventSourceRef = useRef<EventSource | null>(null);

  const loadTask = useCallback(
    async (silent = false) => {
      if (!silent) {
        setLoading(true);
        setError(null);
      }
      try {
        const detail = await fetchTaskDetail(taskId);
        setTask(detail);
      } catch (e) {
        if (!silent) {
          setError(e instanceof Error ? e.message : '加载任务详情失败');
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [taskId]
  );

  useEffect(() => {
    setActiveTab('overview');
    setLiveMessage('');
    loadTask(false);
  }, [taskId, loadTask]);

  // Subscribe to SSE while task is queued or running, with polling fallback
  useEffect(() => {
    if (!task) return;
    const isRunning = task.status === 'queued' || task.status === 'running';
    if (!isRunning) {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      return;
    }

    let closed = false;
    const es = new EventSource(getTaskEventsUrl(taskId));
    eventSourceRef.current = es;

    es.addEventListener('snapshot', (evt) => {
      try {
        const data = JSON.parse((evt as MessageEvent).data) as {
          status?: string;
          stage?: string;
          progress?: number;
          logs?: LogEntry[];
          pipeline?: PipelineStep[];
        };
        setTask((prev) =>
          prev
            ? {
                ...prev,
                status: (data.status as TaskDetail['status']) || prev.status,
                stage: data.stage || prev.stage,
                progress: data.progress ?? prev.progress,
                logs: data.logs?.length ? data.logs : prev.logs,
                pipeline: data.pipeline?.length ? data.pipeline : prev.pipeline,
              }
            : prev
        );
      } catch {
        // ignore parse errors
      }
    });

    es.addEventListener('progress', (evt) => {
      try {
        const data = JSON.parse((evt as MessageEvent).data) as {
          status?: string;
          stage?: string;
          progress?: number;
          message?: string;
        };
        if (data.message) setLiveMessage(data.message);
        setTask((prev) =>
          prev
            ? {
                ...prev,
                status: (data.status as TaskDetail['status']) || prev.status,
                stage: data.stage || prev.stage,
                progress: data.progress ?? prev.progress,
              }
            : prev
        );
      } catch {
        // ignore
      }
    });

    es.addEventListener('log', (evt) => {
      try {
        const entry = JSON.parse((evt as MessageEvent).data) as LogEntry;
        setTask((prev) => {
          if (!prev) return prev;
          const existing = prev.logs || [];
          if (existing.some((l) => l.seq === entry.seq && entry.seq > 0)) return prev;
          return { ...prev, logs: [...existing, entry] };
        });
      } catch {
        // ignore
      }
    });

    es.addEventListener('pipeline', (evt) => {
      try {
        const step = JSON.parse((evt as MessageEvent).data) as PipelineStep;
        setTask((prev) => {
          if (!prev) return prev;
          const existing = prev.pipeline || [];
          if (existing.some((s) => s.step_index === step.step_index)) return prev;
          return { ...prev, pipeline: [...existing, step] };
        });
      } catch {
        // ignore
      }
    });

    es.addEventListener('complete', () => {
      if (!closed) {
        es.close();
        loadTask(true);
        onTaskUpdated();
      }
    });

    // Polling fallback in case SSE misses an event or proxy buffers
    const pollTimer = setInterval(() => {
      if (!closed) {
        loadTask(true);
        onTaskUpdated();
      }
    }, 3000);

    return () => {
      closed = true;
      clearInterval(pollTimer);
      es.close();
      if (eventSourceRef.current === es) eventSourceRef.current = null;
    };
  }, [task?.status, taskId, loadTask, onTaskUpdated]);

  const handleCopyHash = async (type: 'md5' | 'sha256', val: string) => {
    if (!val) return;
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedHash(type);
      setTimeout(() => setCopiedHash(null), 1800);
    }
  };

  const handleCancel = async () => {
    try {
      await cancelTask(taskId);
      await loadTask(true);
      onTaskUpdated();
    } catch {
      // ignore
    }
  };

  const handleOpenMcpReport = async () => {
    setMcpOpen(true);
    setMcpLoading(true);
    try {
      const report = await fetchMcpReport(taskId);
      setMcpJson(JSON.stringify(report, null, 2));
    } catch (e) {
      setMcpJson(JSON.stringify({ error: e instanceof Error ? e.message : '加载失败' }, null, 2));
    } finally {
      setMcpLoading(false);
    }
  };

  if (loading && !task) {
    return (
      <div className="flex h-80 items-center justify-center gap-2.5 text-sm text-slate-400">
        <Loader2 className="h-5 w-5 animate-spin text-sky-400" />
        正在加载任务分析结果...
      </div>
    );
  }

  if (error || !task) {
    return (
      <div className="glass-panel rounded-xl p-8 text-center">
        <XCircle className="mx-auto mb-2 h-8 w-8 text-rose-400" />
        <p className="text-sm text-rose-300">{error || '任务不存在'}</p>
      </div>
    );
  }

  const isRunning = task.status === 'queued' || task.status === 'running';
  const sm = getStatusMeta(task.status);
  const dm = getDecryptionStatusMeta(task.decryption_status);

  const currentStageIdx = PIPELINE_STAGES.findIndex((s) => s.id === task.stage);

  return (
    <div className="space-y-4">
      {/* Header & Action Bar */}
      <div className="glass-panel rounded-2xl p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${sm.className}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${sm.dotClass}`} />
                {sm.label}
              </span>
              <span className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${dm.className}`}>
                {dm.label}
              </span>
              <span className="font-mono text-[11px] text-slate-500">{task.id}</span>
            </div>

            <h2 className="mt-2 break-all font-mono text-lg font-bold text-white sm:text-xl">
              {task.filename}
            </h2>
            {task.decryption_summary && (
              <p className="mt-1 text-xs text-slate-300">{task.decryption_summary}</p>
            )}
            {task.error_message && (
              <p className="mt-1.5 rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-1.5 text-xs text-rose-300">
                错误详情: {task.error_message}
              </p>
            )}
          </div>

          {/* Actions */}
          <div className="flex flex-wrap items-center gap-2">
            {isRunning && (
              <button
                type="button"
                onClick={handleCancel}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/25"
              >
                <StopCircle className="h-3.5 w-3.5" />
                取消分析
              </button>
            )}
            {task.has_decrypted_output && (
              <a
                href={getDownloadDecryptedUrl(task.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                下载解密镜像
              </a>
            )}
            {task.has_extracted_files && (
              <a
                href={getDownloadAllUrl(task.id)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
              >
                <Download className="h-3.5 w-3.5" />
                下载全部 (.zip)
              </a>
            )}
            <button
              type="button"
              onClick={handleOpenMcpReport}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500/50 hover:text-sky-300"
              title="查看面向 AI Agent / MCP 的结构化 JSON 分析报告"
            >
              <Bot className="h-3.5 w-3.5 text-sky-400" />
              MCP 报告
            </button>
            <button
              type="button"
              onClick={onNewUpload}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:border-slate-600 hover:text-white"
            >
              <Plus className="h-3.5 w-3.5" />
              新任务
            </button>
            <button
              type="button"
              onClick={() => onDeleteTask(task.id)}
              title="删除任务"
              className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* 6-Stage Pipeline Progress Stepper */}
        <div className="mt-4 border-t border-slate-800/80 pt-3.5">
          <div className="mb-2 flex items-center justify-between text-xs">
            <span className="text-slate-400">
              {isRunning
                ? liveMessage || `正在执行阶段: ${task.stage}...`
                : `分析流程已完成 · 总耗时 ${formatDuration(task.duration_ms)}`}
            </span>
            <span className="font-mono font-semibold text-sky-300">{task.progress}%</span>
          </div>

          <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
            {PIPELINE_STAGES.map((stage, idx) => {
              const isDone =
                task.status === 'completed' ||
                (currentStageIdx > idx && currentStageIdx !== -1);
              const isCurrent = isRunning && task.stage === stage.id;
              return (
                <div
                  key={stage.id}
                  className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] transition ${
                    isCurrent
                      ? 'border-sky-400/60 bg-sky-500/15 font-semibold text-sky-200'
                      : isDone
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                        : 'border-slate-800/80 bg-slate-900/60 text-slate-500'
                  }`}
                >
                  {isCurrent ? (
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-sky-400" />
                  ) : isDone ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  ) : (
                    <span className="flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border border-slate-700 text-[9px]">
                      {idx + 1}
                    </span>
                  )}
                  <span className="truncate">{stage.label}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* 4 Overview Cards */}
      <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-4">
        {/* Card 1: File & Time */}
        <div className="glass-panel rounded-xl p-4">
          <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
            <span className="flex items-center gap-1.5 font-medium">
              <HardDrive className="h-3.5 w-3.5 text-sky-400" />
              镜像基本信息
            </span>
            <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-400">
              <Clock className="h-3 w-3" />
              {formatDuration(task.duration_ms)}
            </span>
          </div>
          <div className="text-xl font-bold text-white">{formatBytes(task.size)}</div>
          <div className="mt-1 truncate text-[11px] text-slate-400" title={task.file_magic}>
            Magic: <span className="text-slate-300">{task.file_magic || '—'}</span>
          </div>
          <div className="mt-1 text-[10px] text-slate-500">
            创建于 {formatTime(task.created_at)}
          </div>
        </div>

        {/* Card 2: MD5 & SHA-256 */}
        <div className="glass-panel rounded-xl p-4">
          <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Hash className="h-3.5 w-3.5 text-cyan-400" />
            文件哈希校验 (一键复制)
          </div>
          <div className="space-y-2">
            <div>
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span>MD5</span>
                <button
                  type="button"
                  onClick={() => handleCopyHash('md5', task.md5)}
                  className="inline-flex items-center gap-0.5 text-sky-400 hover:text-sky-300"
                >
                  {copiedHash === 'md5' ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      已复制
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      复制
                    </>
                  )}
                </button>
              </div>
              <div className="truncate font-mono text-[11px] text-slate-200" title={task.md5}>
                {task.md5 || '计算中...'}
              </div>
            </div>
            <div>
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span>SHA-256</span>
                <button
                  type="button"
                  onClick={() => handleCopyHash('sha256', task.sha256)}
                  className="inline-flex items-center gap-0.5 text-sky-400 hover:text-sky-300"
                >
                  {copiedHash === 'sha256' ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      已复制
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      复制
                    </>
                  )}
                </button>
              </div>
              <div className="truncate font-mono text-[11px] text-slate-200" title={task.sha256}>
                {task.sha256 || '计算中...'}
              </div>
            </div>
          </div>
        </div>

        {/* Card 3: Vendor / Format / Arch */}
        <div className="glass-panel rounded-xl p-4">
          <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Cpu className="h-3.5 w-3.5 text-violet-400" />
            厂商 / 格式 / CPU 架构
          </div>
          <div className="truncate text-base font-bold text-white" title={task.detected_vendor}>
            {task.detected_vendor || 'Unknown'}
          </div>
          <div className="mt-0.5 truncate text-xs text-sky-300" title={task.detected_format}>
            {task.detected_format || '—'}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {task.detected_arch ? (
              <span className="rounded border border-violet-500/35 bg-violet-500/15 px-2 py-0.5 font-mono text-[11px] text-violet-200">
                {task.detected_arch}
              </span>
            ) : (
              <span className="text-[11px] text-slate-500">未检测到 ELF 架构</span>
            )}
            {task.architectures && task.architectures.length > 1 && (
              <span className="text-[10px] text-slate-400">
                +{task.architectures.length - 1} 种架构
              </span>
            )}
          </div>
        </div>

        {/* Card 4: Extraction & Decryption Stats */}
        <div className="glass-panel rounded-xl p-4">
          <div className="mb-2 flex items-center justify-between text-xs font-medium text-slate-400">
            <span className="flex items-center gap-1.5">
              <FileArchive className="h-3.5 w-3.5 text-emerald-400" />
              解包与解密统计
            </span>
            {task.decryptor_used && (
              <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                {task.decryptor_used}
              </span>
            )}
          </div>
          <div className="grid grid-cols-3 gap-2 pt-0.5">
            <div>
              <div className="text-lg font-bold text-white">
                {(task.extracted_files_count ?? 0).toLocaleString()}
              </div>
              <div className="text-[10px] text-slate-400">提取文件</div>
            </div>
            <div>
              <div className="text-lg font-bold text-violet-300">
                {(task.elf_count ?? 0).toLocaleString()}
              </div>
              <div className="text-[10px] text-slate-400">ELF 程序</div>
            </div>
            <div>
              <div className="text-lg font-bold text-sky-300">
                {(task.filesystem_count ?? 0).toLocaleString()}
              </div>
              <div className="text-[10px] text-slate-400">文件系统</div>
            </div>
          </div>
          {task.extracted_size != null && task.extracted_size > 0 && (
            <div className="mt-1.5 text-[10px] text-slate-500">
              解包总大小: {formatBytes(task.extracted_size)} · 目录 {task.extracted_dirs_count ?? 0}
            </div>
          )}
        </div>
      </div>

      {/* Sub-Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-800/90 pb-2">
        {[
          {
            id: 'overview' as DashboardTab,
            label: '熵值曲线与总览',
            icon: Activity,
            badge: null,
          },
          {
            id: 'pipeline' as DashboardTab,
            label: '魔数签名与解密流水线',
            icon: Fingerprint,
            badge: (task.signatures?.length ?? 0) + (task.pipeline?.length ?? 0),
          },
          {
            id: 'files' as DashboardTab,
            label: '交互式解包文件树',
            icon: FolderTree,
            badge: task.extracted_files_count ?? 0,
          },
          {
            id: 'logs' as DashboardTab,
            label: '执行日志',
            icon: Terminal,
            badge: task.logs?.length ?? 0,
          },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                active
                  ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                  : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {tab.label}
              {tab.badge != null && tab.badge > 0 && (
                <span
                  className={`rounded-full px-1.5 py-0 text-[10px] ${
                    active ? 'bg-sky-500/30 text-sky-100' : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {tab.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Active Tab Content */}
      {activeTab === 'overview' && (
        <div className="space-y-4">
          <EntropyChart entropy={task.entropy} fileSize={task.size} />
          <PipelineAndSignatures
            signatures={task.signatures || []}
            pipeline={task.pipeline || []}
            compact
          />
        </div>
      )}

      {activeTab === 'pipeline' && (
        <PipelineAndSignatures
          signatures={task.signatures || []}
          pipeline={task.pipeline || []}
        />
      )}

      {activeTab === 'files' && (
        <FileTreeExplorer
          taskId={task.id}
          architectures={task.architectures}
          hasExtractedFiles={task.has_extracted_files}
        />
      )}

      {activeTab === 'logs' && (
        <LogViewer logs={task.logs || []} taskId={task.id} isLive={isRunning} />
      )}

      {/* MCP Report Modal */}
      {mcpOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="glass-panel flex max-h-[85vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <FileCode className="h-4 w-4 text-sky-400" />
                <span className="text-sm font-semibold text-white">
                  Agent / MCP 结构化分析报告
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  GET /api/tasks/{task.id}/mcp-report
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={async () => {
                    const ok = await copyToClipboard(mcpJson);
                    if (ok) {
                      setMcpCopied(true);
                      setTimeout(() => setMcpCopied(false), 1800);
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
                >
                  {mcpCopied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {mcpCopied ? '已复制' : '复制 JSON'}
                </button>
                <button
                  type="button"
                  onClick={() => setMcpOpen(false)}
                  className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-auto bg-[#050810] p-4">
              {mcpLoading ? (
                <div className="flex h-40 items-center justify-center gap-2 text-xs text-slate-400">
                  <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
                  正在生成 MCP JSON 报告...
                </div>
              ) : (
                <pre className="whitespace-pre-wrap break-all font-mono text-xs leading-5 text-sky-100">
                  {mcpJson}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
