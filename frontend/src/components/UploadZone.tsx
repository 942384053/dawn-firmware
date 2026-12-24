import React, { useRef, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  FileUp,
  KeyRound,
  Layers,
  Loader2,
  Play,
  Settings2,
  Shield,
  Sliders,
  Trash2,
  UploadCloud,
  XCircle,
} from 'lucide-react';
import { uploadFirmwareFiles } from '../api/client';
import type { TaskSummary, UploadOptions } from '../types/api';
import {
  formatBytes,
  getDecryptionStatusMeta,
  getStatusMeta,
  PIPELINE_STAGES,
  VENDOR_HINTS,
} from '../utils/format';

interface UploadZoneProps {
  maxUploadMb?: number;
  recentBatchTasks: TaskSummary[];
  onUploaded: (tasks: TaskSummary[]) => void;
  onSelectTask: (taskId: string) => void;
}

export const UploadZone: React.FC<UploadZoneProps> = ({
  maxUploadMb = 512,
  recentBatchTasks,
  onUploaded,
  onSelectTask,
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [queuedFiles, setQueuedFiles] = useState<File[]>([]);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [options, setOptions] = useState<UploadOptions>({
    vendor_hint: 'auto',
    password: '',
    enable_pre_decrypt: true,
    enable_decrypt: true,
    enable_extract: true,
    max_depth: 3,
  });

  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState({ loaded: 0, total: 0, percent: 0 });
  const [error, setError] = useState<string | null>(null);

  const addFiles = (incoming: FileList | File[]) => {
    const arr = Array.from(incoming);
    if (!arr.length) return;
    setError(null);
    setQueuedFiles((prev) => {
      const map = new Map<string, File>();
      for (const f of prev) map.set(`${f.name}_${f.size}_${f.lastModified}`, f);
      for (const f of arr) map.set(`${f.name}_${f.size}_${f.lastModified}`, f);
      return Array.from(map.values());
    });
  };

  const removeFile = (index: number) => {
    setQueuedFiles((prev) => prev.filter((_, idx) => idx !== index));
  };

  const totalQueueSize = queuedFiles.reduce((acc, f) => acc + f.size, 0);

  const handleStartUpload = async () => {
    if (!queuedFiles.length || uploading) return;
    setUploading(true);
    setError(null);
    setUploadProgress({ loaded: 0, total: totalQueueSize, percent: 0 });
    try {
      const res = await uploadFirmwareFiles(queuedFiles, options, (loaded, total, percent) => {
        setUploadProgress({ loaded, total, percent });
      });
      const created = res.tasks?.length ? res.tasks : res.task ? [res.task] : [];
      setQueuedFiles([]);
      onUploaded(created);
    } catch (e) {
      setError(e instanceof Error ? e.message : '固件上传失败');
    } finally {
      setUploading(false);
    }
  };

  const getStageLabel = (stage: string) => {
    if (stage === 'queued') return '排队等待';
    if (stage === 'completed') return '分析完成';
    if (stage === 'failed') return '分析失败';
    if (stage === 'cancelled') return '已取消';
    return PIPELINE_STAGES.find((s) => s.id === stage)?.label || stage;
  };

  return (
    <div className="space-y-5">
      {/* Hero Banner */}
      <div className="glass-panel relative overflow-hidden rounded-2xl p-5 sm:p-6">
        <div className="pointer-events-none absolute -right-12 -top-12 h-48 w-48 rounded-full bg-sky-500/10 blur-3xl" />
        <div className="relative flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-medium text-sky-300">
              <Shield className="h-3 w-3" />
              全链路自动化固件分析 · 伪加密修复 · 厂商解密 · 递归解包
            </div>
            <h1 className="mt-2.5 text-xl font-bold tracking-tight text-white sm:text-2xl">
              上传固件镜像开始深度解包与解密
            </h1>
            <p className="mt-1 text-xs leading-relaxed text-slate-400 sm:text-sm">
              支持单文件与批量拖拽上传（单文件上限 {maxUploadMb} MB，分析结果持久化保存）。自动执行 Shannon
              熵值检测、魔数识别、NAND/XOR/DH 伪加密修复、15+ 厂商专有解密及多引擎递归提取。
            </p>
          </div>
          <div className="hidden flex-wrap gap-1.5 text-[11px] text-slate-400 sm:flex">
            {['D-Link SHRS', 'Hikvision DAV', 'Dahua', 'Buffalo', 'DrayTek', 'Xiaomi UBI', 'QNAP PC1', 'TP-Link'].map(
              (tag) => (
                <span
                  key={tag}
                  className="rounded-md border border-slate-800 bg-slate-900/80 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                >
                  {tag}
                </span>
              )
            )}
          </div>
        </div>

        {/* Drag & Drop Zone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            if (e.dataTransfer.files?.length) addFiles(e.dataTransfer.files);
          }}
          onClick={() => inputRef.current?.click()}
          className={`mt-5 flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
            dragging
              ? 'border-sky-400 bg-sky-500/10 shadow-glow'
              : 'border-slate-700/80 bg-slate-950/50 hover:border-sky-500/50 hover:bg-slate-900/60'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.length) addFiles(e.target.files);
              e.target.value = '';
            }}
          />
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30">
            <UploadCloud className="h-6 w-6" />
          </div>
          <p className="text-sm font-semibold text-slate-100">
            拖拽一个或多个固件文件至此，或{' '}
            <span className="text-sky-400 underline decoration-sky-400/50 underline-offset-4">
              点击选择文件
            </span>
          </p>
          <p className="mt-1.5 text-xs text-slate-400">
            支持 .bin / .img / .dav / .chk / .trx / .fwpkg / .pat / .upk / .7z / .zip / .tar / .ubi 等任意二进制镜像
          </p>
        </div>

        {/* Options Bar */}
        <div className="mt-4 rounded-xl border border-slate-800/90 bg-slate-900/60 p-3.5">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
            <div className="md:col-span-5">
              <label className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-400">
                <Sliders className="h-3.5 w-3.5 text-sky-400" />
                厂商 / 格式覆盖（默认自动识别）
              </label>
              <select
                value={options.vendor_hint}
                onChange={(e) => setOptions((o) => ({ ...o, vendor_hint: e.target.value }))}
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500/60 focus:outline-none"
              >
                {VENDOR_HINTS.map((v) => (
                  <option key={v.value} value={v.value}>
                    {v.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-5">
              <label className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-400">
                <KeyRound className="h-3.5 w-3.5 text-amber-400" />
                可选解密口令 / 密钥 / 型号提示
              </label>
              <input
                type="text"
                value={options.password}
                onChange={(e) => setOptions((o) => ({ ...o, password: e.target.value }))}
                placeholder="留空自动使用内置密钥字典与特征识别"
                className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
              />
            </div>

            <div className="flex items-end md:col-span-2">
              <button
                type="button"
                onClick={() => setShowAdvanced((v) => !v)}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-300 hover:border-slate-600 hover:text-white"
              >
                <Settings2 className="h-3.5 w-3.5" />
                高级选项
              </button>
            </div>
          </div>

          {showAdvanced && (
            <div className="mt-3 flex flex-wrap items-center justify-between gap-4 border-t border-slate-800/80 pt-3 text-xs text-slate-300">
              <div className="flex flex-wrap items-center gap-5">
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={options.enable_pre_decrypt}
                    onChange={(e) =>
                      setOptions((o) => ({ ...o, enable_pre_decrypt: e.target.checked }))
                    }
                    className="rounded border-slate-700 bg-slate-950 text-sky-500"
                  />
                  启用伪加密自动修复 (NAND / XOR / DH→PK)
                </label>
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={options.enable_decrypt}
                    onChange={(e) =>
                      setOptions((o) => ({ ...o, enable_decrypt: e.target.checked }))
                    }
                    className="rounded border-slate-700 bg-slate-950 text-sky-500"
                  />
                  启用厂商专有解密插件
                </label>
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    checked={options.enable_extract}
                    onChange={(e) =>
                      setOptions((o) => ({ ...o, enable_extract: e.target.checked }))
                    }
                    className="rounded border-slate-700 bg-slate-950 text-sky-500"
                  />
                  启用递归文件系统解包
                </label>
              </div>

              <div className="flex items-center gap-2">
                <Layers className="h-3.5 w-3.5 text-slate-400" />
                <span className="text-slate-400">最大递归深度:</span>
                <select
                  value={options.max_depth}
                  onChange={(e) => setOptions((o) => ({ ...o, max_depth: Number(e.target.value) }))}
                  className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-100"
                >
                  {[1, 2, 3, 4].map((d) => (
                    <option key={d} value={d}>
                      {d} 层
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}
        </div>

        {/* Queued Files List + Upload Action */}
        {queuedFiles.length > 0 && (
          <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/75 p-3.5">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-200">
                待上传队列 ({queuedFiles.length} 个文件 · 共 {formatBytes(totalQueueSize)})
              </div>
              <button
                type="button"
                disabled={uploading}
                onClick={() => setQueuedFiles([])}
                className="text-[11px] text-slate-400 hover:text-rose-400 disabled:opacity-50"
              >
                清空队列
              </button>
            </div>

            <div className="max-h-44 space-y-1.5 overflow-y-auto pr-1">
              {queuedFiles.map((file, idx) => (
                <div
                  key={`${file.name}-${file.size}-${idx}`}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800/80 bg-slate-900/70 px-3 py-2 text-xs"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <FileUp className="h-4 w-4 shrink-0 text-sky-400" />
                    <span className="truncate font-mono text-slate-200">{file.name}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-3">
                    <span className="font-mono text-[11px] text-slate-400">
                      {formatBytes(file.size)}
                    </span>
                    <button
                      type="button"
                      disabled={uploading}
                      onClick={() => removeFile(idx)}
                      className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-rose-400 disabled:opacity-40"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>

            {/* Real-time Upload Progress Bar */}
            {uploading && (
              <div className="mt-3 space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="flex items-center gap-1.5 text-sky-300">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    正在上传至分析引擎...
                  </span>
                  <span className="font-mono text-sky-300">
                    {formatBytes(uploadProgress.loaded)} / {formatBytes(uploadProgress.total)} (
                    {uploadProgress.percent}%)
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-sky-500 to-cyan-400 transition-all duration-150"
                    style={{ width: `${uploadProgress.percent}%` }}
                  />
                </div>
              </div>
            )}

            <div className="mt-3.5 flex items-center justify-end gap-3">
              <button
                type="button"
                disabled={uploading}
                onClick={handleStartUpload}
                className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-5 py-2 text-xs font-semibold text-slate-950 shadow-glow transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {uploading ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4 fill-current" />
                )}
                {uploading
                  ? `上传中 ${uploadProgress.percent}%`
                  : `开始分析 (${queuedFiles.length} 个固件)`}
              </button>
            </div>
          </div>
        )}

        {error && (
          <div className="mt-3 flex items-center gap-2 rounded-lg border border-rose-500/35 bg-rose-950/30 px-3.5 py-2.5 text-xs text-rose-300">
            <XCircle className="h-4 w-4 shrink-0" />
            {error}
          </div>
        )}
      </div>

      {/* Live Batch Analysis Queue */}
      {recentBatchTasks.length > 0 && (
        <div className="glass-panel rounded-2xl p-4 sm:p-5">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                批量分析实时队列 ({recentBatchTasks.length})
              </h2>
              <p className="text-[11px] text-slate-400">
                实时跟踪各任务的后台阶段进度（哈希 → 熵值/魔数 → 伪加密修复 → 厂商解密 → 递归解包 → 索引）
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {recentBatchTasks.map((task) => {
              const sm = getStatusMeta(task.status);
              const dm = getDecryptionStatusMeta(task.decryption_status);
              const isActive = task.status === 'queued' || task.status === 'running';
              return (
                <div
                  key={task.id}
                  onClick={() => onSelectTask(task.id)}
                  className="group cursor-pointer rounded-xl border border-slate-800/90 bg-slate-900/70 p-3.5 transition hover:border-sky-500/50 hover:bg-slate-900"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        {isActive ? (
                          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-sky-400" />
                        ) : task.status === 'completed' ? (
                          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                        ) : (
                          <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
                        )}
                        <span className="truncate font-mono text-xs font-semibold text-slate-100">
                          {task.filename}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                        <span>{formatBytes(task.size)}</span>
                        <span>·</span>
                        <span>{task.detected_vendor || '识别中'}</span>
                        {task.elf_count > 0 && (
                          <>
                            <span>·</span>
                            <span className="text-violet-300">{task.elf_count} ELF</span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className={`rounded-full border px-2 py-0.5 text-[10px] ${sm.className}`}>
                        {sm.label}
                      </span>
                      <ArrowRight className="h-4 w-4 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-sky-400" />
                    </div>
                  </div>

                  {/* Stage progress bar */}
                  <div className="mt-3">
                    <div className="mb-1 flex items-center justify-between text-[11px]">
                      <span className="text-sky-300">当前阶段: {getStageLabel(task.stage)}</span>
                      <div className="flex items-center gap-2">
                        {task.status === 'completed' && (
                          <span className={`rounded border px-1.5 py-0 text-[10px] ${dm.className}`}>
                            {dm.shortLabel}
                          </span>
                        )}
                        <span className="font-mono text-slate-400">{task.progress ?? 0}%</span>
                      </div>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${
                          task.status === 'failed'
                            ? 'bg-rose-500'
                            : task.status === 'completed'
                              ? 'bg-emerald-500'
                              : 'bg-sky-500'
                        }`}
                        style={{ width: `${Math.max(4, task.progress || 0)}%` }}
                      />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
