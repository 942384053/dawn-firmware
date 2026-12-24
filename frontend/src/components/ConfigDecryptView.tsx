import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileKey2,
  FileText,
  History,
  KeyRound,
  Loader2,
  Trash2,
  Unlock,
  UploadCloud,
  XCircle,
} from 'lucide-react';
import {
  decryptConfigFile,
  decryptConfigPayload,
  deleteConfigRecord,
  fetchConfigHistory,
} from '../api/client';
import type { ConfigDecryptResult } from '../types/api';
import {
  CONFIG_VENDOR_HINTS,
  copyToClipboard,
  formatBytes,
  formatDuration,
  formatTime,
} from '../utils/format';

export const ConfigDecryptView: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [inputMode, setInputMode] = useState<'file' | 'paste'>('file');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);

  const [pasteFilename, setPasteFilename] = useState('config.bin');
  const [pasteEncoding, setPasteEncoding] = useState<'text' | 'base64'>('text');
  const [pasteContent, setPasteContent] = useState('');

  const [vendorHint, setVendorHint] = useState('auto');
  const [password, setPassword] = useState('');
  const [modelHint, setModelHint] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [result, setResult] = useState<ConfigDecryptResult | null>(null);
  const [previewTab, setPreviewTab] = useState<'text' | 'hex'>('text');
  const [copied, setCopied] = useState(false);

  const [history, setHistory] = useState<ConfigDecryptResult[]>([]);

  const loadHistory = useCallback(async () => {
    try {
      const res = await fetchConfigHistory();
      setHistory(res.items || []);
    } catch {
      // ignore initial history load error if backend offline
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (inputMode === 'file' && !selectedFile) {
      setError('请先选择或拖拽一个配置文件');
      return;
    }
    if (inputMode === 'paste' && !pasteContent.trim()) {
      setError('请先粘贴配置文件文本或 Base64 内容');
      return;
    }

    setSubmitting(true);
    try {
      let res: ConfigDecryptResult;
      if (inputMode === 'file' && selectedFile) {
        res = await decryptConfigFile({
          file: selectedFile,
          vendor_hint: vendorHint,
          password: password || undefined,
          model_hint: modelHint || undefined,
        });
      } else {
        res = await decryptConfigPayload({
          filename: pasteFilename.trim() || 'pasted_config.bin',
          vendor_hint: vendorHint,
          password: password || undefined,
          model_hint: modelHint || undefined,
          ...(pasteEncoding === 'base64'
            ? { content_base64: pasteContent.trim() }
            : { content_text: pasteContent }),
        });
      }
      setResult(res);
      setPreviewTab(res.is_text === false ? 'hex' : 'text');
      loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : '配置解密请求失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteHistory = async (id: string) => {
    try {
      await deleteConfigRecord(id);
      setHistory((prev) => prev.filter((item) => item.id !== id));
      if (result?.id === id) setResult(null);
    } catch {
      // ignore
    }
  };

  const activeContent =
    previewTab === 'hex'
      ? result?.hex_preview || ''
      : result?.plaintext_preview || result?.hex_preview || '';

  return (
    <div className="mx-auto max-w-7xl space-y-5 p-4 sm:p-6">
      {/* Header */}
      <div className="glass-panel rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/30">
              <FileKey2 className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-white">路由器 / 设备配置文件在线解密</h1>
              <p className="text-xs text-slate-400">
                支持 TP-Link (conf.bin DES-ECB)、ZTE (config.bin Type 1-5)、Huawei (hw_ctree.xml)、Netgear、D-Link、ASUS、ZyXEL (rom-0)、Hikvision 及通用 zlib/Base64/XOR 配置解码
              </p>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left Input & History */}
        <div className="space-y-4 lg:col-span-5">
          <form onSubmit={handleSubmit} className="glass-panel space-y-4 rounded-2xl p-4 sm:p-5">
            {/* Mode Switch */}
            <div className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-800 bg-slate-950 p-1">
              <button
                type="button"
                onClick={() => setInputMode('file')}
                className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition ${
                  inputMode === 'file'
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/35'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <UploadCloud className="h-3.5 w-3.5" />
                上传配置文件
              </button>
              <button
                type="button"
                onClick={() => setInputMode('paste')}
                className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition ${
                  inputMode === 'paste'
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/35'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <FileText className="h-3.5 w-3.5" />
                粘贴配置文本 / Base64
              </button>
            </div>

            {inputMode === 'file' ? (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragging(false);
                  if (e.dataTransfer.files?.[0]) {
                    setSelectedFile(e.dataTransfer.files[0]);
                    setError(null);
                  }
                }}
                onClick={() => fileInputRef.current?.click()}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-8 text-center transition ${
                  dragging
                    ? 'border-sky-400 bg-sky-500/10'
                    : 'border-slate-700/80 bg-slate-950/60 hover:border-sky-500/50'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => {
                    if (e.target.files?.[0]) {
                      setSelectedFile(e.target.files[0]);
                      setError(null);
                    }
                    e.target.value = '';
                  }}
                />
                <UploadCloud className="mb-2 h-7 w-7 text-sky-400" />
                {selectedFile ? (
                  <div>
                    <div className="font-mono text-xs font-semibold text-emerald-300">
                      {selectedFile.name}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-400">
                      {formatBytes(selectedFile.size)} · 点击重新选择
                    </div>
                  </div>
                ) : (
                  <div>
                    <div className="text-xs font-medium text-slate-200">
                      拖拽或点击选择备份配置文件
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">
                      如 conf.bin / config.bin / hw_ctree.xml / Settings.CFG / rom-0
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-2.5">
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={pasteFilename}
                    onChange={(e) => setPasteFilename(e.target.value)}
                    placeholder="文件名 (如 config.xml)"
                    className="flex-1 rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-sky-500/60 focus:outline-none"
                  />
                  <select
                    value={pasteEncoding}
                    onChange={(e) => setPasteEncoding(e.target.value as 'text' | 'base64')}
                    className="rounded-lg border border-slate-700/80 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="text">纯文本 / 密文串</option>
                    <option value="base64">Base64 编码</option>
                  </select>
                </div>
                <textarea
                  value={pasteContent}
                  onChange={(e) => setPasteContent(e.target.value)}
                  rows={6}
                  placeholder="粘贴加密的配置内容、Base64 字符串、Cisco Type 7 / Juniper $9$ 密文或 XML..."
                  className="w-full rounded-xl border border-slate-700/80 bg-slate-950 p-3 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
                />
              </div>
            )}

            {/* Hints */}
            <div className="space-y-3">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-400">
                  设备厂商 / 格式（默认自动探测）
                </label>
                <select
                  value={vendorHint}
                  onChange={(e) => setVendorHint(e.target.value)}
                  className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500/60 focus:outline-none"
                >
                  {CONFIG_VENDOR_HINTS.map((v) => (
                    <option key={v.value} value={v.value}>
                      {v.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 flex items-center gap-1 text-[11px] font-medium text-slate-400">
                    <KeyRound className="h-3 w-3 text-amber-400" />
                    可选密钥 / 序列号 / MAC
                  </label>
                  <input
                    type="text"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="如 ZTE SN / AES Key"
                    className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-slate-400">
                    可选设备型号
                  </label>
                  <input
                    type="text"
                    value={modelHint}
                    onChange={(e) => setModelHint(e.target.value)}
                    placeholder="如 F600W / Archer C7"
                    className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
                  />
                </div>
              </div>
            </div>

            {error && (
              <div className="rounded-lg border border-rose-500/35 bg-rose-950/30 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-500 px-4 py-2.5 text-xs font-semibold text-slate-950 shadow-glow transition hover:bg-sky-400 disabled:opacity-60"
            >
              {submitting ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Unlock className="h-4 w-4" />
              )}
              {submitting ? '正在尝试多引擎解密...' : '执行配置解密'}
            </button>
          </form>

          {/* Config History */}
          <div className="glass-panel rounded-2xl p-4">
            <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-slate-200">
              <History className="h-4 w-4 text-sky-400" />
              历史配置解密记录 ({history.length})
            </div>
            {history.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-800 py-6 text-center text-xs text-slate-500">
                暂无配置解密记录
              </div>
            ) : (
              <div className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
                {history.map((item) => (
                  <div
                    key={item.id}
                    onClick={() => {
                      setResult(item);
                      setPreviewTab(item.is_text === false ? 'hex' : 'text');
                    }}
                    className={`group flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition ${
                      result?.id === item.id
                        ? 'border-sky-500/50 bg-sky-500/10'
                        : 'border-slate-800/80 bg-slate-900/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        {item.success ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                        ) : (
                          <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                        )}
                        <span className="truncate font-mono font-medium text-slate-200">
                          {item.filename}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-slate-400">
                        {item.vendor || 'Unknown'} · {formatTime(item.created_at)}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteHistory(item.id);
                      }}
                      className="rounded p-1 text-slate-500 opacity-0 hover:bg-rose-500/15 hover:text-rose-400 group-hover:opacity-100"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right Output Viewer */}
        <div className="lg:col-span-7">
          {!result ? (
            <div className="glass-panel flex h-full min-h-[460px] flex-col items-center justify-center rounded-2xl p-8 text-center text-slate-500">
              <Unlock className="mb-3 h-10 w-10 text-slate-700" />
              <p className="text-sm font-medium text-slate-300">等待解密任务</p>
              <p className="mt-1 max-w-md text-xs text-slate-500">
                在左侧上传配置文件或粘贴密文内容，平台将自动识别厂商算法并输出可复制、可下载的明文配置与完整尝试日志。
              </p>
            </div>
          ) : (
            <div className="glass-panel flex flex-col overflow-hidden rounded-2xl">
              {/* Result Summary Header */}
              <div className="border-b border-slate-800/90 bg-slate-900/70 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      {result.success ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          解密成功
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-300">
                          <XCircle className="h-3.5 w-3.5" />
                          未能自动解密
                        </span>
                      )}
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-sky-300">
                        {result.vendor || 'Unknown'}
                      </span>
                      {result.plugin_name && (
                        <span className="font-mono text-[11px] text-slate-400">
                          插件: {result.plugin_name}
                        </span>
                      )}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-400">
                      <span>格式: <strong className="text-slate-200">{result.format || '—'}</strong></span>
                      <span>输入: {formatBytes(result.input_size)}</span>
                      {result.output_size != null && (
                        <span>输出: {formatBytes(result.output_size)}</span>
                      )}
                      {result.duration_ms != null && (
                        <span>耗时: {formatDuration(result.duration_ms)}</span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
                      <button
                        type="button"
                        onClick={() => setPreviewTab('text')}
                        className={`rounded px-2.5 py-1 ${
                          previewTab === 'text'
                            ? 'bg-sky-500/20 text-sky-300'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        明文
                      </button>
                      <button
                        type="button"
                        onClick={() => setPreviewTab('hex')}
                        className={`rounded px-2.5 py-1 ${
                          previewTab === 'hex'
                            ? 'bg-sky-500/20 text-sky-300'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Hex
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={async () => {
                        if (!activeContent) return;
                        const ok = await copyToClipboard(activeContent);
                        if (ok) {
                          setCopied(true);
                          setTimeout(() => setCopied(false), 1800);
                        }
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                    >
                      {copied ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copied ? '已复制' : '复制'}
                    </button>

                    {result.download_url && result.success && (
                      <a
                        href={result.download_url}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                      >
                        <Download className="h-3.5 w-3.5" />
                        下载明文
                      </a>
                    )}
                  </div>
                </div>
              </div>

              {/* Plaintext / Hex Output */}
              <div className="h-[360px] overflow-auto bg-[#050810] p-4">
                <pre className="whitespace-pre-wrap break-all font-mono text-xs leading-5 text-emerald-100/95">
                  {activeContent || '(无输出内容)'}
                </pre>
              </div>

              {/* Attempts & Logs */}
              {((result.attempts && result.attempts.length > 0) ||
                (result.logs && result.logs.length > 0)) && (
                <div className="border-t border-slate-800/90 bg-slate-900/60 p-4 space-y-3">
                  {result.attempts && result.attempts.length > 0 && (
                    <div>
                      <div className="mb-1.5 text-[11px] font-semibold text-slate-300">
                        插件尝试记录 ({result.attempts.length})
                      </div>
                      <div className="space-y-1">
                        {result.attempts.map((a, idx) => (
                          <div
                            key={`${a.plugin_id}-${idx}`}
                            className="flex items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-[11px]"
                          >
                            <div className="min-w-0">
                              <span className="font-semibold text-slate-200">{a.plugin_name}</span>
                              <span className="ml-2 text-slate-400">{a.message}</span>
                            </div>
                            <span
                              className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] uppercase ${
                                a.status === 'success'
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : 'bg-slate-800 text-slate-400'
                              }`}
                            >
                              {a.status}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {result.logs && result.logs.length > 0 && (
                    <div>
                      <div className="mb-1 text-[11px] font-semibold text-slate-300">执行日志</div>
                      <div className="max-h-28 overflow-y-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-400">
                        {result.logs.map((line, i) => (
                          <div key={i}>{line}</div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
