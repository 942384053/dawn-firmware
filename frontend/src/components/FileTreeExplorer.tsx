import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Archive,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Download,
  Eye,
  FileCode2,
  FileKey2,
  FileText,
  Folder,
  FolderOpen,
  FolderTree,
  Link2,
  List,
  Loader2,
  Package,
  Search,
  Settings2,
} from 'lucide-react';
import {
  fetchFilePreview,
  fetchTaskFiles,
  getDownloadAllUrl,
  getSingleFileDownloadUrl,
} from '../api/client';
import type { ArchStat, FilePreviewResponse, FileTreeNode, TaskFilesResponse } from '../types/api';
import { copyToClipboard, formatBytes } from '../utils/format';

interface FileTreeExplorerProps {
  taskId: string;
  architectures?: ArchStat[];
  hasExtractedFiles?: boolean;
}

const CATEGORIES: Array<{ id: string; label: string }> = [
  { id: 'all', label: '全部' },
  { id: 'elf', label: 'ELF 二进制' },
  { id: 'script', label: '脚本' },
  { id: 'config', label: '配置文件' },
  { id: 'archive', label: '归档' },
  { id: 'crypto', label: '密钥/证书' },
  { id: 'symlink', label: '符号链接' },
];

function getNodeIcon(node: FileTreeNode, isOpen?: boolean) {
  if (node.is_dir) {
    return isOpen ? (
      <FolderOpen className="h-4 w-4 shrink-0 text-amber-400" />
    ) : (
      <Folder className="h-4 w-4 shrink-0 text-amber-400/80" />
    );
  }
  if (node.is_symlink) return <Link2 className="h-4 w-4 shrink-0 text-cyan-400" />;
  if (node.is_elf || node.category === 'elf') return <Cpu className="h-4 w-4 shrink-0 text-violet-400" />;
  if (node.category === 'script') return <FileCode2 className="h-4 w-4 shrink-0 text-emerald-400" />;
  if (node.category === 'config') return <Settings2 className="h-4 w-4 shrink-0 text-sky-400" />;
  if (node.category === 'archive') return <Archive className="h-4 w-4 shrink-0 text-orange-400" />;
  if (node.category === 'crypto') return <FileKey2 className="h-4 w-4 shrink-0 text-rose-400" />;
  return <FileText className="h-4 w-4 shrink-0 text-slate-400" />;
}

function collectInitialExpanded(node: FileTreeNode | null, maxDepth = 2): Set<string> {
  const expanded = new Set<string>();
  if (!node) return expanded;
  const walk = (n: FileTreeNode, depth: number) => {
    if (n.is_dir && depth <= maxDepth) {
      expanded.add(n.path);
      n.children?.forEach((child) => walk(child, depth + 1));
    }
  };
  walk(node, 0);
  return expanded;
}

function collectAllDirPaths(node: FileTreeNode | null): Set<string> {
  const expanded = new Set<string>();
  const walk = (n: FileTreeNode) => {
    if (n.is_dir) {
      expanded.add(n.path);
      n.children?.forEach(walk);
    }
  };
  if (node) walk(node);
  return expanded;
}

export const FileTreeExplorer: React.FC<FileTreeExplorerProps> = ({
  taskId,
  architectures = [],
  hasExtractedFiles = true,
}) => {
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [category, setCategory] = useState('all');
  const [arch, setArch] = useState('');
  const [viewMode, setViewMode] = useState<'tree' | 'flat'>('tree');

  const [data, setData] = useState<TaskFilesResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set(['']));

  const [selectedNode, setSelectedNode] = useState<FileTreeNode | null>(null);
  const [previewMode, setPreviewMode] = useState<'auto' | 'text' | 'hex'>('auto');
  const [preview, setPreview] = useState<FilePreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [copiedPreview, setCopiedPreview] = useState(false);

  // Debounce search
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchInput.trim()), 240);
    return () => clearTimeout(t);
  }, [searchInput]);

  // Reset selection when task changes
  useEffect(() => {
    setSelectedNode(null);
    setPreview(null);
    setPreviewError(null);
  }, [taskId]);

  const loadFiles = useCallback(async () => {
    if (!taskId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchTaskFiles(taskId, {
        q: debouncedSearch || undefined,
        category,
        arch: arch || undefined,
        view: viewMode,
        max_nodes: 5000,
      });
      setData(res);
      if (res.tree) {
        setExpanded(
          debouncedSearch || category !== 'all' || arch
            ? collectAllDirPaths(res.tree)
            : collectInitialExpanded(res.tree, 2)
        );
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载文件树失败');
    } finally {
      setLoading(false);
    }
  }, [taskId, debouncedSearch, category, arch, viewMode]);

  useEffect(() => {
    loadFiles();
  }, [loadFiles]);

  const loadPreview = useCallback(
    async (node: FileTreeNode, mode: 'auto' | 'text' | 'hex') => {
      if (node.is_dir || node.is_symlink) {
        setPreview(null);
        setPreviewError(null);
        return;
      }
      setPreviewLoading(true);
      setPreviewError(null);
      try {
        const res = await fetchFilePreview(taskId, node.path, mode);
        setPreview(res);
      } catch (e) {
        setPreview(null);
        setPreviewError(e instanceof Error ? e.message : '无法预览该文件');
      } finally {
        setPreviewLoading(false);
      }
    },
    [taskId]
  );

  const handleSelectFile = (node: FileTreeNode) => {
    setSelectedNode(node);
    setPreviewMode('auto');
    loadPreview(node, 'auto');
  };

  const handleSwitchPreviewMode = (mode: 'text' | 'hex') => {
    setPreviewMode(mode);
    if (selectedNode) {
      loadPreview(selectedNode, mode);
    }
  };

  const toggleDir = (path: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const effectivePreviewText = useMemo(() => {
    if (!preview) return '';
    if (previewMode === 'hex') return preview.hex_preview || '';
    if (previewMode === 'text') return preview.text_preview || preview.hex_preview || '';
    return preview.is_binary
      ? preview.hex_preview || preview.text_preview || ''
      : preview.text_preview || preview.hex_preview || '';
  }, [preview, previewMode]);

  const showingHex =
    previewMode === 'hex' ||
    (previewMode === 'auto' && Boolean(preview?.is_binary) && Boolean(preview?.hex_preview));

  const renderTreeNode = (node: FileTreeNode, depth: number): React.ReactNode => {
    const isRoot = node.path === '' && node.name === '/';
    const isOpen = expanded.has(node.path);
    const isSelected = selectedNode?.path === node.path;

    if (isRoot && node.children) {
      return node.children.map((child) => renderTreeNode(child, 0));
    }

    return (
      <div key={node.path || node.name}>
        <div
          onClick={() => {
            if (node.is_dir) toggleDir(node.path);
            else handleSelectFile(node);
          }}
          title={node.path ? `/${node.path}` : node.name}
          style={{ paddingLeft: `${depth * 16 + 8}px` }}
          className={`group flex cursor-pointer items-center justify-between gap-2 rounded-md py-1.5 pr-2 text-xs transition ${
            isSelected
              ? 'bg-sky-500/20 text-sky-100 ring-1 ring-sky-500/40'
              : 'text-slate-300 hover:bg-slate-800/70'
          }`}
        >
          <div className="flex min-w-0 items-center gap-1.5">
            {node.is_dir ? (
              <span className="text-slate-500">
                {isOpen ? (
                  <ChevronDown className="h-3.5 w-3.5" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5" />
                )}
              </span>
            ) : (
              <span className="w-3.5 shrink-0" />
            )}
            {getNodeIcon(node, isOpen)}
            <span className="truncate font-mono text-[12px]">{node.name}</span>

            {node.is_elf && (
              <span className="shrink-0 rounded border border-violet-500/35 bg-violet-500/15 px-1.5 py-0 text-[10px] font-medium text-violet-300">
                ELF{node.elf_arch ? ` · ${node.elf_arch}` : ''}
              </span>
            )}
            {node.is_symlink && node.symlink_target && (
              <span className="truncate text-[10px] text-cyan-400/80">
                → {node.symlink_target}
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {!node.is_dir && (
              <span className="font-mono text-[10px] text-slate-500">
                {formatBytes(node.size)}
              </span>
            )}
            {!node.is_dir && !node.is_symlink && (
              <a
                href={getSingleFileDownloadUrl(taskId, node.path)}
                onClick={(e) => e.stopPropagation()}
                title="下载此文件"
                className="rounded p-1 text-slate-400 opacity-0 transition hover:bg-slate-700 hover:text-sky-300 group-hover:opacity-100"
              >
                <Download className="h-3.5 w-3.5" />
              </a>
            )}
          </div>
        </div>

        {node.is_dir && isOpen && node.children && node.children.length > 0 && (
          <div>{node.children.map((child) => renderTreeNode(child, depth + 1))}</div>
        )}
      </div>
    );
  };

  if (!hasExtractedFiles && data && data.total_files === 0) {
    return (
      <div className="glass-panel rounded-xl p-10 text-center text-slate-400">
        <Package className="mx-auto mb-3 h-10 w-10 text-slate-600" />
        <p className="text-sm font-medium text-slate-300">当前任务没有可浏览的解包文件</p>
        <p className="mt-1 text-xs text-slate-500">
          可能该固件尚未解密成功、已关闭递归解包，或未检测到可提取的文件系统。
        </p>
      </div>
    );
  }

  return (
    <div className="glass-panel overflow-hidden rounded-xl">
      {/* Top Filter & Actions Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-900/70 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="搜索文件名或路径 (如 busybox, passwd, .conf)..."
              className="w-64 rounded-lg border border-slate-700/80 bg-slate-950/80 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1">
            {CATEGORIES.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => setCategory(c.id)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                  category === c.id
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                    : 'bg-slate-800/60 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                {c.label}
              </button>
            ))}
          </div>

          {architectures.length > 0 && (
            <select
              value={arch}
              onChange={(e) => setArch(e.target.value)}
              className="rounded-lg border border-slate-700/80 bg-slate-950/80 px-2.5 py-1 text-xs text-slate-200 focus:border-sky-500/60 focus:outline-none"
            >
              <option value="">全部架构</option>
              {architectures.map((a) => (
                <option key={a.arch} value={a.arch}>
                  {a.arch} ({a.count})
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="flex items-center gap-2">
          <div className="flex rounded-lg border border-slate-800 bg-slate-950/70 p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('tree')}
              className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] ${
                viewMode === 'tree'
                  ? 'bg-slate-800 text-sky-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FolderTree className="h-3.5 w-3.5" />
              树形
            </button>
            <button
              type="button"
              onClick={() => setViewMode('flat')}
              className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] ${
                viewMode === 'flat'
                  ? 'bg-slate-800 text-sky-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <List className="h-3.5 w-3.5" />
              列表
            </button>
          </div>

          {viewMode === 'tree' && data?.tree && (
            <div className="hidden items-center gap-1 sm:flex">
              <button
                type="button"
                onClick={() => setExpanded(collectAllDirPaths(data.tree))}
                className="rounded-md border border-slate-800 bg-slate-900/80 px-2 py-1 text-[11px] text-slate-400 hover:text-slate-200"
              >
                全部展开
              </button>
              <button
                type="button"
                onClick={() => setExpanded(new Set(['']))}
                className="rounded-md border border-slate-800 bg-slate-900/80 px-2 py-1 text-[11px] text-slate-400 hover:text-slate-200"
              >
                折叠
              </button>
            </div>
          )}

          <a
            href={getDownloadAllUrl(taskId)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
          >
            <Download className="h-3.5 w-3.5" />
            打包下载 (.zip)
          </a>
        </div>
      </div>

      {/* Stats Strip */}
      {data && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/70 bg-slate-950/50 px-4 py-1.5 text-[11px] text-slate-400">
          <div className="flex flex-wrap items-center gap-4">
            <span>
              文件总数: <strong className="text-slate-200">{data.total_files.toLocaleString()}</strong>
            </span>
            <span>
              目录: <strong className="text-slate-200">{data.total_dirs.toLocaleString()}</strong>
            </span>
            <span>
              ELF 二进制: <strong className="text-violet-300">{data.elf_count.toLocaleString()}</strong>
            </span>
            <span>
              当前匹配: <strong className="text-sky-300">{data.filtered_count.toLocaleString()}</strong>
            </span>
          </div>
          {data.truncated && (
            <span className="text-amber-300">结果已截断显示，请使用搜索缩小范围</span>
          )}
        </div>
      )}

      {/* Split Pane: Tree + Preview */}
      <div className="grid min-h-[520px] grid-cols-1 divide-y divide-slate-800/80 lg:grid-cols-12 lg:divide-x lg:divide-y-0">
        {/* Left Tree / List */}
        <div className="h-[520px] overflow-y-auto p-2.5 lg:col-span-6">
          {loading ? (
            <div className="flex h-full items-center justify-center gap-2 text-xs text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
              正在加载解包文件树...
            </div>
          ) : error ? (
            <div className="p-4 text-center text-xs text-rose-400">{error}</div>
          ) : viewMode === 'tree' && data?.tree ? (
            data.tree.children && data.tree.children.length > 0 ? (
              <div>{renderTreeNode(data.tree, 0)}</div>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">
                没有符合当前筛选条件的文件
              </div>
            )
          ) : data?.items && data.items.length > 0 ? (
            <div className="space-y-0.5">
              {data.items.map((node) => {
                const isSelected = selectedNode?.path === node.path;
                return (
                  <div
                    key={node.path}
                    onClick={() => !node.is_dir && handleSelectFile(node)}
                    className={`group flex cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-xs ${
                      isSelected
                        ? 'bg-sky-500/20 text-sky-100 ring-1 ring-sky-500/40'
                        : 'text-slate-300 hover:bg-slate-800/70'
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      {getNodeIcon(node)}
                      <span className="truncate font-mono text-[11px]">{node.path}</span>
                      {node.is_elf && (
                        <span className="shrink-0 rounded border border-violet-500/35 bg-violet-500/15 px-1.5 text-[10px] text-violet-300">
                          ELF{node.elf_arch ? ` · ${node.elf_arch}` : ''}
                        </span>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="font-mono text-[10px] text-slate-500">
                        {formatBytes(node.size)}
                      </span>
                      {!node.is_dir && !node.is_symlink && (
                        <a
                          href={getSingleFileDownloadUrl(taskId, node.path)}
                          onClick={(e) => e.stopPropagation()}
                          className="rounded p-1 text-slate-400 hover:bg-slate-700 hover:text-sky-300"
                          title="下载此文件"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </a>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="flex h-full items-center justify-center text-xs text-slate-500">
              没有符合当前筛选条件的文件
            </div>
          )}
        </div>

        {/* Right File Preview */}
        <div className="flex h-[520px] flex-col bg-[#060a13] lg:col-span-6">
          {!selectedNode ? (
            <div className="flex h-full flex-col items-center justify-center p-6 text-center text-slate-500">
              <Eye className="mb-2 h-8 w-8 text-slate-700" />
              <p className="text-xs font-medium text-slate-400">选择左侧任意文件进行在线预览</p>
              <p className="mt-1 text-[11px]">
                支持脚本/配置文件高亮预览、二进制 Hex Dump 查看与 ELF 头信息解析
              </p>
            </div>
          ) : (
            <>
              {/* Preview Header */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-slate-900/60 px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    {getNodeIcon(selectedNode)}
                    <span className="truncate font-mono text-xs font-semibold text-slate-100">
                      {selectedNode.name}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-slate-400">
                      {formatBytes(selectedNode.size)}
                    </span>
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[10px] text-slate-500">
                    /{selectedNode.path}
                  </div>
                </div>

                <div className="flex items-center gap-1.5">
                  {!selectedNode.is_symlink && (
                    <>
                      <div className="flex rounded border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
                        <button
                          type="button"
                          onClick={() => handleSwitchPreviewMode('text')}
                          className={`rounded px-2 py-0.5 ${
                            !showingHex
                              ? 'bg-sky-500/20 text-sky-300'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          Text
                        </button>
                        <button
                          type="button"
                          onClick={() => handleSwitchPreviewMode('hex')}
                          className={`rounded px-2 py-0.5 ${
                            showingHex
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
                          if (!effectivePreviewText) return;
                          const ok = await copyToClipboard(effectivePreviewText);
                          if (ok) {
                            setCopiedPreview(true);
                            setTimeout(() => setCopiedPreview(false), 1600);
                          }
                        }}
                        className="rounded border border-slate-700/80 bg-slate-800/70 p-1.5 text-slate-300 hover:bg-slate-800"
                        title="复制预览内容"
                      >
                        {copiedPreview ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>

                      <a
                        href={getSingleFileDownloadUrl(taskId, selectedNode.path)}
                        className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:bg-sky-500/25"
                      >
                        <Download className="h-3 w-3" />
                        下载
                      </a>
                    </>
                  )}
                </div>
              </div>

              {/* ELF Info Strip */}
              {(selectedNode.is_elf || preview?.elf_info) && (
                <div className="flex flex-wrap items-center gap-2 border-b border-violet-500/20 bg-violet-950/20 px-3.5 py-2 text-[11px] text-violet-200">
                  <Cpu className="h-3.5 w-3.5 text-violet-400" />
                  <span className="font-semibold">ELF Binary</span>
                  {selectedNode.elf_arch && (
                    <span className="rounded bg-violet-500/20 px-1.5 py-0.5 font-mono text-[10px]">
                      {selectedNode.elf_arch}
                    </span>
                  )}
                  {selectedNode.elf_bits && (
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
                      {selectedNode.elf_bits}-bit
                    </span>
                  )}
                  {selectedNode.elf_endian && (
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
                      {selectedNode.elf_endian}
                    </span>
                  )}
                  {selectedNode.elf_type && (
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px]">
                      {selectedNode.elf_type}
                    </span>
                  )}
                </div>
              )}

              {/* Preview Body */}
              <div className="flex-1 overflow-auto p-3.5">
                {selectedNode.is_symlink ? (
                  <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-4 text-xs text-cyan-200">
                    <div className="font-semibold">符号链接 (Symbolic Link)</div>
                    <div className="mt-1 font-mono text-cyan-300">
                      指向目标: {selectedNode.symlink_target || '(unknown)'}
                    </div>
                    <div className="mt-2 text-[11px] text-slate-400">
                      为防止沙箱逃逸与路径穿越，系统不会自动跟随符号链接读取目标文件。
                    </div>
                  </div>
                ) : previewLoading ? (
                  <div className="flex h-full items-center justify-center gap-2 text-xs text-slate-400">
                    <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
                    正在读取文件内容...
                  </div>
                ) : previewError ? (
                  <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-4 text-xs text-rose-300">
                    {previewError}
                  </div>
                ) : preview ? (
                  <div>
                    {preview.truncated && (
                      <div className="mb-2 rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-[11px] text-amber-300">
                        文件较大，仅展示前段内容预览；请点击右上角「下载」获取完整文件。
                      </div>
                    )}
                    <pre className="whitespace-pre-wrap break-all font-mono text-[11.5px] leading-5 text-slate-200">
                      {effectivePreviewText || '(空文件)'}
                    </pre>
                  </div>
                ) : null}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
