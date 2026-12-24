import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  FileKey2,
  Gauge,
  Package,
  RefreshCw,
  Search,
  ShieldCheck,
  Wrench,
  XCircle,
} from 'lucide-react';
import type { CapabilitiesResponse, HealthResponse } from '../types/api';
import { formatBytes } from '../utils/format';

interface CapabilitiesViewProps {
  capabilities: CapabilitiesResponse | null;
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
}

export const CapabilitiesView: React.FC<CapabilitiesViewProps> = ({
  capabilities,
  health,
  loading,
  onRefresh,
}) => {
  const [search, setSearch] = useState('');

  const q = search.trim().toLowerCase();

  const filteredPre = useMemo(
    () =>
      (capabilities?.pre_decryptors || []).filter(
        (x) =>
          !q ||
          x.name.toLowerCase().includes(q) ||
          x.vendor.toLowerCase().includes(q) ||
          x.description.toLowerCase().includes(q) ||
          x.patterns.some((p) => p.toLowerCase().includes(q))
      ),
    [capabilities, q]
  );

  const filteredDec = useMemo(
    () =>
      (capabilities?.decryptors || []).filter(
        (x) =>
          !q ||
          x.name.toLowerCase().includes(q) ||
          x.vendor.toLowerCase().includes(q) ||
          x.description.toLowerCase().includes(q) ||
          x.formats.some((f) => f.toLowerCase().includes(q))
      ),
    [capabilities, q]
  );

  const filteredCfg = useMemo(
    () =>
      (capabilities?.config_decryptors || []).filter(
        (x) =>
          !q ||
          x.name.toLowerCase().includes(q) ||
          x.vendor.toLowerCase().includes(q) ||
          x.description.toLowerCase().includes(q) ||
          x.formats.some((f) => f.toLowerCase().includes(q))
      ),
    [capabilities, q]
  );

  const filteredExt = useMemo(
    () =>
      (capabilities?.extractors || []).filter(
        (x) =>
          !q ||
          x.name.toLowerCase().includes(q) ||
          x.description.toLowerCase().includes(q) ||
          (x.path && x.path.toLowerCase().includes(q))
      ),
    [capabilities, q]
  );

  if (!capabilities) {
    return (
      <div className="mx-auto max-w-7xl p-6">
        <div className="glass-panel rounded-2xl p-10 text-center text-sm text-slate-400">
          {loading ? '正在从 /api/capabilities 加载平台能力矩阵...' : '暂未能获取能力矩阵，请确认后端服务已启动'}
        </div>
      </div>
    );
  }

  const extAvail = capabilities.extractors.filter((e) => e.available).length;
  const decAvail = capabilities.decryptors.filter((d) => d.available).length;

  return (
    <div className="mx-auto max-w-7xl space-y-5 p-4 sm:p-6">
      {/* Header & Search */}
      <div className="glass-panel flex flex-wrap items-center justify-between gap-4 rounded-2xl p-5">
        <div>
          <h1 className="text-lg font-bold text-white">平台解密与提取能力矩阵</h1>
          <p className="mt-0.5 text-xs text-slate-400">
            实时同步自 <code className="font-mono text-sky-300">GET /api/capabilities</code> · 引擎版本 v
            {capabilities.version}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="筛选厂商 / 格式 / 工具..."
              className="w-56 rounded-lg border border-slate-700/80 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500/60 focus:outline-none"
            />
          </div>
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            刷新状态
          </button>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-5">
        <div className="glass-panel rounded-xl p-4">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Wrench className="h-3.5 w-3.5 text-cyan-400" />
            伪加密修复器
          </div>
          <div className="mt-1.5 text-2xl font-bold text-white">
            {capabilities.pre_decryptors.length}
          </div>
        </div>
        <div className="glass-panel rounded-xl p-4">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            厂商解密插件
          </div>
          <div className="mt-1.5 text-2xl font-bold text-emerald-300">
            {decAvail}
            <span className="text-sm font-normal text-slate-500">
              /{capabilities.decryptors.length}
            </span>
          </div>
        </div>
        <div className="glass-panel rounded-xl p-4">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <FileKey2 className="h-3.5 w-3.5 text-amber-400" />
            配置解密插件
          </div>
          <div className="mt-1.5 text-2xl font-bold text-amber-300">
            {capabilities.config_decryptors.length}
          </div>
        </div>
        <div className="glass-panel rounded-xl p-4">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Package className="h-3.5 w-3.5 text-violet-400" />
            原生解包工具
          </div>
          <div className="mt-1.5 text-2xl font-bold text-violet-300">
            {extAvail}
            <span className="text-sm font-normal text-slate-500">
              /{capabilities.extractors.length}
            </span>
          </div>
        </div>
        <div className="glass-panel col-span-2 rounded-xl p-4 lg:col-span-1">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Gauge className="h-3.5 w-3.5 text-sky-400" />
            沙箱安全上限
          </div>
          <div className="mt-1.5 text-xs leading-5 text-slate-300">
            <div>单包 {capabilities.limits.max_upload_mb} MB · 深度 {capabilities.limits.max_recursion_depth}</div>
            <div>超时 {capabilities.limits.total_timeout_s}s · 上限 {formatBytes(capabilities.limits.max_extracted_bytes)}</div>
            {health && <div className="text-slate-500">累计任务 {health.tasks_total}</div>}
          </div>
        </div>
      </div>

      {/* Section 1: Pre-Decryptors */}
      <section className="glass-panel rounded-2xl p-5">
        <div className="mb-3 flex items-center gap-2">
          <Wrench className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">
            Tier 1 · 伪加密自动检测与修复 ({filteredPre.length})
          </h2>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {filteredPre.map((item) => (
            <div
              key={item.id}
              className="rounded-xl border border-slate-800/90 bg-slate-900/60 p-3.5"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-slate-100">{item.name}</div>
                  <div className="text-[11px] text-cyan-300">{item.vendor}</div>
                </div>
                <StatusBadge available={item.available} />
              </div>
              <p className="mt-1.5 text-xs text-slate-400">{item.description}</p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {item.patterns.map((p) => (
                  <span
                    key={p}
                    className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-amber-300"
                  >
                    {p}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Section 2: Vendor Decryptors */}
      <section className="glass-panel rounded-2xl p-5">
        <div className="mb-3 flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">
            Tier 2 & 3 · 厂商专有固件解密插件 ({filteredDec.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                <th className="pb-2.5 pr-4 font-medium">厂商</th>
                <th className="pb-2.5 pr-4 font-medium">插件名称</th>
                <th className="pb-2.5 pr-4 font-medium">支持格式 / 算法</th>
                <th className="pb-2.5 pr-4 font-medium">说明</th>
                <th className="pb-2.5 pr-4 font-medium">实现方式</th>
                <th className="pb-2.5 font-medium text-right">状态</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredDec.map((d) => (
                <tr key={d.id} className="hover:bg-slate-900/50">
                  <td className="py-2.5 pr-4 font-semibold text-sky-300 whitespace-nowrap">
                    {d.vendor}
                  </td>
                  <td className="py-2.5 pr-4">
                    <div className="font-medium text-slate-100">{d.name}</div>
                    <div className="font-mono text-[10px] text-slate-500">{d.id}</div>
                  </td>
                  <td className="py-2.5 pr-4">
                    <div className="flex flex-wrap gap-1">
                      {d.formats.map((f) => (
                        <span
                          key={f}
                          className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                        >
                          {f}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="py-2.5 pr-4 text-slate-400 max-w-sm">{d.description}</td>
                  <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                    {d.external_tool || d.method || 'python'}
                  </td>
                  <td className="py-2.5 text-right whitespace-nowrap">
                    <StatusBadge available={d.available} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 3: Config Decryptors */}
      <section className="glass-panel rounded-2xl p-5">
        <div className="mb-3 flex items-center gap-2">
          <FileKey2 className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-semibold text-white">
            配置文件解密插件 ({filteredCfg.length})
          </h2>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {filteredCfg.map((c) => (
            <div
              key={c.id}
              className="rounded-xl border border-slate-800/90 bg-slate-900/60 p-3.5"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-slate-100">{c.name}</div>
                  <div className="text-[11px] text-amber-300">{c.vendor}</div>
                </div>
                <StatusBadge available={c.available} />
              </div>
              <p className="mt-1.5 text-xs text-slate-400">{c.description}</p>
              <div className="mt-2 flex flex-wrap gap-1">
                {c.formats.map((f) => (
                  <span
                    key={f}
                    className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                  >
                    {f}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Section 4: Native Extractors */}
      <section className="glass-panel rounded-2xl p-5">
        <div className="mb-3 flex items-center gap-2">
          <Cpu className="h-4 w-4 text-violet-400" />
          <h2 className="text-sm font-semibold text-white">
            底层递归解包工具链 ({filteredExt.length})
          </h2>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {filteredExt.map((ext) => (
            <div
              key={ext.id}
              className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-slate-900/60 p-3.5"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-100">{ext.name}</span>
                  <StatusBadge available={ext.available} />
                </div>
                <p className="mt-1 text-xs text-slate-400">{ext.description}</p>
              </div>
              <div className="mt-2.5 border-t border-slate-800/70 pt-2 font-mono text-[10px] text-slate-500">
                <div className="truncate" title={ext.path || ''}>
                  Path: {ext.path || '未检测到'}
                </div>
                {ext.version && <div className="truncate">Ver: {ext.version}</div>}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};

const StatusBadge: React.FC<{ available: boolean }> = ({ available }) =>
  available ? (
    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
      <CheckCircle2 className="h-3 w-3" />
      可用
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[10px] font-medium text-slate-400">
      <XCircle className="h-3 w-3" />
      未就绪
    </span>
  );
