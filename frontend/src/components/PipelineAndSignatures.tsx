import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Fingerprint,
  GitCommitHorizontal,
  MinusCircle,
  ShieldCheck,
  Wrench,
  XCircle,
} from 'lucide-react';
import type { PipelineStep, SignatureHit } from '../types/api';
import { formatDuration } from '../utils/format';

interface PipelineAndSignaturesProps {
  signatures: SignatureHit[];
  pipeline: PipelineStep[];
  compact?: boolean;
}

const STAGE_LABEL: Record<string, string> = {
  hashing: '哈希计算',
  static_analysis: '静态分析',
  pre_decrypt: '伪加密修复',
  decrypt: '厂商解密',
  extract: '递归解包',
  indexing: '文件索引',
};

function getConfidenceClass(conf: string): string {
  switch (conf) {
    case 'high':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35';
    case 'medium':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/35';
    default:
      return 'bg-slate-600/20 text-slate-300 border-slate-600/40';
  }
}

function getStepIcon(status: string, stage: string) {
  if (status === 'success') {
    if (stage === 'pre_decrypt') return <Wrench className="h-4 w-4 text-cyan-400" />;
    if (stage === 'decrypt') return <ShieldCheck className="h-4 w-4 text-emerald-400" />;
    return <CheckCircle2 className="h-4 w-4 text-emerald-400" />;
  }
  if (status === 'failed') return <XCircle className="h-4 w-4 text-rose-400" />;
  if (status === 'warning') return <AlertTriangle className="h-4 w-4 text-amber-400" />;
  return <MinusCircle className="h-4 w-4 text-slate-500" />;
}

export const PipelineAndSignatures: React.FC<PipelineAndSignaturesProps> = ({
  signatures,
  pipeline,
  compact = false,
}) => {
  const [expandedSteps, setExpandedSteps] = useState<Record<number, boolean>>({});
  const [showSkipped, setShowSkipped] = useState(!compact);

  const visibleSteps = showSkipped
    ? pipeline
    : pipeline.filter((s) => s.status !== 'skipped');
  const skippedCount = pipeline.filter((s) => s.status === 'skipped').length;

  const toggleStep = (idx: number) => {
    setExpandedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  return (
    <div className={`grid grid-cols-1 gap-4 ${compact ? 'xl:grid-cols-2' : 'lg:grid-cols-12'}`}>
      {/* Magic Signatures Panel */}
      <div className={`glass-panel rounded-xl p-4 sm:p-5 ${compact ? '' : 'lg:col-span-5'}`}>
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-violet-500/15 text-violet-400">
              <Fingerprint className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                魔数签名命中 ({signatures.length})
              </h3>
              <p className="text-[11px] text-slate-400">Magic Signatures & 加密容器特征识别</p>
            </div>
          </div>
        </div>

        {signatures.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
            未命中已知魔数或加密容器特征签名
          </div>
        ) : (
          <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {signatures.map((sig, idx) => (
              <div
                key={`${sig.offset}-${sig.name}-${idx}`}
                className="rounded-lg border border-slate-800/90 bg-slate-900/70 p-3 transition hover:border-slate-700"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-sky-300">
                        {sig.offset_hex || `0x${sig.offset.toString(16)}`}
                      </span>
                      <span className="text-xs font-semibold text-slate-100">{sig.name}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {sig.vendor && (
                      <span className="rounded border border-slate-700/80 bg-slate-800/80 px-1.5 py-0.5 text-[10px] text-slate-300">
                        {sig.vendor}
                      </span>
                    )}
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${getConfidenceClass(sig.confidence)}`}
                    >
                      {sig.confidence}
                    </span>
                  </div>
                </div>

                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{sig.description}</p>

                <div className="mt-2 flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                  <span className="rounded bg-slate-800/70 px-1.5 py-0.5 text-slate-400">
                    类别: {sig.category}
                  </span>
                  {sig.matched_bytes_hex && (
                    <span className="font-mono text-slate-400">
                      Bytes: <span className="text-amber-300/90">{sig.matched_bytes_hex}</span>
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Decryption & Pre-Decryption Pipeline Panel */}
      <div className={`glass-panel rounded-xl p-4 sm:p-5 ${compact ? '' : 'lg:col-span-7'}`}>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
              <GitCommitHorizontal className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                伪加密修复与解密流水线 ({pipeline.length})
              </h3>
              <p className="text-[11px] text-slate-400">
                记录 NAND 字节交换 / XOR 0xFF / DH→PK 及各厂商解密插件尝试过程
              </p>
            </div>
          </div>

          {skippedCount > 0 && (
            <button
              type="button"
              onClick={() => setShowSkipped((v) => !v)}
              className="rounded-md border border-slate-700/80 bg-slate-900/70 px-2.5 py-1 text-[11px] text-slate-300 hover:border-slate-600 hover:text-white"
            >
              {showSkipped ? `隐藏已跳过 (${skippedCount})` : `显示已跳过 (${skippedCount})`}
            </button>
          )}
        </div>

        {visibleSteps.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
            暂无流水线步骤记录
          </div>
        ) : (
          <div className="relative space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {visibleSteps.map((step, i) => {
              const key = step.step_index ?? i;
              const isExpanded = !!expandedSteps[key];
              const hasDetails =
                (step.details && Object.keys(step.details).length > 0) ||
                step.input_file ||
                step.output_file;

              return (
                <div
                  key={`${key}-${step.plugin_id}-${i}`}
                  className={`rounded-lg border p-3 transition ${
                    step.status === 'success' &&
                    (step.stage === 'pre_decrypt' || step.stage === 'decrypt')
                      ? 'border-emerald-500/35 bg-emerald-950/20'
                      : step.status === 'failed'
                        ? 'border-rose-500/30 bg-rose-950/15'
                        : 'border-slate-800/90 bg-slate-900/65'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-start gap-2.5">
                      <div className="mt-0.5 shrink-0">{getStepIcon(step.status, step.stage)}</div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-sky-300">
                            {STAGE_LABEL[step.stage] || step.stage}
                          </span>
                          <span className="text-xs font-semibold text-slate-100">
                            {step.plugin_name}
                          </span>
                          <span className="font-mono text-[10px] text-slate-500">
                            ({step.plugin_id})
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-slate-300">{step.summary}</p>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      {step.duration_ms != null && (
                        <span className="font-mono text-[10px] text-slate-400">
                          {formatDuration(step.duration_ms)}
                        </span>
                      )}
                      {hasDetails && (
                        <button
                          type="button"
                          onClick={() => toggleStep(key)}
                          className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                          title="展开/收起详情"
                        >
                          {isExpanded ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </button>
                      )}
                    </div>
                  </div>

                  {isExpanded && hasDetails && (
                    <div className="mt-2.5 space-y-1.5 border-t border-slate-800/80 pt-2 text-[11px]">
                      {(step.input_file || step.output_file) && (
                        <div className="flex flex-wrap items-center gap-3 font-mono text-slate-400">
                          {step.input_file && (
                            <span>
                              IN: <span className="text-slate-200">{step.input_file}</span>
                            </span>
                          )}
                          {step.output_file && (
                            <span>
                              OUT: <span className="text-emerald-300">{step.output_file}</span>
                            </span>
                          )}
                        </div>
                      )}
                      {step.details && Object.keys(step.details).length > 0 && (
                        <pre className="overflow-x-auto rounded bg-slate-950/90 p-2 font-mono text-[11px] text-slate-300">
                          {JSON.stringify(step.details, null, 2)}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

// Suppress unused import if needed
void Cpu;
