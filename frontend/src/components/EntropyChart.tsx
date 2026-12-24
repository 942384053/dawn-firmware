import React, { useEffect, useRef, useState } from 'react';
import * as echarts from 'echarts/core';
import { LineChart } from 'echarts/charts';
import {
  DataZoomComponent,
  GridComponent,
  MarkAreaComponent,
  MarkLineComponent,
  TooltipComponent,
} from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import type { ComposeOption } from 'echarts/core';
import type { LineSeriesOption } from 'echarts/charts';
import type {
  DataZoomComponentOption,
  GridComponentOption,
  MarkAreaComponentOption,
  MarkLineComponentOption,
  TooltipComponentOption,
} from 'echarts/components';
import { Activity, Layers, ShieldAlert, Sparkles } from 'lucide-react';
import type { EntropyData } from '../types/api';
import { formatBytes, getEntropyClassMeta } from '../utils/format';

echarts.use([
  LineChart,
  GridComponent,
  TooltipComponent,
  MarkAreaComponent,
  MarkLineComponent,
  DataZoomComponent,
  CanvasRenderer,
]);

type ChartOption = ComposeOption<
  | LineSeriesOption
  | GridComponentOption
  | TooltipComponentOption
  | MarkAreaComponentOption
  | MarkLineComponentOption
  | DataZoomComponentOption
>;

interface EntropyChartProps {
  entropy: EntropyData | null | undefined;
  fileSize?: number;
}

export const EntropyChart: React.FC<EntropyChartProps> = ({ entropy, fileSize }) => {
  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const [showRegions, setShowRegions] = useState(true);

  const plaintextMax = entropy?.thresholds?.plaintext_max ?? 5.5;
  const compressedMax = entropy?.thresholds?.compressed_max ?? 7.5;

  useEffect(() => {
    if (!chartContainerRef.current || !entropy || !entropy.points?.length) return;

    if (!chartRef.current) {
      chartRef.current = echarts.init(chartContainerRef.current, undefined, {
        renderer: 'canvas',
      });
    }

    const chart = chartRef.current;
    const points = entropy.points;

    const seriesData = points.map((p) => [p.offset, Number(p.entropy.toFixed(4))]);
    const pointByOffset = new Map(points.map((p) => [p.offset, p]));
    const maxOffset = Math.max(fileSize || 0, points[points.length - 1]?.offset || 1);

    const option: ChartOption = {
      backgroundColor: 'transparent',
      animationDuration: 450,
      grid: {
        top: 28,
        right: 26,
        bottom: 62,
        left: 52,
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: 'rgba(11, 17, 32, 0.96)',
        borderColor: 'rgba(56, 189, 248, 0.35)',
        borderWidth: 1,
        textStyle: {
          color: '#e2e8f0',
          fontSize: 12,
          fontFamily: 'JetBrains Mono, ui-monospace, monospace',
        },
        axisPointer: {
          type: 'cross',
          lineStyle: { color: '#38bdf8', width: 1, type: 'dashed' },
          crossStyle: { color: '#64748b' },
          label: {
            backgroundColor: '#1e293b',
            color: '#e2e8f0',
          },
        },
        formatter: (params: unknown) => {
          const list = Array.isArray(params) ? params : [params];
          const first = list[0] as { data?: [number, number] } | undefined;
          if (!first?.data) return '';
          const [offset, val] = first.data;
          const pt = pointByOffset.get(offset);
          const hex = pt?.offset_hex || `0x${offset.toString(16).toUpperCase()}`;
          const cls =
            pt?.classification ||
            (val >= compressedMax
              ? 'encrypted'
              : val >= plaintextMax
                ? 'compressed'
                : 'plaintext');
          const meta = getEntropyClassMeta(cls);
          return `
            <div style="min-width:190px;line-height:1.65;">
              <div style="display:flex;justify-content:space-between;gap:12px;border-bottom:1px solid rgba(148,163,184,0.2);padding-bottom:4px;margin-bottom:4px;">
                <span style="color:#94a3b8;">文件偏移</span>
                <span style="color:#38bdf8;font-weight:600;">${hex}</span>
              </div>
              <div style="display:flex;justify-content:space-between;gap:12px;">
                <span style="color:#94a3b8;">字节位置</span>
                <span>${offset.toLocaleString()} B (${formatBytes(offset)})</span>
              </div>
              <div style="display:flex;justify-content:space-between;gap:12px;">
                <span style="color:#94a3b8;">Shannon 熵</span>
                <span style="font-weight:700;color:${meta.color};">${val.toFixed(4)} / 8.0</span>
              </div>
              <div style="margin-top:6px;display:inline-block;padding:1px 8px;border-radius:9999px;font-size:11px;background:${meta.color}22;color:${meta.color};border:1px solid ${meta.color}55;">
                ${meta.label}
              </div>
            </div>
          `;
        },
      },
      xAxis: {
        type: 'value',
        min: 0,
        max: maxOffset,
        axisLine: { lineStyle: { color: '#334155' } },
        axisLabel: {
          color: '#94a3b8',
          fontSize: 11,
          fontFamily: 'JetBrains Mono, ui-monospace, monospace',
          formatter: (val: number) => `0x${Math.round(val).toString(16).toUpperCase()}`,
        },
        splitLine: { lineStyle: { color: 'rgba(51, 65, 85, 0.35)', type: 'dashed' } },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: 8,
        interval: 1,
        name: 'Entropy (bits)',
        nameTextStyle: { color: '#94a3b8', fontSize: 11, padding: [0, 0, 0, 12] },
        axisLine: { show: false },
        axisLabel: {
          color: '#94a3b8',
          fontSize: 11,
          fontFamily: 'JetBrains Mono, ui-monospace, monospace',
          formatter: (v: number) => v.toFixed(1),
        },
        splitLine: { lineStyle: { color: 'rgba(51, 65, 85, 0.3)' } },
      },
      dataZoom: [
        {
          type: 'inside',
          xAxisIndex: 0,
          filterMode: 'none',
        },
        {
          type: 'slider',
          xAxisIndex: 0,
          height: 22,
          bottom: 10,
          borderColor: 'rgba(51, 65, 85, 0.6)',
          backgroundColor: 'rgba(15, 23, 42, 0.6)',
          fillerColor: 'rgba(56, 189, 248, 0.18)',
          handleStyle: { color: '#38bdf8', borderColor: '#0284c7' },
          textStyle: { color: '#94a3b8', fontSize: 10 },
          labelFormatter: (val: number) => `0x${Math.round(val).toString(16).toUpperCase()}`,
        },
      ],
      series: [
        {
          name: 'Shannon Entropy',
          type: 'line',
          data: seriesData,
          showSymbol: points.length <= 64,
          symbolSize: 4,
          smooth: 0.15,
          lineStyle: {
            width: 2.2,
            color: '#38bdf8',
          },
          itemStyle: {
            color: '#38bdf8',
          },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(56, 189, 248, 0.28)' },
              { offset: 1, color: 'rgba(56, 189, 248, 0.02)' },
            ]),
          },
          markArea: {
            silent: true,
            data: [
              [
                {
                  yAxis: 0,
                  itemStyle: { color: 'rgba(16, 185, 129, 0.06)' },
                },
                { yAxis: plaintextMax },
              ],
              [
                {
                  yAxis: plaintextMax,
                  itemStyle: { color: 'rgba(245, 158, 11, 0.07)' },
                },
                { yAxis: compressedMax },
              ],
              [
                {
                  yAxis: compressedMax,
                  itemStyle: { color: 'rgba(244, 63, 94, 0.11)' },
                },
                { yAxis: 8.0 },
              ],
            ],
          },
          markLine: {
            silent: true,
            symbol: ['none', 'none'],
            animation: false,
            data: [
              {
                yAxis: compressedMax,
                lineStyle: { color: '#f43f5e', type: 'dashed', width: 1.3 },
                label: {
                  formatter: `加密阈值 (${compressedMax.toFixed(1)})`,
                  position: 'insideEndTop',
                  color: '#fda4af',
                  fontSize: 10,
                  backgroundColor: 'rgba(15, 23, 42, 0.75)',
                  padding: [2, 6],
                  borderRadius: 4,
                },
              },
              {
                yAxis: plaintextMax,
                lineStyle: { color: '#f59e0b', type: 'dashed', width: 1.2 },
                label: {
                  formatter: `压缩阈值 (${plaintextMax.toFixed(1)})`,
                  position: 'insideEndBottom',
                  color: '#fcd34d',
                  fontSize: 10,
                  backgroundColor: 'rgba(15, 23, 42, 0.75)',
                  padding: [2, 6],
                  borderRadius: 4,
                },
              },
            ],
          },
        },
      ],
    };

    chart.setOption(option, true);

    const observer = new ResizeObserver(() => {
      chart.resize();
    });
    observer.observe(chartContainerRef.current);

    return () => {
      observer.disconnect();
    };
  }, [entropy, fileSize, plaintextMax, compressedMax]);

  useEffect(() => {
    return () => {
      if (chartRef.current) {
        chartRef.current.dispose();
        chartRef.current = null;
      }
    };
  }, []);

  if (!entropy || !entropy.points?.length) {
    return (
      <div className="glass-panel rounded-xl p-6 text-center text-slate-400">
        <Activity className="mx-auto mb-2 h-8 w-8 text-slate-600" />
        <p className="text-sm">熵值分布数据正在计算或暂不可用</p>
      </div>
    );
  }

  const overallMeta = getEntropyClassMeta(entropy.overall_class);

  return (
    <div className="glass-panel rounded-xl p-4 sm:p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400">
            <Activity className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Shannon 熵值分布曲线 (0.0 – 8.0)
            </h3>
            <p className="text-xs text-slate-400">
              采样 {entropy.sample_count} 点 · 滑动窗口 {formatBytes(entropy.window_size)} ·
              支持滚轮/滑块缩放定位偏移
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className={`rounded-full border px-2.5 py-0.5 font-medium ${overallMeta.badgeClass}`}>
            整体判定: {overallMeta.label}
          </span>
          <span className="rounded-md border border-slate-700/70 bg-slate-900/70 px-2 py-0.5 font-mono text-slate-300">
            Min {entropy.min.toFixed(2)}
          </span>
          <span className="rounded-md border border-slate-700/70 bg-slate-900/70 px-2 py-0.5 font-mono text-sky-300">
            Mean {entropy.mean.toFixed(2)}
          </span>
          <span className="rounded-md border border-slate-700/70 bg-slate-900/70 px-2 py-0.5 font-mono text-rose-300">
            Max {entropy.max.toFixed(2)}
          </span>
        </div>
      </div>

      {/* Legend Bands */}
      <div className="mb-2 flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500/40 ring-1 ring-emerald-500/60" />
          明文 / 头部 (&lt; {plaintextMax.toFixed(1)})
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-amber-500/40 ring-1 ring-amber-500/60" />
          压缩 / 代码段 ({plaintextMax.toFixed(1)} – {compressedMax.toFixed(1)})
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-rose-500/45 ring-1 ring-rose-500/70" />
          高熵 / 疑似加密 (&gt; {compressedMax.toFixed(1)})
        </span>
      </div>

      {/* Chart Canvas */}
      <div ref={chartContainerRef} className="h-[310px] w-full" />

      {/* Detected Entropy Regions */}
      {entropy.regions && entropy.regions.length > 0 && (
        <div className="mt-4 border-t border-slate-800/80 pt-3">
          <button
            type="button"
            onClick={() => setShowRegions((v) => !v)}
            className="mb-2 flex w-full items-center justify-between text-xs font-medium text-slate-300 hover:text-slate-100"
          >
            <span className="flex items-center gap-1.5">
              <Layers className="h-3.5 w-3.5 text-sky-400" />
              熵值分段区间 ({entropy.regions.length})
            </span>
            <span className="text-[11px] text-slate-500">{showRegions ? '收起' : '展开'}</span>
          </button>

          {showRegions && (
            <div className="grid max-h-44 grid-cols-1 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2 xl:grid-cols-3">
              {entropy.regions.slice(0, 30).map((reg, idx) => {
                const rm = getEntropyClassMeta(reg.classification);
                const len = Math.max(0, reg.end_offset - reg.start_offset);
                return (
                  <div
                    key={`${reg.start_offset}-${idx}`}
                    className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-900/60 px-2.5 py-1.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[11px] text-slate-200">
                        {reg.start_hex} → {reg.end_hex}
                      </div>
                      <div className="text-[10px] text-slate-500">
                        长度 {formatBytes(len)} · 均值 {reg.mean_entropy.toFixed(2)}
                      </div>
                    </div>
                    <span
                      className={`ml-2 shrink-0 rounded-full border px-2 py-0.5 text-[10px] ${rm.badgeClass}`}
                    >
                      {reg.classification === 'encrypted' ? (
                        <span className="inline-flex items-center gap-1">
                          <ShieldAlert className="h-2.5 w-2.5" />
                          加密
                        </span>
                      ) : reg.classification === 'compressed' ? (
                        '压缩'
                      ) : (
                        <span className="inline-flex items-center gap-1">
                          <Sparkles className="h-2.5 w-2.5" />
                          明文
                        </span>
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
