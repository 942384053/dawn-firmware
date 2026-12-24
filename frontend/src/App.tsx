import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Cpu,
  FileKey2,
  Layers,
  Menu,
  Plus,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  deleteTask,
  fetchCapabilities,
  fetchHealth,
  fetchTasks,
} from './api/client';
import { CapabilitiesView } from './components/CapabilitiesView';
import { ConfigDecryptView } from './components/ConfigDecryptView';
import { TaskDashboard } from './components/TaskDashboard';
import { TaskHistorySidebar } from './components/TaskHistorySidebar';
import { UploadZone } from './components/UploadZone';
import type {
  CapabilitiesResponse,
  HealthResponse,
  TaskSummary,
} from './types/api';

type MainTab = 'firmware' | 'config' | 'capabilities';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<MainTab>('firmware');
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse | null>(null);
  const [capLoading, setCapLoading] = useState(false);

  const [tasks, setTasks] = useState<TaskSummary[]>([]);
  const [tasksLoading, setTasksLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [batchTaskIds, setBatchTaskIds] = useState<string[]>([]);

  const loadMeta = useCallback(async () => {
    setCapLoading(true);
    try {
      const [h, c] = await Promise.all([
        fetchHealth().catch(() => null),
        fetchCapabilities().catch(() => null),
      ]);
      if (h) setHealth(h);
      if (c) setCapabilities(c);
    } finally {
      setCapLoading(false);
    }
  }, []);

  const loadTasks = useCallback(
    async (silent = false) => {
      if (!silent) setTasksLoading(true);
      try {
        const res = await fetchTasks({
          q: searchQuery.trim() || undefined,
          status: statusFilter,
          limit: 100,
        });
        setTasks(res.items || []);
      } catch {
        // backend may still be starting
      } finally {
        if (!silent) setTasksLoading(false);
      }
    },
    [searchQuery, statusFilter]
  );

  useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  useEffect(() => {
    const t = setTimeout(() => {
      loadTasks(false);
    }, 150);
    return () => clearTimeout(t);
  }, [loadTasks]);

  const hasActiveTasks = useMemo(
    () => tasks.some((t) => t.status === 'queued' || t.status === 'running'),
    [tasks]
  );

  // Poll task list periodically when tasks are running or batch queue is active
  useEffect(() => {
    if (!hasActiveTasks && batchTaskIds.length === 0) return;
    const timer = setInterval(() => {
      loadTasks(true);
    }, 2500);
    return () => clearInterval(timer);
  }, [hasActiveTasks, batchTaskIds.length, loadTasks]);

  const recentBatchTasks = useMemo(() => {
    if (!batchTaskIds.length) return [];
    const byId = new Map(tasks.map((t) => [t.id, t]));
    return batchTaskIds
      .map((id) => byId.get(id))
      .filter((t): t is TaskSummary => Boolean(t));
  }, [batchTaskIds, tasks]);

  const handleUploaded = (created: TaskSummary[]) => {
    if (!created.length) return;
    setTasks((prev) => {
      const existingIds = new Set(created.map((c) => c.id));
      return [...created, ...prev.filter((t) => !existingIds.has(t.id))];
    });
    const ids = created.map((c) => c.id);
    setBatchTaskIds((prev) => [...ids, ...prev.filter((id) => !ids.includes(id))].slice(0, 12));

    if (created.length === 1) {
      setSelectedTaskId(created[0].id);
    } else {
      setSelectedTaskId(null);
    }
    loadMeta();
  };

  const handleDeleteTask = async (taskId: string) => {
    try {
      await deleteTask(taskId);
      setTasks((prev) => prev.filter((t) => t.id !== taskId));
      setBatchTaskIds((prev) => prev.filter((id) => id !== taskId));
      if (selectedTaskId === taskId) {
        setSelectedTaskId(null);
      }
      loadMeta();
    } catch {
      // ignore
    }
  };

  const handleSelectTask = (taskId: string) => {
    setSelectedTaskId(taskId);
    setActiveTab('firmware');
    setMobileSidebarOpen(false);
  };

  const handleNewUpload = () => {
    setSelectedTaskId(null);
    setActiveTab('firmware');
    setMobileSidebarOpen(false);
  };

  return (
    <div className="cyber-grid-bg flex h-screen flex-col overflow-hidden bg-[#070b14] text-slate-100">
      {/* Top Navbar */}
      <header className="z-30 flex h-14 shrink-0 items-center justify-between border-b border-slate-800/90 bg-[#080d18]/95 px-3 backdrop-blur sm:px-5">
        <div className="flex items-center gap-3">
          {activeTab === 'firmware' && (
            <button
              type="button"
              onClick={() => setMobileSidebarOpen((v) => !v)}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
              aria-label="切换任务历史栏"
            >
              {mobileSidebarOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          )}

          <div
            onClick={handleNewUpload}
            className="flex cursor-pointer items-center gap-2.5"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-sky-400 to-cyan-600 text-slate-950 shadow-glow">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div className="leading-tight">
              <div className="flex items-center gap-1.5 text-sm font-bold tracking-tight text-white">
                FirmwareScope
                <span className="hidden rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-300 sm:inline">
                  v{health?.version || capabilities?.version || '1.0'}
                </span>
              </div>
              <div className="hidden text-[10px] text-slate-400 sm:block">
                固件深度解密 · 伪加密修复 · 递归解包分析平台
              </div>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="flex items-center gap-1 rounded-xl border border-slate-800/90 bg-slate-950/80 p-1">
          {[
            { id: 'firmware' as MainTab, label: '固件分析', icon: Cpu },
            { id: 'config' as MainTab, label: '配置解密', icon: FileKey2 },
            { id: 'capabilities' as MainTab, label: '能力矩阵', icon: Layers },
          ].map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  active
                    ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-100'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Right Health & Quick Action */}
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setActiveTab('capabilities')}
            className="hidden items-center gap-2 rounded-full border border-slate-800 bg-slate-900/80 px-3 py-1 text-[11px] text-slate-300 transition hover:border-slate-700 md:inline-flex"
            title="点击查看平台工具链与能力矩阵"
          >
            <span
              className={`h-2 w-2 rounded-full ${
                health?.status === 'ok' ? 'bg-emerald-400' : 'bg-amber-400 animate-pulse'
              }`}
            />
            {health ? (
              <span>
                工具就绪{' '}
                <strong className="font-mono text-emerald-300">
                  {health.tools_available}/{health.tools_total}
                </strong>
              </span>
            ) : (
              <span>连接后端中...</span>
            )}
          </button>

          <button
            type="button"
            onClick={handleNewUpload}
            className="inline-flex items-center gap-1 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
          >
            <Plus className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">新建分析</span>
          </button>
        </div>
      </header>

      {/* Main Content */}
      <div className="relative flex flex-1 overflow-hidden">
        {activeTab === 'firmware' && (
          <>
            {/* Desktop Sidebar */}
            <div className="hidden w-80 shrink-0 lg:block">
              <TaskHistorySidebar
                tasks={tasks}
                selectedTaskId={selectedTaskId}
                searchQuery={searchQuery}
                statusFilter={statusFilter}
                loading={tasksLoading}
                onSearchChange={setSearchQuery}
                onStatusFilterChange={setStatusFilter}
                onSelectTask={handleSelectTask}
                onNewUpload={handleNewUpload}
                onRefresh={() => loadTasks(false)}
                onDeleteTask={handleDeleteTask}
              />
            </div>

            {/* Mobile Drawer Sidebar */}
            {mobileSidebarOpen && (
              <div className="fixed inset-0 z-40 flex lg:hidden">
                <div
                  className="fixed inset-0 bg-black/60 backdrop-blur-sm"
                  onClick={() => setMobileSidebarOpen(false)}
                />
                <div className="relative z-10 h-full w-80 max-w-[85vw]">
                  <TaskHistorySidebar
                    tasks={tasks}
                    selectedTaskId={selectedTaskId}
                    searchQuery={searchQuery}
                    statusFilter={statusFilter}
                    loading={tasksLoading}
                    onSearchChange={setSearchQuery}
                    onStatusFilterChange={setStatusFilter}
                    onSelectTask={handleSelectTask}
                    onNewUpload={handleNewUpload}
                    onRefresh={() => loadTasks(false)}
                    onDeleteTask={handleDeleteTask}
                  />
                </div>
              </div>
            )}

            {/* Main Firmware Stage */}
            <main className="flex-1 overflow-y-auto p-4 sm:p-6">
              <div className="mx-auto max-w-6xl">
                {selectedTaskId ? (
                  <TaskDashboard
                    taskId={selectedTaskId}
                    onTaskUpdated={() => loadTasks(true)}
                    onDeleteTask={handleDeleteTask}
                    onNewUpload={handleNewUpload}
                  />
                ) : (
                  <UploadZone
                    maxUploadMb={capabilities?.limits?.max_upload_mb ?? 512}
                    recentBatchTasks={recentBatchTasks}
                    onUploaded={handleUploaded}
                    onSelectTask={handleSelectTask}
                  />
                )}
              </div>
            </main>
          </>
        )}

        {activeTab === 'config' && (
          <main className="flex-1 overflow-y-auto">
            <ConfigDecryptView />
          </main>
        )}

        {activeTab === 'capabilities' && (
          <main className="flex-1 overflow-y-auto">
            <CapabilitiesView
              capabilities={capabilities}
              health={health}
              loading={capLoading}
              onRefresh={loadMeta}
            />
          </main>
        )}
      </div>
    </div>
  );
};

export default App;
