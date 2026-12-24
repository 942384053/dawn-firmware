import type {
  CapabilitiesResponse,
  ConfigDecryptResult,
  ConfigHistoryResponse,
  FilePreviewResponse,
  HealthResponse,
  TaskDetail,
  TaskFilesResponse,
  TaskListResponse,
  UploadOptions,
  UploadTasksResponse,
} from '../types/api';

const API_BASE = '/api';

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data && typeof data.detail === 'string') {
        message = data.detail;
      } else if (data && typeof data.message === 'string') {
        message = data.message;
      }
    } catch {
      const txt = await res.text().catch(() => '');
      if (txt) message = txt.slice(0, 240);
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE}/health`);
  return handleJson<HealthResponse>(res);
}

export async function fetchCapabilities(): Promise<CapabilitiesResponse> {
  const res = await fetch(`${API_BASE}/capabilities`);
  return handleJson<CapabilitiesResponse>(res);
}

export async function fetchTasks(params?: {
  q?: string;
  status?: string;
  limit?: number;
  offset?: number;
}): Promise<TaskListResponse> {
  const qs = new URLSearchParams();
  if (params?.q) qs.set('q', params.q);
  if (params?.status && params.status !== 'all') qs.set('status', params.status);
  if (params?.limit) qs.set('limit', String(params.limit));
  if (params?.offset) qs.set('offset', String(params.offset));
  const query = qs.toString();
  const res = await fetch(`${API_BASE}/tasks${query ? `?${query}` : ''}`);
  return handleJson<TaskListResponse>(res);
}

export async function fetchTaskDetail(taskId: string): Promise<TaskDetail> {
  const res = await fetch(`${API_BASE}/tasks/${encodeURIComponent(taskId)}`);
  return handleJson<TaskDetail>(res);
}

export async function cancelTask(taskId: string): Promise<{ id: string; status: string }> {
  const res = await fetch(`${API_BASE}/tasks/${encodeURIComponent(taskId)}/cancel`, {
    method: 'POST',
  });
  return handleJson(res);
}

export async function deleteTask(taskId: string): Promise<{ deleted: boolean; id: string }> {
  const res = await fetch(`${API_BASE}/tasks/${encodeURIComponent(taskId)}`, {
    method: 'DELETE',
  });
  return handleJson(res);
}

export function uploadFirmwareFiles(
  files: File[],
  options: UploadOptions,
  onProgress?: (loaded: number, total: number, percent: number) => void
): Promise<UploadTasksResponse> {
  return new Promise((resolve, reject) => {
    const formData = new FormData();
    for (const file of files) {
      formData.append('files', file, file.name);
    }
    formData.append('vendor_hint', options.vendor_hint || 'auto');
    if (options.password) formData.append('password', options.password);
    formData.append('enable_pre_decrypt', String(options.enable_pre_decrypt));
    formData.append('enable_decrypt', String(options.enable_decrypt));
    formData.append('enable_extract', String(options.enable_extract));
    formData.append('max_depth', String(options.max_depth));

    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${API_BASE}/tasks/upload`);

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && onProgress) {
        const pct = Math.min(100, Math.round((evt.loaded / evt.total) * 100));
        onProgress(evt.loaded, evt.total, pct);
      }
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as UploadTasksResponse);
        } catch {
          reject(new Error('服务器返回了无效的 JSON 响应'));
        }
      } else {
        let msg = `上传失败 (HTTP ${xhr.status})`;
        try {
          const err = JSON.parse(xhr.responseText);
          if (err?.detail) msg = err.detail;
        } catch {
          // ignore
        }
        reject(new Error(msg));
      }
    };

    xhr.onerror = () => reject(new Error('网络连接失败，请确认后端服务已启动'));
    xhr.onabort = () => reject(new Error('上传已取消'));

    xhr.send(formData);
  });
}

export async function fetchTaskFiles(
  taskId: string,
  params?: {
    q?: string;
    category?: string;
    arch?: string;
    view?: 'tree' | 'flat';
    max_nodes?: number;
  }
): Promise<TaskFilesResponse> {
  const qs = new URLSearchParams();
  if (params?.q) qs.set('q', params.q);
  if (params?.category && params.category !== 'all') qs.set('category', params.category);
  if (params?.arch) qs.set('arch', params.arch);
  if (params?.view) qs.set('view', params.view);
  if (params?.max_nodes) qs.set('max_nodes', String(params.max_nodes));
  const query = qs.toString();
  const res = await fetch(
    `${API_BASE}/tasks/${encodeURIComponent(taskId)}/files${query ? `?${query}` : ''}`
  );
  return handleJson<TaskFilesResponse>(res);
}

export async function fetchFilePreview(
  taskId: string,
  path: string,
  mode: 'auto' | 'text' | 'hex' = 'auto',
  maxBytes = 65536
): Promise<FilePreviewResponse> {
  const qs = new URLSearchParams({
    path,
    mode,
    max_bytes: String(maxBytes),
  });
  const res = await fetch(
    `${API_BASE}/tasks/${encodeURIComponent(taskId)}/files/preview?${qs.toString()}`
  );
  return handleJson<FilePreviewResponse>(res);
}

export function getSingleFileDownloadUrl(taskId: string, path: string): string {
  const qs = new URLSearchParams({ path });
  return `${API_BASE}/tasks/${encodeURIComponent(taskId)}/files/download?${qs.toString()}`;
}

export function getDownloadAllUrl(taskId: string): string {
  return `${API_BASE}/tasks/${encodeURIComponent(taskId)}/download-all`;
}

export function getDownloadDecryptedUrl(taskId: string): string {
  return `${API_BASE}/tasks/${encodeURIComponent(taskId)}/download-decrypted`;
}

export function getTaskEventsUrl(taskId: string): string {
  return `${API_BASE}/tasks/${encodeURIComponent(taskId)}/events`;
}

export async function fetchMcpReport(taskId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${API_BASE}/tasks/${encodeURIComponent(taskId)}/mcp-report`);
  return handleJson<Record<string, unknown>>(res);
}

export async function decryptConfigFile(params: {
  file: File;
  vendor_hint: string;
  password?: string;
  model_hint?: string;
}): Promise<ConfigDecryptResult> {
  const formData = new FormData();
  formData.append('file', params.file, params.file.name);
  formData.append('vendor_hint', params.vendor_hint || 'auto');
  if (params.password) formData.append('password', params.password);
  if (params.model_hint) formData.append('model_hint', params.model_hint);

  const res = await fetch(`${API_BASE}/config/decrypt`, {
    method: 'POST',
    body: formData,
  });
  return handleJson<ConfigDecryptResult>(res);
}

export async function decryptConfigPayload(params: {
  filename: string;
  content_text?: string;
  content_base64?: string;
  vendor_hint: string;
  password?: string;
  model_hint?: string;
}): Promise<ConfigDecryptResult> {
  const res = await fetch(`${API_BASE}/config/decrypt`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return handleJson<ConfigDecryptResult>(res);
}

export async function fetchConfigHistory(): Promise<ConfigHistoryResponse> {
  const res = await fetch(`${API_BASE}/config/history`);
  return handleJson<ConfigHistoryResponse>(res);
}

export async function deleteConfigRecord(configId: string): Promise<{ deleted: boolean }> {
  const res = await fetch(`${API_BASE}/config/${encodeURIComponent(configId)}`, {
    method: 'DELETE',
  });
  return handleJson(res);
}
