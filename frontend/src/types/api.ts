export type TaskStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export type TaskStage =
  | 'queued'
  | 'hashing'
  | 'static_analysis'
  | 'pre_decrypt'
  | 'decrypt'
  | 'extract'
  | 'indexing'
  | 'completed'
  | 'failed'
  | 'cancelled';

export type DecryptionStatus =
  | 'pending'
  | 'not_encrypted'
  | 'repaired'
  | 'decrypted'
  | 'partially_decrypted'
  | 'encrypted_unknown'
  | 'failed';

export interface HealthResponse {
  status: string;
  version: string;
  uptime_seconds: number;
  tools_available: number;
  tools_total: number;
  tasks_total: number;
}

export interface PreDecryptorCapability {
  id: string;
  name: string;
  vendor: string;
  description: string;
  patterns: string[];
  available: boolean;
}

export interface DecryptorCapability {
  id: string;
  name: string;
  vendor: string;
  formats: string[];
  description: string;
  method?: string;
  external_tool?: string | null;
  available: boolean;
  requires_key?: boolean;
}

export interface ConfigDecryptorCapability {
  id: string;
  name: string;
  vendor: string;
  formats: string[];
  description: string;
  available: boolean;
}

export interface ExtractorCapability {
  id: string;
  name: string;
  description: string;
  path?: string | null;
  version?: string | null;
  available: boolean;
}

export interface SystemLimits {
  max_upload_mb: number;
  max_recursion_depth: number;
  max_extracted_files: number;
  max_extracted_bytes: number;
  per_tool_timeout_s: number;
  total_timeout_s: number;
}

export interface CapabilitiesResponse {
  version: string;
  stages: string[];
  pre_decryptors: PreDecryptorCapability[];
  decryptors: DecryptorCapability[];
  config_decryptors: ConfigDecryptorCapability[];
  extractors: ExtractorCapability[];
  limits: SystemLimits;
}

export interface TaskSummary {
  id: string;
  filename: string;
  size: number;
  md5: string;
  sha256: string;
  status: TaskStatus;
  stage: TaskStage | string;
  progress: number;
  vendor_hint: string;
  detected_vendor: string;
  detected_format: string;
  detected_arch: string | null;
  decryption_status: DecryptionStatus | string;
  decryptor_used: string | null;
  extracted_files_count: number;
  elf_count: number;
  filesystem_count: number;
  created_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  error_message: string | null;
}

export interface TaskListResponse {
  total: number;
  items: TaskSummary[];
}

export interface UploadTasksResponse {
  task: TaskSummary;
  tasks: TaskSummary[];
}

export interface EntropyPoint {
  offset: number;
  offset_hex: string;
  entropy: number;
  classification: 'plaintext' | 'compressed' | 'encrypted' | string;
}

export interface EntropyRegion {
  start_offset: number;
  end_offset: number;
  start_hex: string;
  end_hex: string;
  mean_entropy: number;
  classification: 'plaintext' | 'compressed' | 'encrypted' | string;
}

export interface EntropyData {
  sample_count: number;
  window_size: number;
  min: number;
  max: number;
  mean: number;
  overall_class: string;
  thresholds?: {
    plaintext_max: number;
    compressed_max: number;
  };
  regions: EntropyRegion[];
  points: EntropyPoint[];
}

export interface SignatureHit {
  offset: number;
  offset_hex: string;
  name: string;
  vendor: string;
  category: string;
  confidence: 'high' | 'medium' | 'low' | string;
  description: string;
  matched_bytes_hex?: string;
}

export interface PipelineStep {
  step_index: number;
  stage: string;
  plugin_id: string;
  plugin_name: string;
  action: string;
  status: 'success' | 'skipped' | 'failed' | 'warning' | 'running' | string;
  summary: string;
  details?: Record<string, unknown> | null;
  input_file?: string | null;
  output_file?: string | null;
  duration_ms?: number | null;
}

export interface LogEntry {
  seq: number;
  timestamp: string;
  level: 'DEBUG' | 'INFO' | 'WARN' | 'WARNING' | 'ERROR' | string;
  stage: string;
  message: string;
}

export interface ArchStat {
  arch: string;
  count: number;
}

export interface TaskDetail extends TaskSummary {
  file_magic?: string;
  mime_type?: string;
  options?: {
    enable_pre_decrypt: boolean;
    enable_decrypt: boolean;
    enable_extract: boolean;
    max_depth: number;
    has_password: boolean;
  };
  architectures?: ArchStat[];
  decryption_summary?: string | null;
  has_decrypted_output?: boolean;
  has_extracted_files?: boolean;
  extracted_dirs_count?: number;
  extracted_size?: number;
  signature_hits_count?: number;
  started_at?: string | null;
  entropy?: EntropyData | null;
  signatures?: SignatureHit[];
  pipeline?: PipelineStep[];
  logs?: LogEntry[];
}

export interface FileTreeNode {
  path: string;
  name: string;
  is_dir: boolean;
  is_symlink: boolean;
  symlink_target: string | null;
  size: number;
  mime_type: string;
  category: string;
  is_elf: boolean;
  elf_arch: string | null;
  elf_bits: number | null;
  elf_endian: string | null;
  elf_type: string | null;
  children?: FileTreeNode[];
}

export interface TaskFilesResponse {
  task_id: string;
  total_files: number;
  total_dirs: number;
  elf_count: number;
  filtered_count: number;
  truncated: boolean;
  tree: FileTreeNode | null;
  items: FileTreeNode[];
}

export interface FilePreviewResponse {
  path: string;
  name: string;
  size: number;
  mime_type: string;
  is_binary: boolean;
  truncated: boolean;
  encoding?: string | null;
  text_preview?: string | null;
  hex_preview?: string | null;
  elf_info?: Record<string, unknown> | null;
}

export interface ConfigAttempt {
  plugin_id: string;
  plugin_name: string;
  status: string;
  message: string;
}

export interface ConfigDecryptResult {
  id: string;
  success: boolean;
  filename: string;
  input_size: number;
  vendor: string;
  format: string;
  plugin_id?: string | null;
  plugin_name?: string | null;
  confidence?: string | null;
  output_filename?: string | null;
  output_size?: number;
  is_text?: boolean;
  plaintext_preview?: string | null;
  hex_preview?: string | null;
  download_url?: string | null;
  attempts?: ConfigAttempt[];
  logs?: string[];
  duration_ms?: number;
  created_at: string;
}

export interface ConfigHistoryResponse {
  total: number;
  items: ConfigDecryptResult[];
}

export interface UploadOptions {
  vendor_hint: string;
  password: string;
  enable_pre_decrypt: boolean;
  enable_decrypt: boolean;
  enable_extract: boolean;
  max_depth: number;
}
