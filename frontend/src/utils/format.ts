export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || Number.isNaN(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[i]}`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null || Number.isNaN(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(2)} s`;
  const m = Math.floor(sec / 60);
  const s = (sec % 60).toFixed(1);
  return `${m}m ${s}s`;
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString('zh-CN', {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return iso;
  }
}

export function formatHexOffset(offset: number): string {
  return `0x${offset.toString(16).toUpperCase().padStart(6, '0')}`;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  }
}

export function getStatusMeta(status: string): {
  label: string;
  className: string;
  dotClass: string;
} {
  switch (status) {
    case 'completed':
      return {
        label: '已完成',
        className: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
        dotClass: 'bg-emerald-400',
      };
    case 'running':
      return {
        label: '分析中',
        className: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
        dotClass: 'bg-sky-400 animate-pulse',
      };
    case 'queued':
      return {
        label: '排队中',
        className: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
        dotClass: 'bg-amber-400 animate-pulse',
      };
    case 'failed':
      return {
        label: '失败',
        className: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
        dotClass: 'bg-rose-400',
      };
    case 'cancelled':
      return {
        label: '已取消',
        className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        dotClass: 'bg-slate-400',
      };
    default:
      return {
        label: status || '未知',
        className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        dotClass: 'bg-slate-400',
      };
  }
}

export function getDecryptionStatusMeta(status: string): {
  label: string;
  shortLabel: string;
  className: string;
} {
  switch (status) {
    case 'decrypted':
      return {
        label: '解密成功',
        shortLabel: '已解密',
        className: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
      };
    case 'repaired':
      return {
        label: '伪加密已修复',
        shortLabel: '已修复',
        className: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
      };
    case 'not_encrypted':
      return {
        label: '未加密 (明文/标准压缩)',
        shortLabel: '未加密',
        className: 'bg-slate-500/15 text-slate-200 border-slate-600/50',
      };
    case 'partially_decrypted':
      return {
        label: '部分解密 (存在嵌套加密)',
        shortLabel: '部分解密',
        className: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
      };
    case 'encrypted_unknown':
      return {
        label: '高熵 / 未知加密',
        shortLabel: '未知加密',
        className: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
      };
    case 'failed':
      return {
        label: '解密失败',
        shortLabel: '失败',
        className: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
      };
    default:
      return {
        label: '等待分析',
        shortLabel: '待分析',
        className: 'bg-slate-700/30 text-slate-400 border-slate-700/50',
      };
  }
}

export function getEntropyClassMeta(cls: string): {
  label: string;
  color: string;
  badgeClass: string;
} {
  switch (cls) {
    case 'plaintext':
      return {
        label: '明文 / 结构化数据',
        color: '#10b981',
        badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
      };
    case 'compressed':
      return {
        label: '压缩数据 / 代码段',
        color: '#f59e0b',
        badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      };
    case 'encrypted':
      return {
        label: '高熵 / 疑似加密',
        color: '#f43f5e',
        badgeClass: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
      };
    default:
      return {
        label: cls || '未知',
        color: '#38bdf8',
        badgeClass: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
      };
  }
}

export const PIPELINE_STAGES: Array<{ id: string; label: string; short: string }> = [
  { id: 'hashing', label: '哈希计算', short: '哈希' },
  { id: 'static_analysis', label: '熵值与魔数', short: '静态分析' },
  { id: 'pre_decrypt', label: '伪加密修复', short: '预解密' },
  { id: 'decrypt', label: '厂商解密', short: '解密' },
  { id: 'extract', label: '递归解包', short: '解包' },
  { id: 'indexing', label: '文件索引', short: '索引' },
];

export const VENDOR_HINTS: Array<{ value: string; label: string }> = [
  { value: 'auto', label: '自动识别 (Auto)' },
  { value: 'dlink', label: 'D-Link (SHRS / encrpted_img)' },
  { value: 'hikvision', label: 'Hikvision 海康威视 (digicap.dav)' },
  { value: 'dahua', label: 'Dahua 大华 (DH->PK / DHI)' },
  { value: 'buffalo', label: 'Buffalo 巴法络' },
  { value: 'zyxel', label: 'ZyXEL 合勤' },
  { value: 'draytek', label: 'DrayTek 居易' },
  { value: 'xiaomi', label: 'Xiaomi 小米 (UBI / FIT)' },
  { value: 'tplink', label: 'TP-Link (SafeLoader)' },
  { value: 'netgear', label: 'Netgear 网件 (CHK / TRX)' },
  { value: 'asus', label: 'ASUS 华硕 (TRX / Firmware)' },
  { value: 'qnap', label: 'QNAP 威联通 (PC1)' },
  { value: 'synology', label: 'Synology 群晖 (PAT)' },
  { value: 'fortios', label: 'FortiOS 飞塔' },
  { value: 'unitree', label: 'Unitree 宇树' },
  { value: 'dji', label: 'DJI 大疆' },
  { value: 'hiwifi', label: 'HiWiFi 极路由 (XOR 0xFF)' },
  { value: 'tenda', label: 'Tenda 腾达' },
];

export const CONFIG_VENDOR_HINTS: Array<{ value: string; label: string }> = [
  { value: 'auto', label: '自动识别 (Auto)' },
  { value: 'tplink', label: 'TP-Link (conf.bin / DES-ECB)' },
  { value: 'zte', label: 'ZTE 中兴 (config.bin / ZCFG)' },
  { value: 'huawei', label: 'Huawei 华为 (hw_ctree.xml)' },
  { value: 'netgear', label: 'Netgear 网件 (CFG)' },
  { value: 'dlink', label: 'D-Link (config.bin / AES)' },
  { value: 'asus', label: 'ASUS 华硕 (Settings.CFG)' },
  { value: 'zyxel', label: 'ZyXEL 合勤 (rom-0)' },
  { value: 'hikvision', label: 'Hikvision 海康威视 (configurationFile)' },
  { value: 'cisco', label: 'Cisco Type 7 / Juniper $9$' },
  { value: 'generic', label: '通用 (zlib / Base64 / XOR / gzip)' },
];
