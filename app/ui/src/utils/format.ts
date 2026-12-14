import type { TFunction } from 'i18next';
import { isCommandError } from '../types';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(gb >= 100 ? 1 : 2)} GB`;
}

export function formatTimeHMS(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    const match = iso.match(/\d{2}:\d{2}:\d{2}/);
    return match ? match[0] : iso;
  }
  const h = String(date.getHours()).padStart(2, '0');
  const m = String(date.getMinutes()).padStart(2, '0');
  const s = String(date.getSeconds()).padStart(2, '0');
  return `${h}:${m}:${s}`;
}

export function exeBasename(exePath: string): string {
  const parts = exePath.split(/[\\/]/);
  return parts[parts.length - 1] || exePath;
}

export function normalizeExeKey(exePath: string): string {
  return exePath.trim().replace(/^\\\\\?\\/, '').replace(/\//g, '\\').toLowerCase();
}

export function formatCommandError(err: unknown, t: TFunction): string {
  if (isCommandError(err)) {
    return t(`errors.${err.code}`, { defaultValue: err.message, message: err.message });
  }
  return err instanceof Error ? err.message : String(err);
}
