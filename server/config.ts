import fs from 'node:fs';
import path from 'node:path';
import type { FeedConfig } from '../shared/types.ts';

export interface PipelineConfig {
  defaultHours: number;
  maxHours: number;
  retentionDays: number;
  prebuiltWindows: number[];
  fallbackModels: string[];
  apiKeyEnvVars: string[];
  fallbackOrder: 'key-first' | 'model-first';
  rerunOnExhaustion: boolean;
  rerunDelayMs: number;
  aiTimeoutMs?: number;
  requestTimeoutSeconds: number;
  maxArticlesPerFeed: number;
  userAgent: string;
  feeds: FeedConfig[];
  cveSchema: Record<string, unknown>;
  articleSchema: Record<string, unknown>;
}

export const ROOT_DIR = path.resolve(process.cwd());
export const CONFIG_PATH = path.join(ROOT_DIR, 'config', 'pipeline.config.json');
export const DATA_DIR = path.join(ROOT_DIR, 'data');

export function loadPipelineConfig(): PipelineConfig {
  const raw = fs.readFileSync(CONFIG_PATH, 'utf-8');
  return JSON.parse(raw) as PipelineConfig;
}

export interface KeySlotStatus {
  slot: string;
  configured: boolean;
}

export function getPublicKeySlots(config: PipelineConfig): KeySlotStatus[] {
  return config.apiKeyEnvVars.map((envVar, idx) => ({
    slot: `KEY_${idx + 1}`,
    configured: Boolean((process.env[envVar] || '').trim()),
  }));
}

export function getServerKeySlots(config: PipelineConfig): Array<{ slot: string; apiKey: string; configured: boolean }> {
  return config.apiKeyEnvVars.map((envVar, idx) => {
    const apiKey = (process.env[envVar] || '').trim();
    return {
      slot: `KEY_${idx + 1}`,
      apiKey,
      configured: apiKey.length > 0,
    };
  });
}

export function getSafeDefaultHours(config: PipelineConfig): number {
  const fromEnv = Number(process.env.DEFAULT_LOOKBACK_HOURS);
  if (Number.isFinite(fromEnv) && fromEnv >= 0.5 && fromEnv <= config.maxHours) {
    return fromEnv;
  }
  return config.defaultHours;
}
