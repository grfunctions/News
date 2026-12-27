import { GoogleGenAI } from '@google/genai';
import type { AttemptEntry } from '../shared/types.ts';
import { getServerKeySlots, type PipelineConfig } from './config.ts';

export interface FallbackExecutionResult<T> {
  data: T;
  model: string;
  keySlot: string;
  usedRerun: boolean;
  attemptCount: number;
}

function classifyError(err: unknown): {
  status: AttemptEntry['status'];
  httpCode?: number;
  message: string;
} {
  const errObj = err as { status?: number; code?: number; message?: string };
  const message = String(errObj?.message || err || 'Unknown error').slice(0, 320);
  const lower = message.toLowerCase();
  const code = typeof errObj?.status === 'number' ? errObj.status : typeof errObj?.code === 'number' ? errObj.code : undefined;

  if (code === 429 || lower.includes('resource_exhausted') || lower.includes('quota')) {
    return { status: 'quota_exhausted', httpCode: code ?? 429, message };
  }
  if (lower.includes('rate') || lower.includes('too many requests')) {
    return { status: 'rate_limited', httpCode: code, message };
  }
  return { status: 'error', httpCode: code, message };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface AttemptProgressInfo {
  agent: string;
  taskLabel: string;
  model: string;
  keySlot: string;
  pass: 'initial' | 'rerun';
  attemptIndex: number;
  totalPerPass: number;
}

export class GeminiFallbackMatrix {
  private readonly config: PipelineConfig;
  public readonly attempts: AttemptEntry[] = [];
  public rerunTriggered = false;

  constructor(config: PipelineConfig) {
    this.config = config;
  }

  private getMatrixOrder(): Array<{ model: string; slot: string; apiKey: string; configured: boolean }> {
    const keySlots = getServerKeySlots(this.config);
    const models = this.config.fallbackModels;
    const pairs: Array<{ model: string; slot: string; apiKey: string; configured: boolean }> = [];

    if (this.config.fallbackOrder === 'model-first') {
      for (const k of keySlots) {
        for (const model of models) {
          pairs.push({ model, ...k });
        }
      }
    } else {
      for (const model of models) {
        for (const k of keySlots) {
          pairs.push({ model, ...k });
        }
      }
    }
    return pairs;
  }

  async executeStructured<T>(params: {
    agent: string;
    taskLabel: string;
    systemInstruction: string;
    prompt: string;
    schema: Record<string, unknown>;
    onAttempt?: (info: AttemptProgressInfo) => void;
    shouldCancel?: () => boolean;
  }): Promise<FallbackExecutionResult<T>> {
    const pairs = this.getMatrixOrder();
    const totalPerPass = pairs.length;
    const timeoutMs = Math.max(5000, Math.min(this.config.aiTimeoutMs ?? 20000, 90000));
    const passes: Array<'initial' | 'rerun'> = this.config.rerunOnExhaustion
      ? ['initial', 'rerun']
      : ['initial'];

    let localAttemptIndex = 0;
    let lastError = 'All 3x3 model/key slots exhausted.';

    for (const pass of passes) {
      if (params.shouldCancel?.()) {
        throw new Error('Cancelled by user.');
      }

      if (pass === 'rerun') {
        this.rerunTriggered = true;
        await sleep(this.config.rerunDelayMs);
      }

      for (let i = 0; i < pairs.length; i += 1) {
        if (params.shouldCancel?.()) {
          throw new Error('Cancelled by user.');
        }

        const pair = pairs[i];
        localAttemptIndex += 1;
        const started = Date.now();
        const timestamp = new Date().toISOString();

        params.onAttempt?.({
          agent: params.agent,
          taskLabel: params.taskLabel,
          model: pair.model,
          keySlot: pair.slot,
          pass,
          attemptIndex: i + 1,
          totalPerPass,
        });

        if (!pair.configured) {
          this.attempts.push({
            id: `${params.agent}-${this.attempts.length + 1}`,
            agent: params.agent,
            taskLabel: params.taskLabel,
            model: pair.model,
            keySlot: pair.slot,
            pass,
            attemptIndex: localAttemptIndex,
            status: 'skipped_unconfigured',
            error: 'Server environment variable for this key slot is not configured.',
            durationMs: 0,
            timestamp,
          });
          continue;
        }

        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const ai = new GoogleGenAI({
            apiKey: pair.apiKey,
            httpOptions: {
              headers: { 'User-Agent': 'aistudio-build' },
              timeout: timeoutMs,
            },
          });

          const thinkingLevel = pair.model === 'gemini-3.5-flash-lite' ? 'minimal' : 'low';

          const callPromise = ai.interactions.create({
            model: pair.model,
            input: params.prompt,
            system_instruction: params.systemInstruction,
            generation_config: { thinking_level: thinkingLevel },
            store: false,
            response_format: {
              type: 'text',
              mime_type: 'application/json',
              schema: params.schema,
            },
          });

          const timeoutPromise = new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              reject(new Error(`Attempt timed out after ${Math.round(timeoutMs / 1000)}s`));
            }, timeoutMs + 1500);
          });

          const interaction = await Promise.race([callPromise, timeoutPromise]);
          if (timer) clearTimeout(timer);

          const rawText = interaction.output_text?.trim();
          if (!rawText) {
            throw new Error('Model returned an empty JSON response.');
          }

          const parsed = JSON.parse(rawText) as T;
          this.attempts.push({
            id: `${params.agent}-${this.attempts.length + 1}`,
            agent: params.agent,
            taskLabel: params.taskLabel,
            model: pair.model,
            keySlot: pair.slot,
            pass,
            attemptIndex: localAttemptIndex,
            status: 'succeeded',
            httpCode: 200,
            durationMs: Date.now() - started,
            timestamp,
          });

          return {
            data: parsed,
            model: pair.model,
            keySlot: pair.slot,
            usedRerun: pass === 'rerun',
            attemptCount: localAttemptIndex,
          };
        } catch (err) {
          if (timer) clearTimeout(timer);
          const info = classifyError(err);
          lastError = info.message;
          this.attempts.push({
            id: `${params.agent}-${this.attempts.length + 1}`,
            agent: params.agent,
            taskLabel: params.taskLabel,
            model: pair.model,
            keySlot: pair.slot,
            pass,
            attemptIndex: localAttemptIndex,
            status: info.status,
            httpCode: info.httpCode,
            error: info.message,
            durationMs: Date.now() - started,
            timestamp,
          });
        }
      }
    }

    throw new Error(`${params.taskLabel} failed after 3x3 attempts + rerun: ${lastError}`);
  }
}
