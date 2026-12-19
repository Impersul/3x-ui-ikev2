import { z } from 'zod';

export const GooseDeploymentSchema = z.looseObject({
  id: z.string(),
  account: z.string().optional(),
});

export const GooseSpecSchema = z.looseObject({
  name: z.string(),
  role: z.string(),
  publicAddress: z.string().optional(),
  serverPort: z.number().optional(),
  socksPort: z.number().optional(),
  forwardListen: z.number().optional(),
  forwardTarget: z.string().optional(),
  googleHost: z.string().optional(),
  snis: z.array(z.string()).optional(),
  deployments: z.array(GooseDeploymentSchema).optional(),
  coalesceMs: z.number().optional(),
  idleSlots: z.number().optional(),
  upstreamProxy: z.string().optional(),
});

export const GooseStatusSchema = z.looseObject({
  service: z.string(),
  installed: z.boolean(),
  healthy: z.boolean(),
  detail: z.string().optional(),
  forwardState: z.string().optional(),
  statsLine: z.string().optional(),
});

export const GooseRecordSchema = z.looseObject({
  id: z.number(),
  name: z.string(),
  enabled: z.boolean(),
  spec: GooseSpecSchema,
  status: GooseStatusSchema.optional(),
});

export const GooseListSchema = z.array(GooseRecordSchema);

export const GooseEnvSchema = z.looseObject({
  clientInstalled: z.boolean(),
  serverInstalled: z.boolean(),
  version: z.string().optional(),
  pinned: z.string(),
});

export const GoosePCConfigSchema = z.looseObject({
  filename: z.string(),
  config: z.string(),
  socksPort: z.number(),
  version: z.string(),
});

export type GoosePCConfig = z.infer<typeof GoosePCConfigSchema>;
export type GooseSpec = z.infer<typeof GooseSpecSchema>;
export type GooseRecord = z.infer<typeof GooseRecordSchema>;
export type GooseEnv = z.infer<typeof GooseEnvSchema>;
