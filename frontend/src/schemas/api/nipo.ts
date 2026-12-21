import { z } from 'zod';

export const NipoUserSchema = z.looseObject({
  name: z.string(),
  limit: z.string().optional(),
  enabled: z.boolean().optional(),
});

export const NipoSpecSchema = z.looseObject({
  name: z.string(),
  role: z.string(),
  peerHost: z.string().optional(),
  serverPort: z.number().optional(),
  socksPort: z.number().optional(),
  forwardListen: z.number().optional(),
  forwardTarget: z.string().optional(),
  protocol: z.string().optional(),
  traffic: z.string().optional(),
  aesEnable: z.boolean().optional(),
  tlsEnable: z.boolean().optional(),
  tunnelEnable: z.boolean().optional(),
  connectionReuse: z.boolean().optional(),
  fakeUrls: z.array(z.string()).optional(),
  methods: z.array(z.string()).optional(),
  endPoints: z.array(z.string()).optional(),
  userAgent: z.string().optional(),
  httpVersion: z.string().optional(),
  pullTimeout: z.number().optional(),
  timeout: z.number().optional(),
  threads: z.number().optional(),
  users: z.array(NipoUserSchema).optional(),
  usageResetDay: z.number().optional(),
  tlsCertFile: z.string().optional(),
  tlsKeyFile: z.string().optional(),
});

export const NipoStatusSchema = z.looseObject({
  service: z.string(),
  installed: z.boolean(),
  healthy: z.boolean(),
  detail: z.string().optional(),
  forwardState: z.string().optional(),
  ramMb: z.number().optional(),
});

export const NipoRecordSchema = z.looseObject({
  id: z.number(),
  name: z.string(),
  enabled: z.boolean(),
  spec: NipoSpecSchema,
  status: NipoStatusSchema.optional(),
});

export const NipoListSchema = z.array(NipoRecordSchema);

export const NipoEnvSchema = z.looseObject({
  installed: z.boolean(),
  pinned: z.string(),
});

export const NipoExportSchema = z.looseObject({
  filename: z.string(),
  config: z.string(),
  shareUrl: z.string(),
  user: z.string(),
  serverIp: z.string(),
  agentPort: z.number(),
  version: z.string(),
});

export type NipoExport = z.infer<typeof NipoExportSchema>;
export type NipoSpec = z.infer<typeof NipoSpecSchema>;
export type NipoRecord = z.infer<typeof NipoRecordSchema>;
export type NipoEnv = z.infer<typeof NipoEnvSchema>;
