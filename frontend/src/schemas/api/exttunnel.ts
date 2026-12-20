import { z } from 'zod';

export const ExtForwardSchema = z.looseObject({
  listen: z.number(),
  target: z.number(),
  udp: z.boolean().optional(),
  both: z.boolean().optional(),
});

export const ExtSpecSchema = z.looseObject({
  kind: z.string(),
  name: z.string(),
  role: z.string(),
  peerHost: z.string().optional(),
  carrierPort: z.number().optional(),
  transports: z.array(z.string()).optional(),
  reverse: z.boolean().optional(),
  bondMode: z.string().optional(),
  lanes: z.number().optional(),
  resume: z.boolean().optional(),
  sni: z.string().optional(),
  wsPath: z.string().optional(),
  fakeSni: z.string().optional(),
  udpDns: z.boolean().optional(),
  ech: z.string().optional(),
  forwards: z.array(ExtForwardSchema).optional(),
  metricsPort: z.number().optional(),
  maxMbps: z.number().optional(),
  encryptionOff: z.boolean().optional(),
});

export const ExtStatusSchema = z.looseObject({
  service: z.string(),
  installed: z.boolean(),
  healthy: z.boolean(),
  detail: z.string().optional(),
  ramMb: z.number().optional(),
  cpuPct: z.number().optional(),
  lanesUp: z.number().optional(),
  lanesWant: z.number().optional(),
});

export const ExtRecordSchema = z.looseObject({
  id: z.number(),
  kind: z.string(),
  name: z.string(),
  enabled: z.boolean(),
  spec: ExtSpecSchema,
  status: ExtStatusSchema.optional(),
});

export const ExtListSchema = z.array(ExtRecordSchema);
export const ExtEnvSchema = z.looseObject({
  installed: z.boolean(),
  version: z.string().optional(),
  pinned: z.string(),
  transports: z.array(z.string()),
});

export type ExtSpec = z.infer<typeof ExtSpecSchema>;
export type ExtRecord = z.infer<typeof ExtRecordSchema>;
export type ExtEnv = z.infer<typeof ExtEnvSchema>;
export type ExtSecret = Record<string, string>;
