import { z } from 'zod';

export const VlessReverseSpecSchema = z.looseObject({
  name: z.string(),
  role: z.string(),
  reversePort: z.number(),
  userPort: z.number(),
  transport: z.string(),
  entryHost: z.string(),
  reverseAddress: z.string().optional(),
  reverseSni: z.string().optional(),
  userAddress: z.string().optional(),
  userSni: z.string().optional(),
  userHost: z.string().optional(),
  path: z.string().optional(),
  certFile: z.string().optional(),
  keyFile: z.string().optional(),
  sslDomain: z.string().optional(),
  sslMethod: z.enum(['existing', 'arvan', 'manual', 'import', 'paste']).optional(),
  sslEmail: z.string().optional(),
  certExpiry: z.number().optional(),
  certIssuer: z.string().optional(),
  reverseTag: z.string(),
  reverseInboundId: z.number().optional(),
  userInboundId: z.number().optional(),
});

export const VlessReverseStatusSchema = z.looseObject({
  healthy: z.boolean(),
  detail: z.string(),
  service: z.string(),
});

export const VlessReverseRecordSchema = z.looseObject({
  id: z.number(),
  name: z.string(),
  enabled: z.boolean(),
  spec: VlessReverseSpecSchema,
  status: VlessReverseStatusSchema.optional(),
});

export const VlessReverseListSchema = z.array(VlessReverseRecordSchema);
export const VlessReverseEnvSchema = z.looseObject({
  suggestedReversePort: z.number(),
  suggestedUserPort: z.number(),
  usedPorts: z.record(z.string(), z.string()),
});

export type VlessReverseSpec = z.infer<typeof VlessReverseSpecSchema>;
export type VlessReverseRecord = z.infer<typeof VlessReverseRecordSchema>;
export type VlessReverseEnv = z.infer<typeof VlessReverseEnvSchema>;
export type VlessReverseSecret = Record<string, string>;
