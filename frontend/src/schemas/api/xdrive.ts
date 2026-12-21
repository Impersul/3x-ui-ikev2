import { z } from 'zod';

export const XdriveSpecSchema = z.looseObject({
  name: z.string(),
  role: z.string(),
  folderId: z.string().optional(),
  eagerWindowMs: z.number().optional(),
  alpn: z.string().optional(),
  address: z.string().optional(),
  serverName: z.string().optional(),
  xmux: z.record(z.string(), z.unknown()).optional(),
  exitPort: z.number().optional(),
  forwardListen: z.number().optional(),
  targetHost: z.string().optional(),
  targetPort: z.number().optional(),
  exitInboundId: z.number().optional(),
  forwardInboundId: z.number().optional(),
});

export const XdriveStatusSchema = z.looseObject({
  healthy: z.boolean(),
  detail: z.string().optional(),
  service: z.string(),
});

export const XdriveRecordSchema = z.looseObject({
  id: z.number(),
  name: z.string(),
  enabled: z.boolean(),
  spec: XdriveSpecSchema,
  status: XdriveStatusSchema.optional(),
  hasSecrets: z.boolean().optional(),
  xrayVersion: z.string().optional(),
  xrayOk: z.boolean().optional(),
});

export const XdriveListSchema = z.array(XdriveRecordSchema);

export const XdriveEnvSchema = z.looseObject({
  suggestedForwardPort: z.number(),
  suggestedExitPort: z.number(),
  usedPorts: z.record(z.string(), z.string()).optional(),
  xrayVersion: z.string().optional(),
  xrayOk: z.boolean(),
  xrayDetail: z.string().optional(),
  minXrayVersion: z.string().optional(),
});

export const XdriveTestCredentialsSchema = z.looseObject({
  ok: z.boolean(),
  folderName: z.string().optional(),
  detail: z.string().optional(),
});

export const XdrivePcConfigSchema = z.looseObject({
  fileName: z.string(),
  content: z.string(),
  instructions: z.string(),
});

export type XdriveSpec = z.infer<typeof XdriveSpecSchema>;
export type XdriveRecord = z.infer<typeof XdriveRecordSchema>;
export type XdriveEnv = z.infer<typeof XdriveEnvSchema>;
export type XdriveTestCredentials = z.infer<typeof XdriveTestCredentialsSchema>;
export type XdrivePcConfig = z.infer<typeof XdrivePcConfigSchema>;
