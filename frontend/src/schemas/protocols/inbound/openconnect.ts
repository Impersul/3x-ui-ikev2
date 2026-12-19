import { z } from 'zod';

// An OpenConnect client: `id` is the username and `password` the secret
// ocserv checks against its hashed passwd file, mirroring the shared
// model.Client fields.
export const OpenconnectClientSchema = z.object({
  id: z.string().min(1),
  password: z.string().min(1),
  email: z.string().min(1),
  limitIp: z.number().int().min(0).default(0),
  totalGB: z.number().int().min(0).default(0),
  expiryTime: z.number().int().default(0),
  enable: z.boolean().default(true),
  tgId: z
    .union([z.number(), z.string()])
    .transform((v) => Number(v) || 0)
    .default(0),
  subId: z.string().default(''),
  comment: z.string().default(''),
  reset: z.number().int().min(0).default(0),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type OpenconnectClient = z.infer<typeof OpenconnectClientSchema>;

// OpenConnect inbound, served by the host ocserv daemon (Cisco
// AnyConnect compatible) rather than Xray, so it has no stream
// settings. serverAddress is the host clients type into AnyConnect
// (with :port when the port is not 443). certMode 'auto' generates a
// panel CA + server cert (AnyConnect warns); 'custom' points at an
// existing trusted domain cert/key on the server.
export const OpenconnectInboundSettingsSchema = z.object({
  serverAddress: z.string().default(''),
  listenAddress: z.string().default(''),
  poolCIDR: z.string().default('10.9.0.0/24'),
  dnsServers: z.array(z.string()).default(['1.1.1.1', '8.8.8.8']),
  tunnelMode: z.enum(['full', 'split']).default('full'),
  splitNetworks: z.array(z.string()).default([]),
  maxSessionsPerUser: z.number().int().min(0).default(2),
  mtu: z.number().int().min(0).default(0),
  keepalive: z.number().int().min(0).default(60),
  dpd: z.number().int().min(0).default(90),
  dtls: z.boolean().default(true),
  certMode: z.enum(['auto', 'custom']).default('auto'),
  certFile: z.string().default(''),
  keyFile: z.string().default(''),
  caCertFile: z.string().default(''),
  banner: z.string().default(''),
  clients: z.array(OpenconnectClientSchema).default([]),
});
export type OpenconnectInboundSettings = z.infer<typeof OpenconnectInboundSettingsSchema>;
