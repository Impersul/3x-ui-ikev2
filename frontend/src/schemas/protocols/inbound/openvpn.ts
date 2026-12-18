import { z } from 'zod';

export const OPENVPN_CIPHERS = [
  'AES-256-GCM',
  'AES-128-GCM',
  'AES-256-CBC',
  'CHACHA20-POLY1305',
] as const;
export const OPENVPN_AUTH_DIGESTS = ['SHA256', 'SHA384', 'SHA512'] as const;

// An OpenVPN client: `id` is the username and `password` the secret the
// OpenVPN daemon checks (auth-user-pass), mirroring the shared
// model.Client fields.
export const OpenvpnClientSchema = z.object({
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
export type OpenvpnClient = z.infer<typeof OpenvpnClientSchema>;

// OpenVPN inbound, served by the host OpenVPN daemon rather than Xray, so it
// has no stream settings. serverAddress is the host clients dial; it is
// written into the per-client .ovpn profile the backend generates on demand.
// listenAddress empty means the daemon listens on all interfaces.
export const OpenvpnInboundSettingsSchema = z.object({
  serverAddress: z.string().default(''),
  listenAddress: z.string().default(''),
  transport: z.enum(['tcp', 'udp']).default('tcp'),
  poolCIDR: z.string().default('10.8.0.0/24'),
  dnsServers: z.array(z.string()).default(['1.1.1.1', '8.8.8.8']),
  cipher: z.enum(OPENVPN_CIPHERS).default('AES-256-GCM'),
  authDigest: z.enum(OPENVPN_AUTH_DIGESTS).default('SHA256'),
  duplicateCn: z.boolean().default(true),
  maxSessionsPerUser: z.number().int().min(0).default(2),
  keepalivePing: z.number().int().min(0).default(10),
  keepaliveTimeout: z.number().int().min(0).default(120),
  tunnelMode: z.enum(['full', 'split']).default('full'),
  splitNetworks: z.array(z.string()).default([]),
  clients: z.array(OpenvpnClientSchema).default([]),
});
export type OpenvpnInboundSettings = z.infer<typeof OpenvpnInboundSettingsSchema>;
