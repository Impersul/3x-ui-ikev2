import { z } from 'zod';

// The three DNS-tunnel engines one dnstunnel inbound can serve on a single
// delegated zone / port 53 listener. Inbound settings carry the defaults;
// each client can narrow which engines it may use.
export const DNSTUNNEL_ENGINES = ['soar', 'cotten', 'masterdns'] as const;
export type DnstunnelEngine = (typeof DNSTUNNEL_ENGINES)[number];

// Soar profile tuning. soarCountry scopes the resolver discovery baked
// into generated Soar profiles (IR for Iranian networks, GLOBAL
// otherwise); soarPreset trades stability on strict operators (smaller
// query names/answers) against speed. Inbounds saved before these fields
// existed parse to the IR/stability defaults.
export const DNSTUNNEL_SOAR_COUNTRIES = ['IR', 'GLOBAL'] as const;
export type DnstunnelSoarCountry = (typeof DNSTUNNEL_SOAR_COUNTRIES)[number];

export const DNSTUNNEL_SOAR_PRESETS = ['stability', 'balanced', 'performance'] as const;
export type DnstunnelSoarPreset = (typeof DNSTUNNEL_SOAR_PRESETS)[number];

export const DnstunnelEnginesSchema = z.object({
  soar: z.boolean().default(true),
  cotten: z.boolean().default(true),
  masterdns: z.boolean().default(true),
});
export type DnstunnelEngines = z.infer<typeof DnstunnelEnginesSchema>;

// A DNS Tunnel client: the shared model.Client fields plus
// dnstunnelRotate, the profile generation counter the backend bumps when a
// client's profiles are rotated (all three old profiles stop working), and
// the per-client engine selection. `id`/`password` are kept for parity with
// the shared client record but are not used by the engines — the generated
// per-engine profile links are the credentials.
export const DnstunnelClientSchema = z.object({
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
  dnstunnelRotate: z.number().int().min(0).default(0),
  engines: DnstunnelEnginesSchema.default({ soar: true, cotten: true, masterdns: true }),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type DnstunnelClient = z.infer<typeof DnstunnelClientSchema>;

// DNS Tunnel inbound, served by the host DNS-tunnel daemon (Soar +
// CottenDNS + MasterDNS engines) rather than Xray, so it has no stream
// settings. baseZone is the delegated zone the tunnel queries live under
// (NS-delegated to nameserverHost, whose A record points at this server).
// resolvers are the upstream DNS servers the daemon forwards non-tunnel
// queries to; allowPorts/allowPrivate bound what tunnel clients may reach
// through the server. maxSessions is the Soar session limit;
// cottenMaxSessions/masterdnsMaxSessions bound the other engines
// (MasterDNS session IDs are one byte, so at most 255).
export const DnstunnelInboundSettingsSchema = z.object({
  baseZone: z.string().default(''),
  nameserverHost: z.string().default(''),
  resolvers: z.array(z.string()).default(['1.1.1.1', '8.8.8.8']),
  allowPorts: z.array(z.number().int().min(1).max(65535)).default([80, 443]),
  allowPrivate: z.boolean().default(false),
  engines: DnstunnelEnginesSchema.default({ soar: true, cotten: true, masterdns: true }),
  soarCountry: z.enum(DNSTUNNEL_SOAR_COUNTRIES).default('IR'),
  soarPreset: z.enum(DNSTUNNEL_SOAR_PRESETS).default('stability'),
  maxSessions: z.number().int().min(0).default(1024),
  cottenMaxSessions: z.number().int().min(0).default(64),
  masterdnsMaxSessions: z.number().int().min(0).max(255).default(64),
  maxStreams: z.number().int().min(0).default(128),
  clients: z.array(DnstunnelClientSchema).default([]),
});
export type DnstunnelInboundSettings = z.infer<typeof DnstunnelInboundSettingsSchema>;
