import { z } from 'zod';

export const TUNNEL_TRANSPORTS = [
  'tcp',
  'ipv6',
  'wss',
  'ws',
  'xhttps',
  'xhttp',
  'https',
  'http',
  'kcp',
  'fec-udp',
  'fec-raw',
  'game',
  'raw-tun',
  'parallax',
  'mirage',
] as const;

export const CarrierSchema = z.looseObject({
  transport: z.string(),
  port: z.number(),
  enabled: z.boolean(),
  peerHost: z.string().optional(),
  cdnHost: z.string().optional(),
  listenIp: z.string().optional(),
  httpPath: z.string().optional(),
  sni: z.string().optional(),
  xhttpMode: z.string().optional(),
  parallaxMode: z.string().optional(),
  ipv6: z.boolean().optional(),
  tlsFragment: z.boolean().optional(),
  gameMode: z.boolean().optional(),
  gamePort: z.number().optional(),
  gameCopies: z.number().optional(),
  gamePeerIp: z.string().optional(),
  rawProfile: z.string().optional(),
  rawPeerIp: z.string().optional(),
  rawLocalIp: z.string().optional(),
  rawInterface: z.string().optional(),
  proto58: z.boolean().optional(),
  spoofSrcIp: z.string().optional(),
  spoofDstIp: z.string().optional(),
  lowDelay: z.boolean().optional(),
  fecPacer: z.boolean().optional(),
  hopFirst: z.number().optional(),
  hopLast: z.number().optional(),
});

export const ForwardSchema = z.looseObject({
  listen: z.number(),
  target: z.string(),
  protocol: z.string(),
  bindIp: z.string().optional(),
});

export const TunnelSpecSchema = z.looseObject({
  name: z.string(),
  role: z.string(),
  direction: z.string(),
  carry: z.string(),
  carriers: z.array(CarrierSchema),
  forwards: z.array(ForwardSchema).optional(),
  socksBind: z.string().optional(),
  allowedTargets: z.array(z.string()).optional(),
  tun: z
    .looseObject({
      name: z.string().optional(),
      address: z.string().optional(),
      peerAddress: z.string().optional(),
      mtu: z.number().optional(),
      forwardingPort: z.number().optional(),
    })
    .optional(),
  failover: z
    .looseObject({
      enabled: z.boolean(),
      returnAfterSec: z.number().optional(),
      downAfterSec: z.number().optional(),
      spread: z.boolean().optional(),
    })
    .optional(),
  publicAddress: z.string().optional(),
});

export const CarrierStatusSchema = z.looseObject({
  transport: z.string(),
  port: z.number(),
  state: z.string(),
  reason: z.string().optional(),
  active: z.boolean(),
  streams: z.number().optional(),
  capacityMbps: z.number().optional(),
});

export const TunnelStatusSchema = z.looseObject({
  name: z.string(),
  installed: z.boolean(),
  service: z.string(),
  connected: z.boolean(),
  sessions: z.number(),
  rttMs: z.number().optional(),
  switches: z.number().optional(),
  spread: z.boolean().optional(),
  carriers: z.array(CarrierStatusSchema),
  error: z.string().optional(),
});

export const TunnelRecordSchema = z.looseObject({
  id: z.number(),
  name: z.string(),
  enabled: z.boolean(),
  spec: TunnelSpecSchema,
  status: TunnelStatusSchema.optional(),
});

export const TunnelListSchema = z.array(TunnelRecordSchema);

export const TunnelEnvSchema = z.looseObject({
  installed: z.boolean(),
  version: z.string().optional(),
  pinned: z.string(),
});

export const CheckResultSchema = z.looseObject({
  transport: z.string(),
  direction: z.string().optional(),
  works: z.boolean(),
  pingMs: z.number().optional(),
  downMbps: z.number().optional(),
  upMbps: z.number().optional(),
  note: z.string().optional(),
});

export const CheckStateSchema = z.looseObject({
  running: z.boolean(),
  joinCode: z.string().optional(),
  progress: z.string().optional(),
  results: z.array(CheckResultSchema).optional(),
  error: z.string().optional(),
});

export type Carrier = z.infer<typeof CarrierSchema>;
export type Forward = z.infer<typeof ForwardSchema>;
export type TunnelSpec = z.infer<typeof TunnelSpecSchema>;
export type TunnelRecord = z.infer<typeof TunnelRecordSchema>;
export type TunnelEnv = z.infer<typeof TunnelEnvSchema>;
export type CheckState = z.infer<typeof CheckStateSchema>;
export type CheckResult = z.infer<typeof CheckResultSchema>;
