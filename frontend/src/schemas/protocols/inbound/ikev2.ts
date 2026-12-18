import { z } from 'zod';

export const IKEV2_DEFAULT_IKE_PROPOSALS =
  'aes256gcm16-prfsha384-ecp384,aes128gcm16-prfsha256-curve25519,chacha20poly1305-prfsha256-curve25519,aes256-sha256-modp2048,aes128-sha256-modp2048';
export const IKEV2_DEFAULT_ESP_PROPOSALS =
  'aes256gcm16-ecp384,aes128gcm16-curve25519,chacha20poly1305-curve25519,aes256-sha256-modp2048,aes128-sha256';

// An IKEv2 client: `id` is the EAP username and `password` the EAP secret
// strongSwan checks (EAP-MSCHAPv2), mirroring the shared model.Client fields.
export const Ikev2ClientSchema = z.object({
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
export type Ikev2Client = z.infer<typeof Ikev2ClientSchema>;

// IKEv2 inbound, served by the host strongSwan daemon rather than Xray, so it
// has no stream settings. serverAddress is the certificate identity clients
// dial; the backend generates the CA/server cert for it on save.
export const Ikev2InboundSettingsSchema = z.object({
  serverAddress: z.string().default(''),
  listenAddress: z.string().default('%any'),
  poolCIDR: z.string().default('10.10.10.0/24'),
  dnsServers: z.array(z.string()).default(['1.1.1.1', '8.8.8.8']),
  eapMethod: z.string().default('eap-mschapv2'),
  maxSessionsPerUser: z.number().int().min(0).default(2),
  clientMtu: z.number().int().min(576).max(9000).default(1400),
  mssClamp: z.number().int().min(0).max(9000).default(1360),
  ikeProposals: z.string().default(IKEV2_DEFAULT_IKE_PROPOSALS),
  espProposals: z.string().default(IKEV2_DEFAULT_ESP_PROPOSALS),
  dpdDelay: z.string().default('30s'),
  dpdTimeout: z.string().default('120s'),
  ikeRekeyTime: z.string().default('4h'),
  childRekeyTime: z.string().default('1h'),
  fragmentation: z.boolean().default(true),
  mobike: z.boolean().default(true),
  forceUdpEncap: z.boolean().default(true),
  tunnelMode: z.enum(['full', 'split']).default('full'),
  splitNetworks: z.array(z.string()).default([]),
  clients: z.array(Ikev2ClientSchema).default([]),
});
export type Ikev2InboundSettings = z.infer<typeof Ikev2InboundSettingsSchema>;
