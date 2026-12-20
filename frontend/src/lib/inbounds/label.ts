/**
 * Display label for an inbound: the remark when one is set, otherwise the
 * inbound tag. Falls back to an empty string when neither is present.
 */
export function formatInboundLabel(tag?: string, remark?: string): string {
  const remarkText = (remark || '').trim();
  if (remarkText) return remarkText;
  return (tag || '').trim();
}

/**
 * WireGuard/AmneziaWG apps (Android especially) take the tunnel name from
 * the .conf filename stem and reject anything over 15 characters or with
 * characters outside [A-Za-z0-9_=+.-] ("Unable to import tunnel: invalid
 * name"). Client emails routinely break both rules, so the download name
 * is derived, never the raw email: a short already-valid name is kept
 * as-is, everything else becomes a sanitized head plus a stable hash of
 * the full identity (email + distinguisher) so distinct clients, hosts
 * and devices still get distinct, reproducible tunnel names.
 */
const TUNNEL_NAME_MAX = 15;
const TUNNEL_HASH_LEN = 6;

function sanitizeTunnelNamePart(raw: string): string {
  return raw.replace(/[^A-Za-z0-9_=+.-]+/g, '-').replace(/^[-._]+|[-._]+$/g, '');
}

function tunnelNameHash(raw: string): string {
  // FNV-1a 32-bit, rendered base36. Stability across releases matters
  // (re-importing the same config should land on the same tunnel name),
  // collision resistance beyond that does not.
  let hash = 0x811c9dc5;
  for (let i = 0; i < raw.length; i++) {
    hash ^= raw.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(36).padStart(TUNNEL_HASH_LEN, '0').slice(-TUNNEL_HASH_LEN);
}

export function tunnelConfigFileName(email?: string, distinguisher = ''): string {
  const rawEmail = (email || '').trim() || 'client';
  const localPart = rawEmail.split('@')[0] || rawEmail;
  const base = sanitizeTunnelNamePart(localPart) || 'client';
  if (!distinguisher && base === rawEmail && base.length <= TUNNEL_NAME_MAX) {
    return `${base}.conf`;
  }
  const hash = tunnelNameHash(`${rawEmail}\n${distinguisher}`);
  const head =
    base.slice(0, TUNNEL_NAME_MAX - TUNNEL_HASH_LEN - 1).replace(/[-._]+$/, '') || 'client';
  return `${head}-${hash}.conf`;
}

export function formatTunnelConfigMeta(
  inbound: { id?: number; tag?: string; remark?: string },
  email?: string,
  totalCount = 1,
  endpoint = '',
  deviceId = '',
): {
  label?: string;
  fileName: string;
  qrRemark: string;
} {
  const inboundName =
    formatInboundLabel(inbound.tag, inbound.remark) ||
    (inbound.id != null ? `inbound-${inbound.id}` : '');
  const name = [inboundName, endpoint].filter(Boolean).join(' - ');
  const label = totalCount > 1 ? name : undefined;
  const suffix = [
    inbound.remark || inbound.tag || (inbound.id != null ? `${inbound.id}` : ''),
    endpoint,
  ]
    .filter(Boolean)
    .join('-');
  const distinguisher = [
    totalCount > 1 ? suffix : '',
    deviceId && deviceId !== 'primary' ? `device:${deviceId}` : '',
  ]
    .filter(Boolean)
    .join('\n');
  const fileName = tunnelConfigFileName(email, distinguisher);
  const qrRemark = totalCount > 1 && name ? [name, email].filter(Boolean).join(' - ') : email || '';

  return { label, fileName, qrRemark };
}
