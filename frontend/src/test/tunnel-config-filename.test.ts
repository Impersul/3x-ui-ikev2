import { describe, expect, it } from 'vitest';

import { formatTunnelConfigMeta, tunnelConfigFileName } from '@/lib/inbounds/label';

// WireGuard/AmneziaWG apps derive the tunnel name from the .conf filename
// stem and reject stems over 15 chars or outside [A-Za-z0-9_=+.-]
// ("Unable to import tunnel: invalid name").
const VALID_TUNNEL_FILE = /^[A-Za-z0-9_=+.-]{1,15}\.conf$/;

describe('tunnelConfigFileName', () => {
  it('keeps a short already-valid client name unchanged', () => {
    expect(tunnelConfigFileName('alice')).toBe('alice.conf');
    expect(tunnelConfigFileName('bob-phone_2')).toBe('bob-phone_2.conf');
    expect(tunnelConfigFileName('fifteenchars123')).toBe('fifteenchars123.conf');
  });

  it('sanitizes email addresses instead of using them raw', () => {
    const name = tunnelConfigFileName('john.doe@example.com');
    expect(name).toMatch(VALID_TUNNEL_FILE);
    expect(name.startsWith('john.doe-')).toBe(true);
    expect(name).not.toContain('@');
  });

  it('handles spaces, parentheses and other invalid characters', () => {
    for (const email of ['john doe (phone)', 'user+tag@x.io', 'a/b\\c:d', '!!!', '']) {
      expect(tunnelConfigFileName(email)).toMatch(VALID_TUNNEL_FILE);
    }
  });

  it('truncates long names to the 15-char stem limit', () => {
    const name = tunnelConfigFileName('averyverylongclientname');
    expect(name).toMatch(VALID_TUNNEL_FILE);
    expect(name.replace(/\.conf$/, '')).toHaveLength(15);
  });

  it('is stable for the same identity and distinct across identities', () => {
    expect(tunnelConfigFileName('alice@example.com')).toBe(
      tunnelConfigFileName('alice@example.com'),
    );
    expect(tunnelConfigFileName('alice@example.com')).not.toBe(
      tunnelConfigFileName('alice@other.example.com'),
    );
    expect(tunnelConfigFileName('averyverylongclientname1')).not.toBe(
      tunnelConfigFileName('averyverylongclientname2'),
    );
  });

  it('distinguisher (host/device) changes the name but stays valid', () => {
    const a = tunnelConfigFileName('alice', 'wg-edge.example.com:443');
    const b = tunnelConfigFileName('alice', 'wg-edge2.example.com:51820');
    const device = tunnelConfigFileName('alice', 'device:phone-1');
    for (const name of [a, b, device]) expect(name).toMatch(VALID_TUNNEL_FILE);
    expect(new Set([a, b, device, 'alice.conf']).size).toBe(4);
  });
});

describe('formatTunnelConfigMeta fileName', () => {
  it('never emits an invalid tunnel name for multi-host configs', () => {
    const inbound = { id: 7, remark: 'wg' };
    const a = formatTunnelConfigMeta(inbound, 'alice@example.com', 2, 'edge.example.com:443');
    const b = formatTunnelConfigMeta(inbound, 'alice@example.com', 2, 'edge2.example.com:51820');
    expect(a.fileName).toMatch(VALID_TUNNEL_FILE);
    expect(b.fileName).toMatch(VALID_TUNNEL_FILE);
    expect(a.fileName).not.toBe(b.fileName);
  });

  it('keeps device downloads within the limit and distinct from primary', () => {
    const inbound = { id: 7, remark: 'wg' };
    const primary = formatTunnelConfigMeta(inbound, 'alice@example.com', 1, '', 'primary');
    const phone = formatTunnelConfigMeta(inbound, 'alice@example.com', 1, '', 'device-abc123');
    const tablet = formatTunnelConfigMeta(inbound, 'alice@example.com', 1, '', 'device-def456');
    for (const meta of [primary, phone, tablet]) {
      expect(meta.fileName).toMatch(VALID_TUNNEL_FILE);
    }
    expect(new Set([primary.fileName, phone.fileName, tablet.fileName]).size).toBe(3);
  });
});
