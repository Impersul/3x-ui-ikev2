import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import {
  VlessReverseEnvSchema,
  VlessReverseListSchema,
  VlessReverseSpecSchema,
  type VlessReverseEnv,
  type VlessReverseRecord,
  type VlessReverseSecret,
  type VlessReverseSpec,
} from '@/schemas/api/vlessreverse';

export type { VlessReverseEnv, VlessReverseRecord, VlessReverseSecret, VlessReverseSpec };

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };
const BASE = '/panel/api/vlessReverse';

export function useVlessReverseQuery() {
  const query = useQuery({
    queryKey: ['vlessReverse', 'list'],
    queryFn: async (): Promise<VlessReverseRecord[]> => {
      const msg = await HttpUtil.get(`${BASE}/list`, undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch profiles');
      const validated = parseMsg(msg, VlessReverseListSchema, 'vlessReverse/list');
      return Array.isArray(validated.obj) ? validated.obj : [];
    },
    refetchInterval: 10_000,
  });
  return { profiles: query.data ?? [], refetch: query.refetch };
}

export function useVlessReverseEnvQuery() {
  return useQuery({
    queryKey: ['vlessReverse', 'env'],
    queryFn: async (): Promise<VlessReverseEnv> => {
      const msg = await HttpUtil.get(`${BASE}/env`, undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch environment');
      return parseMsg(msg, VlessReverseEnvSchema, 'vlessReverse/env').obj as VlessReverseEnv;
    },
  });
}

export function useVlessReverseMutations() {
  const queryClient = useQueryClient();
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['vlessReverse'] });
  const create = useMutation({
    mutationFn: (payload: { spec: VlessReverseSpec; secret?: VlessReverseSecret }) =>
      HttpUtil.post(`${BASE}/add`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const update = useMutation({
    mutationFn: (payload: { id: number; spec: VlessReverseSpec; secret?: VlessReverseSecret }) =>
      HttpUtil.post(`${BASE}/update/${payload.id}`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => HttpUtil.post(`${BASE}/del/${id}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const service = useMutation({
    mutationFn: (payload: { id: number; action: string }) =>
      HttpUtil.post(`${BASE}/service/${payload.id}/${payload.action}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  return {
    create: create.mutateAsync,
    update: update.mutateAsync,
    remove: remove.mutateAsync,
    service: service.mutateAsync,
  };
}

export async function fetchVlessReversePairing(id: number): Promise<string> {
  const msg = await HttpUtil.get(`${BASE}/pairing/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch pairing code');
  return String(msg.obj ?? '');
}

export async function fetchVlessReverseClientLink(id: number): Promise<string> {
  const msg = await HttpUtil.get(`${BASE}/clientLink/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch client link');
  return String(msg.obj ?? '');
}

export async function fetchVlessReverseLogs(id: number): Promise<string> {
  const msg = await HttpUtil.get(`${BASE}/logs/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch logs');
  return String(msg.obj ?? '');
}

export async function importVlessReversePreview(
  code: string,
  name: string,
): Promise<{ spec: VlessReverseSpec; secret: VlessReverseSecret }> {
  const msg = await HttpUtil.post(
    `${BASE}/import`,
    { code, name },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  const obj = msg.obj as { spec: unknown; secret: VlessReverseSecret };
  return { spec: VlessReverseSpecSchema.parse(obj.spec), secret: obj.secret };
}

export async function testVlessReverse(id: number) {
  return HttpUtil.post(`${BASE}/test/${id}`);
}

// --- SSL (DNS-01 issue / import / export) ---
// Secrets (Arvan token, transfer password/code, PEM key) are sent once
// over the panel session and never persisted in frontend state beyond
// the open form; callers clear them after use.

export type VlessReverseSslMethod = 'existing' | 'arvan' | 'manual' | 'import' | 'paste';

export interface VlessReverseSslTxtRecord {
  name: string;
  value: string;
}

export interface VlessReverseSslResult {
  status: 'issued' | 'pending-txt';
  certFile?: string;
  keyFile?: string;
  expiry?: number;
  issuer?: string;
  txtRecords?: VlessReverseSslTxtRecord[];
  domain?: string;
  method?: string;
}

export interface VlessReverseSslStatus {
  domain?: string;
  method?: string;
  expiry?: number;
  daysLeft?: number;
  issuer?: string;
  pending?: boolean;
  txtRecords?: VlessReverseSslTxtRecord[];
  certFile?: string;
  keyFile?: string;
}

export interface VlessReverseSslExportResult {
  code: string;
  expiresAt?: number;
}

async function sslPost<T>(path: string, payload: unknown): Promise<T> {
  const msg = await HttpUtil.post(`${BASE}/ssl/${path}`, payload, {
    ...JSON_HEADERS,
    silent: true,
  });
  if (!msg?.success) throw new Error(msg?.msg || 'SSL request failed');
  return msg.obj as T;
}

export function issueVlessReverseSsl(payload: {
  name: string;
  profileId?: number;
  domain: string;
  email: string;
  method: 'arvan' | 'manual';
  arvanToken?: string;
  wildcard?: boolean;
  zone?: string;
}): Promise<VlessReverseSslResult> {
  return sslPost('issue', payload);
}

export function verifyVlessReverseSsl(payload: {
  name: string;
  profileId?: number;
}): Promise<VlessReverseSslResult> {
  return sslPost('verify', payload);
}

export function renewVlessReverseSsl(payload: {
  name: string;
  profileId?: number;
}): Promise<VlessReverseSslResult> {
  return sslPost('renew', payload);
}

export function importVlessReverseSsl(payload: {
  name: string;
  profileId?: number;
  domain: string;
  transferCode?: string;
  password?: string;
  certPem?: string;
  keyPem?: string;
}): Promise<VlessReverseSslResult> {
  return sslPost('import', payload);
}

export function exportVlessReverseSsl(payload: {
  domain: string;
  certFile: string;
  keyFile: string;
  password: string;
  profileId?: number;
}): Promise<VlessReverseSslExportResult> {
  return sslPost('export', payload);
}

export function fetchVlessReverseSslStatus(payload: {
  name: string;
  profileId?: number;
}): Promise<VlessReverseSslStatus> {
  return sslPost('status', payload);
}
