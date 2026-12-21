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
