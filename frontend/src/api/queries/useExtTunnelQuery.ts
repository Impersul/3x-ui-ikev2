import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import {
  ExtEnvSchema,
  ExtListSchema,
  ExtSpecSchema,
  type ExtEnv,
  type ExtRecord,
  type ExtSecret,
  type ExtSpec,
} from '@/schemas/api/exttunnel';

export type { ExtEnv, ExtRecord, ExtSecret, ExtSpec };
export type ExtKind = 'wattunnel' | 'rakhsh';

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };

export function useExtTunnelQuery(kind: ExtKind) {
  const query = useQuery({
    queryKey: [kind, 'list'],
    queryFn: async (): Promise<ExtRecord[]> => {
      const msg = await HttpUtil.get(`/panel/api/${kind}/list`, undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch profiles');
      const validated = parseMsg(msg, ExtListSchema, `${kind}/list`);
      return Array.isArray(validated.obj) ? validated.obj : [];
    },
    refetchInterval: 10_000,
  });
  return { profiles: query.data ?? [], refetch: query.refetch };
}

export function useExtEnvQuery(kind: ExtKind) {
  return useQuery({
    queryKey: [kind, 'env'],
    queryFn: async (): Promise<ExtEnv> => {
      const msg = await HttpUtil.get(`/panel/api/${kind}/env`, undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch environment');
      return parseMsg(msg, ExtEnvSchema, `${kind}/env`).obj as ExtEnv;
    },
  });
}

export function useExtMutations(kind: ExtKind) {
  const queryClient = useQueryClient();
  const invalidate = () => queryClient.invalidateQueries({ queryKey: [kind] });
  const create = useMutation({
    mutationFn: (payload: { spec: ExtSpec; secret?: ExtSecret }) =>
      HttpUtil.post(`/panel/api/${kind}/add`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const update = useMutation({
    mutationFn: (payload: { id: number; spec: ExtSpec; secret?: ExtSecret }) =>
      HttpUtil.post(`/panel/api/${kind}/update/${payload.id}`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => HttpUtil.post(`/panel/api/${kind}/del/${id}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const service = useMutation({
    mutationFn: (payload: { id: number; action: string }) =>
      HttpUtil.post(`/panel/api/${kind}/service/${payload.id}/${payload.action}`),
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

export async function fetchExtPairing(kind: ExtKind, id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/${kind}/pairing/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch pairing code');
  return String(msg.obj ?? '');
}

export async function fetchExtLogs(kind: ExtKind, id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/${kind}/logs/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch logs');
  return String(msg.obj ?? '');
}

export async function importExtPreview(
  kind: ExtKind,
  code: string,
  name: string,
): Promise<{ spec: ExtSpec; secret: ExtSecret }> {
  const msg = await HttpUtil.post(
    `/panel/api/${kind}/import`,
    { code, name },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  const obj = msg.obj as { spec: unknown; secret: ExtSecret };
  return { spec: ExtSpecSchema.parse(obj.spec), secret: obj.secret };
}

export async function testExt(kind: ExtKind, id: number) {
  return HttpUtil.post(`/panel/api/${kind}/test/${id}`);
}
