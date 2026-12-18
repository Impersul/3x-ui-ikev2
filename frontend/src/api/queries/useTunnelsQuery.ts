import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import {
  CheckStateSchema,
  TunnelEnvSchema,
  TunnelListSchema,
  TunnelSpecSchema,
  type CheckState,
  type TunnelEnv,
  type TunnelRecord,
  type TunnelSpec,
} from '@/schemas/api/tunnel';
import { keys } from '@/api/queryKeys';

export type { CheckState, TunnelEnv, TunnelRecord, TunnelSpec };

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };

async function fetchTunnels(): Promise<TunnelRecord[]> {
  const msg = await HttpUtil.get('/panel/api/tunnels/list', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch tunnels');
  const validated = parseMsg(msg, TunnelListSchema, 'tunnels/list');
  return Array.isArray(validated.obj) ? validated.obj : [];
}

export function useTunnelsQuery() {
  const query = useQuery({
    queryKey: keys.tunnels.list(),
    queryFn: fetchTunnels,
    refetchInterval: 5_000,
  });
  return {
    tunnels: query.data ?? [],
    loading: query.isFetching,
    fetched: query.data !== undefined || query.isError,
    fetchError: query.error ? (query.error as Error).message : '',
    refetch: query.refetch,
  };
}

export function useTunnelEnvQuery() {
  return useQuery({
    queryKey: keys.tunnels.env(),
    queryFn: async (): Promise<TunnelEnv> => {
      const msg = await HttpUtil.get('/panel/api/tunnels/env', undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch tunnel environment');
      return parseMsg(msg, TunnelEnvSchema, 'tunnels/env').obj as TunnelEnv;
    },
  });
}

export function useCheckStateQuery(enabled: boolean) {
  return useQuery({
    queryKey: keys.tunnels.check(),
    enabled,
    refetchInterval: 2_000,
    queryFn: async (): Promise<CheckState> => {
      const msg = await HttpUtil.get('/panel/api/tunnels/check', undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch check state');
      return parseMsg(msg, CheckStateSchema, 'tunnels/check').obj as CheckState;
    },
  });
}

export function useTunnelMutations() {
  const queryClient = useQueryClient();
  const invalidate = () => queryClient.invalidateQueries({ queryKey: keys.tunnels.root() });

  const create = useMutation({
    mutationFn: (payload: { spec: TunnelSpec; key?: string }) =>
      HttpUtil.post('/panel/api/tunnels/add', payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const update = useMutation({
    mutationFn: (payload: { id: number; spec: TunnelSpec; key?: string }) =>
      HttpUtil.post(`/panel/api/tunnels/update/${payload.id}`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => HttpUtil.post(`/panel/api/tunnels/del/${id}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const service = useMutation({
    mutationFn: (payload: { id: number; action: string }) =>
      HttpUtil.post(`/panel/api/tunnels/service/${payload.id}/${payload.action}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });

  return {
    create: create.mutateAsync,
    update: update.mutateAsync,
    remove: remove.mutateAsync,
    service: service.mutateAsync,
    invalidate,
  };
}

export async function fetchPairingCode(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/tunnels/pairing/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch pairing code');
  return String(msg.obj ?? '');
}

export async function fetchTunnelLogs(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/tunnels/logs/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch logs');
  return String(msg.obj ?? '');
}

export async function importPairingPreview(
  code: string,
  name: string,
): Promise<{ spec: TunnelSpec; key: string }> {
  const msg = await HttpUtil.post(
    '/panel/api/tunnels/import',
    { code, name },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  const obj = msg.obj as { spec: unknown; key: string };
  return { spec: TunnelSpecSchema.parse(obj.spec), key: obj.key };
}

export async function startCheck(payload: Record<string, unknown>) {
  return HttpUtil.post('/panel/api/tunnels/check/start', payload, JSON_HEADERS);
}

export async function stopCheck() {
  return HttpUtil.post('/panel/api/tunnels/check/stop');
}
