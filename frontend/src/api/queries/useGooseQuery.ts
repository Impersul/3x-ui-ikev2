import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import {
  GooseEnvSchema,
  GooseListSchema,
  GoosePCConfigSchema,
  GooseSpecSchema,
  type GooseEnv,
  type GoosePCConfig,
  type GooseRecord,
  type GooseSpec,
} from '@/schemas/api/goose';

export type { GooseEnv, GoosePCConfig, GooseRecord, GooseSpec };

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };
const GOOSE_KEY = ['goose'] as const;

async function fetchGoose(): Promise<GooseRecord[]> {
  const msg = await HttpUtil.get('/panel/api/goose/list', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch Goose profiles');
  const validated = parseMsg(msg, GooseListSchema, 'goose/list');
  return Array.isArray(validated.obj) ? validated.obj : [];
}

export function useGooseQuery() {
  const query = useQuery({
    queryKey: [...GOOSE_KEY, 'list'],
    queryFn: fetchGoose,
    refetchInterval: 10_000,
  });
  return {
    profiles: query.data ?? [],
    loading: query.isFetching,
    fetched: query.data !== undefined || query.isError,
    refetch: query.refetch,
  };
}

export function useGooseEnvQuery() {
  return useQuery({
    queryKey: [...GOOSE_KEY, 'env'],
    queryFn: async (): Promise<GooseEnv> => {
      const msg = await HttpUtil.get('/panel/api/goose/env', undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch Goose environment');
      return parseMsg(msg, GooseEnvSchema, 'goose/env').obj as GooseEnv;
    },
  });
}

export function useGooseMutations() {
  const queryClient = useQueryClient();
  const invalidate = () => queryClient.invalidateQueries({ queryKey: GOOSE_KEY });

  const create = useMutation({
    mutationFn: (payload: { spec: GooseSpec; key?: string }) =>
      HttpUtil.post('/panel/api/goose/add', payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const update = useMutation({
    mutationFn: (payload: { id: number; spec: GooseSpec; key?: string }) =>
      HttpUtil.post(`/panel/api/goose/update/${payload.id}`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => HttpUtil.post(`/panel/api/goose/del/${id}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const service = useMutation({
    mutationFn: (payload: { id: number; action: string }) =>
      HttpUtil.post(`/panel/api/goose/service/${payload.id}/${payload.action}`),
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

export async function fetchGoosePairing(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/goose/pairing/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch pairing code');
  return String(msg.obj ?? '');
}

export async function fetchGooseAppsScript(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/goose/appsScript/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch Apps Script code');
  return String(msg.obj ?? '');
}

export async function fetchGooseLogs(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/goose/logs/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch logs');
  return String(msg.obj ?? '');
}

export async function importGoosePreview(
  code: string,
  name: string,
): Promise<{ spec: GooseSpec; key: string }> {
  const msg = await HttpUtil.post(
    '/panel/api/goose/import',
    { code, name },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  const obj = msg.obj as { spec: unknown; key: string };
  return { spec: GooseSpecSchema.parse(obj.spec), key: obj.key };
}

export async function fetchGoosePCConfig(
  id: number,
  socksPort: number,
  deployments: { id: string; account?: string }[],
): Promise<GoosePCConfig> {
  const msg = await HttpUtil.post(
    `/panel/api/goose/pcConfig/${id}`,
    { socksPort, deployments },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'PC config export failed');
  return GoosePCConfigSchema.parse(msg.obj);
}

export async function testGoose(id: number) {
  return HttpUtil.post(`/panel/api/goose/test/${id}`);
}
