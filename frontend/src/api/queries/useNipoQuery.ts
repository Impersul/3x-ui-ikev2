import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import {
  NipoEnvSchema,
  NipoExportSchema,
  NipoListSchema,
  NipoSpecSchema,
  type NipoEnv,
  type NipoExport,
  type NipoRecord,
  type NipoSpec,
} from '@/schemas/api/nipo';

export type { NipoEnv, NipoExport, NipoRecord, NipoSpec };

export interface NipoSecret {
  token?: string;
  userTokens?: Record<string, string>;
}

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };
const NIPO_KEY = ['nipo'] as const;

async function fetchNipo(): Promise<NipoRecord[]> {
  const msg = await HttpUtil.get('/panel/api/nipo/list', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch NipoVPN profiles');
  const validated = parseMsg(msg, NipoListSchema, 'nipo/list');
  return Array.isArray(validated.obj) ? validated.obj : [];
}

export function useNipoQuery() {
  const query = useQuery({
    queryKey: [...NIPO_KEY, 'list'],
    queryFn: fetchNipo,
    refetchInterval: 10_000,
  });
  return {
    profiles: query.data ?? [],
    loading: query.isFetching,
    fetched: query.data !== undefined || query.isError,
    refetch: query.refetch,
  };
}

export function useNipoEnvQuery() {
  return useQuery({
    queryKey: [...NIPO_KEY, 'env'],
    queryFn: async (): Promise<NipoEnv> => {
      const msg = await HttpUtil.get('/panel/api/nipo/env', undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch NipoVPN environment');
      return parseMsg(msg, NipoEnvSchema, 'nipo/env').obj as NipoEnv;
    },
  });
}

export function useNipoMutations() {
  const queryClient = useQueryClient();
  const invalidate = () => queryClient.invalidateQueries({ queryKey: NIPO_KEY });

  const create = useMutation({
    mutationFn: (payload: { spec: NipoSpec; secret?: NipoSecret }) =>
      HttpUtil.post('/panel/api/nipo/add', payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const update = useMutation({
    mutationFn: (payload: { id: number; spec: NipoSpec; secret?: NipoSecret }) =>
      HttpUtil.post(`/panel/api/nipo/update/${payload.id}`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => HttpUtil.post(`/panel/api/nipo/del/${id}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const service = useMutation({
    mutationFn: (payload: { id: number; action: string }) =>
      HttpUtil.post(`/panel/api/nipo/service/${payload.id}/${payload.action}`),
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

export async function fetchNipoPairing(id: number, user?: string): Promise<string> {
  const query = user ? `?user=${encodeURIComponent(user)}` : '';
  const msg = await HttpUtil.get(`/panel/api/nipo/pairing/${id}${query}`, undefined, {
    silent: true,
  });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch pairing code');
  return String(msg.obj ?? '');
}

export async function fetchNipoLogs(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/nipo/logs/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch logs');
  return String(msg.obj ?? '');
}

export async function importNipoPreview(
  code: string,
  name: string,
): Promise<{ spec: NipoSpec; secret: NipoSecret }> {
  const msg = await HttpUtil.post(
    '/panel/api/nipo/import',
    { code, name },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  const obj = msg.obj as { spec: unknown; secret: NipoSecret };
  return { spec: NipoSpecSchema.parse(obj.spec), secret: obj.secret };
}

export async function fetchNipoExport(
  id: number,
  user: string,
  agentPort: number,
): Promise<NipoExport> {
  const msg = await HttpUtil.post(
    `/panel/api/nipo/export/${id}`,
    { user, agentPort },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Agent export failed');
  return NipoExportSchema.parse(msg.obj);
}

export async function testNipo(id: number) {
  return HttpUtil.post(`/panel/api/nipo/test/${id}`);
}
