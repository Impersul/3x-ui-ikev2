import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { HttpUtil } from '@/utils';
import { parseMsg } from '@/utils/zodValidate';
import {
  XdriveEnvSchema,
  XdriveListSchema,
  XdrivePcConfigSchema,
  XdriveSpecSchema,
  XdriveTestCredentialsSchema,
  type XdriveEnv,
  type XdrivePcConfig,
  type XdriveRecord,
  type XdriveSpec,
  type XdriveTestCredentials,
} from '@/schemas/api/xdrive';

export type { XdriveEnv, XdrivePcConfig, XdriveRecord, XdriveSpec, XdriveTestCredentials };

export interface XdriveSecret {
  uuid?: string;
  encryption?: string;
  decryption?: string;
  clientId?: string;
  clientSecret?: string;
  refreshToken?: string;
}

export interface XdriveTestCredentialsPayload {
  clientId: string;
  clientSecret: string;
  refreshToken: string;
  folderId: string;
  profileId?: number;
}

const JSON_HEADERS = { headers: { 'Content-Type': 'application/json' } };
const XDRIVE_KEY = ['xdrive'] as const;

async function fetchXdrive(): Promise<XdriveRecord[]> {
  const msg = await HttpUtil.get('/panel/api/xdrive/list', undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch XDRIVE profiles');
  const validated = parseMsg(msg, XdriveListSchema, 'xdrive/list');
  return Array.isArray(validated.obj) ? validated.obj : [];
}

export function useXdriveQuery() {
  const query = useQuery({
    queryKey: [...XDRIVE_KEY, 'list'],
    queryFn: fetchXdrive,
    refetchInterval: 10_000,
  });
  return {
    profiles: query.data ?? [],
    loading: query.isFetching,
    fetched: query.data !== undefined || query.isError,
    refetch: query.refetch,
  };
}

export function useXdriveEnvQuery() {
  return useQuery({
    queryKey: [...XDRIVE_KEY, 'env'],
    queryFn: async (): Promise<XdriveEnv> => {
      const msg = await HttpUtil.get('/panel/api/xdrive/env', undefined, { silent: true });
      if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch XDRIVE environment');
      return parseMsg(msg, XdriveEnvSchema, 'xdrive/env').obj as XdriveEnv;
    },
  });
}

export function useXdriveMutations() {
  const queryClient = useQueryClient();
  const invalidate = () => queryClient.invalidateQueries({ queryKey: XDRIVE_KEY });

  const create = useMutation({
    mutationFn: (payload: { spec: XdriveSpec; secret?: XdriveSecret }) =>
      HttpUtil.post('/panel/api/xdrive/add', payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const update = useMutation({
    mutationFn: (payload: { id: number; spec: XdriveSpec; secret?: XdriveSecret }) =>
      HttpUtil.post(`/panel/api/xdrive/update/${payload.id}`, payload, JSON_HEADERS),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const remove = useMutation({
    mutationFn: (id: number) => HttpUtil.post(`/panel/api/xdrive/del/${id}`),
    onSuccess: (msg) => {
      if (msg?.success) invalidate();
    },
  });
  const service = useMutation({
    mutationFn: (payload: { id: number; action: string }) =>
      HttpUtil.post(`/panel/api/xdrive/service/${payload.id}/${payload.action}`),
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

export async function fetchXdrivePairing(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/xdrive/pairing/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch pairing code');
  return String(msg.obj ?? '');
}

export async function fetchXdriveLogs(id: number): Promise<string> {
  const msg = await HttpUtil.get(`/panel/api/xdrive/logs/${id}`, undefined, { silent: true });
  if (!msg?.success) throw new Error(msg?.msg || 'Failed to fetch logs');
  return String(msg.obj ?? '');
}

export async function importXdrivePreview(
  code: string,
  name?: string,
): Promise<{ spec: XdriveSpec; secret: XdriveSecret }> {
  const msg = await HttpUtil.post(
    '/panel/api/xdrive/import',
    { code, name },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'Import failed');
  const obj = msg.obj as { spec: unknown; secret: XdriveSecret };
  return { spec: XdriveSpecSchema.parse(obj.spec), secret: obj.secret };
}

export async function testXdrive(id: number) {
  return HttpUtil.post(`/panel/api/xdrive/test/${id}`);
}

export async function testXdriveCredentials(
  payload: XdriveTestCredentialsPayload,
): Promise<XdriveTestCredentials> {
  const msg = await HttpUtil.post('/panel/api/xdrive/testCredentials', payload, {
    ...JSON_HEADERS,
    silent: true,
  });
  if (!msg?.success) throw new Error(msg?.msg || 'Credential test failed');
  return XdriveTestCredentialsSchema.parse(msg.obj);
}

export async function fetchXdrivePcConfig(
  id: number,
  kind: 'pc' | 'android',
  socksPort?: number,
): Promise<XdrivePcConfig> {
  const msg = await HttpUtil.post(
    `/panel/api/xdrive/pcConfig/${id}`,
    { kind, socksPort },
    { ...JSON_HEADERS, silent: true },
  );
  if (!msg?.success) throw new Error(msg?.msg || 'PC/Android export failed');
  return XdrivePcConfigSchema.parse(msg.obj);
}
