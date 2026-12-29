import { useState } from 'react';
import type { Paginated } from '../types/api';
import { api, usePoll } from './api';

const PAGE_LIMIT = 100;

export function usePagedList<T>(path: string, pollMs: number, refreshSeq: number, filter = '') {
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<Paginated<T>>({ data: [] });
  const url = `${path}?page=${page}&limit=${PAGE_LIMIT}${filter}`;
  const reload = usePoll(async (signal) => {
    const response = await api<Paginated<T>>(url, { signal });
    // A kick or deletion can remove the last item on the requested page.
    if (page > 1 && !response.data.length && response.meta) {
      setPage(Math.max(1, Math.ceil(response.meta.count / response.meta.limit)));
      return;
    }
    setResult(response);
  }, pollMs, true, `${refreshSeq}:${url}`);
  return { ...result, setPage, reload };
}
