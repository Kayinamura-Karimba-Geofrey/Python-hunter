import { useEffect, useState, type ReactNode } from 'react';
import { api } from '../../api/client';
import type { ScanRun } from '../../types';

interface ScanResultsProps {
  selectedId: string;
  onSelect: (id: string) => void;
  children: (scan: ScanRun, partial: boolean) => ReactNode;
}

export function ScanResults({ selectedId, onSelect, children }: ScanResultsProps) {
  const [runs, setRuns] = useState<ScanRun[] | null>(null);
  const [error, setError] = useState('');
  const [refreshCount, setRefreshCount] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    const load = async () => {
      try {
        const records = await api.getScanRuns(controller.signal);
        if (controller.signal.aborted) return;
        setRuns(records);
        setError('');
        const active = records.some((scan) => scan.status === 'QUEUED' || scan.status === 'RUNNING');
        timer = window.setTimeout(load, active ? 2000 : 10000);
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Unable to load scan history.');
        }
      }
    };
    void load();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [refreshCount]);

  const selected = selectedId ? runs?.find((scan) => scan.scan_id === selectedId) : runs?.[0];
  const statuses = Object.entries(selected?.check_statuses ?? {});
  const failed = statuses.filter(([, status]) => status === 'failed').map(([name]) => name);
  const skipped = statuses.filter(([, status]) => status === 'skipped').map(([name]) => name);

  return (
    <div className="flex flex-col gap-4">
      <div className="glass-card flex flex-col gap-2">
        <div className="flex items-center gap-2">
          <label htmlFor="result-scan">Scan</label>
          <select id="result-scan" value={selectedId} onChange={(event) => onSelect(event.target.value)}>
            <option value="">Latest scan</option>
            {selectedId && !selected && <option value={selectedId}>{selectedId}</option>}
            {runs?.map((scan) => (
              <option key={scan.scan_id} value={scan.scan_id}>
                {scan.target} · {new Date(scan.created_at).toLocaleString()} · {scan.status.toLowerCase()}
              </option>
            ))}
          </select>
          <button onClick={() => setRefreshCount((count) => count + 1)}>Refresh scans</button>
        </div>
        {selected && <p>{selected.target} · Scan {selected.scan_id}</p>}
        {error ? <p role="alert">Results unavailable. {error}</p>
          : !runs ? <p role="status">Loading scan history…</p>
          : !selected ? <p role="status">{selectedId ? 'Selected scan unavailable.' : 'No scans yet.'}</p>
          : selected.status !== 'COMPLETED' ? (
            <p role={selected.status === 'FAILED' ? 'alert' : 'status'}>
              Results unavailable. Scan {selected.status.toLowerCase()}.{selected.error && ` ${selected.error}`}
            </p>
          ) : (
            <>
              {failed.length > 0 && <p role="alert">Partial coverage. Failed checks: {failed.join(', ')}.</p>}
              {skipped.length > 0 && <p>Skipped checks: {skipped.join(', ')}.</p>}
              {statuses.length === 0 && <p>Coverage details are unavailable for this scan.</p>}
            </>
          )}
      </div>
      {!error && selected?.status === 'COMPLETED' && children(selected, failed.length > 0)}
    </div>
  );
}
