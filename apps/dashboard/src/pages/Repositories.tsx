import React, { useEffect, useState } from 'react';
import { FolderGit2, Plus, Play } from 'lucide-react';
import { api } from '../api/client';
import type { Repository, ScanJob } from '../types';
import { RiskBadge } from '../components/common/Badges';

export const Repositories: React.FC<{ onViewScan: (id: string) => void }> = ({ onViewScan }) => {
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAddModal, setShowAddModal] = useState(false);
  const [targetInput, setTargetInput] = useState('');
  const [startingScan, setStartingScan] = useState(false);
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [scanError, setScanError] = useState('');
  const [repositoryError, setRepositoryError] = useState('');
  const scanRunning = scan?.status === 'QUEUED' || scan?.status === 'RUNNING';
  const completedScanId = scan?.status === 'COMPLETED' ? scan.scan_id : undefined;
  const failedChecks = Object.entries(scan?.check_statuses ?? {})
    .filter(([, status]) => status === 'failed')
    .map(([check]) => check);

  useEffect(() => {
    let active = true;
    api
      .getRepositories()
      .then((data) => {
        if (active) {
          setRepos(data);
          setRepositoryError('');
        }
      })
      .catch((error: Error) => {
        if (active) setRepositoryError(error.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [completedScanId]);

  useEffect(() => {
    if (!scan || !scanRunning || scanError) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      api.getScan(scan.scan_id, controller.signal)
        .then((record) => {
          if (!controller.signal.aborted) setScan(record);
        })
        .catch((error: Error) => {
          if (!controller.signal.aborted) setScanError(error.message);
        });
    }, 500);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [scan, scanRunning, scanError]);

  const startScan = async (target: string) => {
    setStartingScan(true);
    setScanError('');
    try {
      setScan(await api.createScan(target, 'strict'));
      setShowAddModal(false);
      setTargetInput('');
    } catch (error) {
      setScanError(error instanceof Error ? error.message : 'Unable to start the scan.');
    } finally {
      setStartingScan(false);
    }
  };

  const handleAddRepo = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = targetInput.trim();
    if (target) await startScan(target);
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 style={{ fontSize: '1.25rem', fontWeight: 700 }}>Monitored Repositories & Workspaces</h2>
          <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
            Inventory of registered local filesystem projects and GitHub repositories.
          </p>
        </div>
        <button
          onClick={() => {
            setScanError('');
            setShowAddModal(true);
          }}
          disabled={startingScan || scanRunning}
          style={{
            backgroundColor: 'var(--color-accent-indigo)',
            color: '#fff',
            border: 'none',
            borderRadius: '8px',
            padding: '0.55rem 1rem',
            fontSize: '0.85rem',
            fontWeight: 600,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '0.4rem',
          }}
        >
          <Plus size={16} /> Register Repository
        </button>
      </div>

      {repositoryError && <p role="alert">{repositoryError}</p>}
      {scanError && !showAddModal && (
        <div role="alert">
          {scanError}
          {scanRunning && (
            <button onClick={() => setScanError('')}>
              Retry status check
            </button>
          )}
        </div>
      )}
      {scan && (
        <p role="status">
          Scan {scan.status.toLowerCase()}
          {scan.status === 'COMPLETED' && ` · ${scan.findings_count ?? 0} findings · Gate ${scan.gate_status}`}
          {failedChecks.length > 0 && ` · Failed checks: ${failedChecks.join(', ')}`}
          {scan.error && ` · ${scan.error}`}
          {scan.status === 'COMPLETED' && (
            <> · <button onClick={() => onViewScan(scan.scan_id)}>View scan findings</button></>
          )}
        </p>
      )}

      <div className="grid grid-cols-2 gap-4">
        {loading ? (
          <div style={{ color: 'var(--text-secondary)' }}>Loading repositories...</div>
        ) : (
          repos.map((repo) => (
            <div key={repo.id} className="glass-card flex flex-col justify-between gap-4">
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-3">
                  <FolderGit2 size={24} color={repo.provider === 'github' ? '#a855f7' : '#14b8a6'} />
                  <div>
                    <h3 style={{ fontSize: '1rem', fontWeight: 600, color: '#fff' }}>{repo.name}</h3>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                      {repo.provider.toUpperCase()} | Branch: {repo.default_branch}
                    </span>
                  </div>
                </div>
                <RiskBadge score={repo.security_score >= 80 ? 2.0 : 8.0} />
              </div>

              <div className="flex items-center justify-between" style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.75rem' }}>
                <div className="flex flex-col">
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Security Score</span>
                  <strong style={{ fontSize: '1.1rem', color: '#fff' }}>{repo.security_score} / 100</strong>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => void startScan(repo.url_or_path)}
                    disabled={startingScan || scanRunning}
                    style={{
                      backgroundColor: 'var(--bg-accent)',
                      border: '1px solid var(--border-color)',
                      color: '#fff',
                      padding: '0.35rem 0.75rem',
                      borderRadius: '6px',
                      fontSize: '0.78rem',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '0.3rem',
                    }}
                  >
                    <Play size={14} color="var(--color-pass)" /> Trigger Scan
                  </button>
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Add Repository Modal */}
      {showAddModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(0,0,0,0.7)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999,
          }}
          onClick={() => setShowAddModal(false)}
        >
          <form
            onSubmit={handleAddRepo}
            className="glass-card flex flex-col gap-4"
            style={{ width: '450px', backgroundColor: 'var(--bg-secondary)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Register New Repository Target</h3>
            <div className="flex flex-col gap-1">
              <label htmlFor="scan-target" style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Target Path or GitHub Repo URL</label>
              <input
                id="scan-target"
                required
                placeholder="e.g. /path/to/project OR https://github.com/org/repo"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                style={{
                  backgroundColor: 'var(--bg-primary)',
                  border: '1px solid var(--border-color)',
                  borderRadius: '6px',
                  padding: '0.5rem 0.75rem',
                  color: '#fff',
                  fontSize: '0.85rem',
                }}
              />
            </div>
            {scanError && <p role="alert">{scanError}</p>}
            <div className="flex justify-between" style={{ marginTop: '0.5rem' }}>
              <button
                type="button"
                onClick={() => setShowAddModal(false)}
                style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={startingScan}
                style={{
                  backgroundColor: 'var(--color-accent-indigo)',
                  color: '#fff',
                  border: 'none',
                  borderRadius: '6px',
                  padding: '0.45rem 1rem',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                Register & Start Scan
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
