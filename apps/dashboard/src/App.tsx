import { useEffect, useState } from 'react';
import { api } from './api/client';
import type { Finding, User } from './types';
import { Layout } from './components/layout/Layout';
import { ScanResults } from './components/common/ScanResults';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { Findings } from './pages/Findings';
import { FindingDetail } from './pages/FindingDetail';
import { AttackPaths } from './pages/AttackPaths';
import { Repositories } from './pages/Repositories';
import { PullRequestSecurity } from './pages/PullRequestSecurity';
import {
  ApisPage,
  AuditPage,
  CompliancePage,
  DependenciesPage,
  HistoryPage,
  PoliciesPage,
  RegressionsPage,
  ReportsPage,
  ServicesPage,
  SettingsPage,
} from './pages/ExtraPages';

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checkingSession, setCheckingSession] = useState(() => Boolean(api.getToken()));
  const [currentRoute, setCurrentRoute] = useState<string>('/dashboard');
  const [filterSeverity, setFilterSeverity] = useState<string>('');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [selectedScanId, setSelectedScanId] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    const onSessionExpired = () => setUser(null);
    window.addEventListener('pyh:session-expired', onSessionExpired);
    if (api.getToken()) {
      api.getCurrentUser(controller.signal)
        .then((currentUser) => {
          if (!controller.signal.aborted) setUser(currentUser);
        })
        .catch(() => {
          if (!controller.signal.aborted) setUser(null);
        })
        .finally(() => {
          if (!controller.signal.aborted) setCheckingSession(false);
        });
    }
    return () => {
      controller.abort();
      window.removeEventListener('pyh:session-expired', onSessionExpired);
    };
  }, []);

  if (checkingSession) {
    return <p role="status">Checking session…</p>;
  }

  if (!user) {
    return <Login onLoginSuccess={(u) => setUser(u)} />;
  }

  const handleNavigate = (route: string, severity?: string) => {
    setCurrentRoute(route);
    if (severity !== undefined) {
      setFilterSeverity(severity);
    }
    setSelectedFinding(null);
  };

  const renderContent = () => {
    if (currentRoute === '/dashboard' || currentRoute === '/findings') {
      return (
        <ScanResults selectedId={selectedScanId} onSelect={(id) => {
          setSelectedScanId(id);
          setSelectedFinding(null);
        }}>
          {(scan, partial) => {
            if (currentRoute === '/dashboard') {
              return <Dashboard key={scan.scan_id} scanId={scan.scan_id} partial={partial} onNavigate={(route, severity) => {
                setSelectedScanId(scan.scan_id);
                handleNavigate(route, severity);
              }} />;
            }
            if (selectedFinding) {
              return <FindingDetail finding={selectedFinding} onBack={() => setSelectedFinding(null)} />;
            }
            return <Findings key={scan.scan_id} scanId={scan.scan_id} partial={partial} initialSeverity={filterSeverity}
              onSelectFinding={(finding) => {
                setSelectedScanId(scan.scan_id);
                setSelectedFinding(finding);
              }} />;
          }}
        </ScanResults>
      );
    }

    switch (currentRoute) {
      case '/repositories':
      case '/scans':
        return <Repositories onViewScan={(id) => {
          setSelectedScanId(id);
          handleNavigate('/findings', '');
        }} />;
      case '/pull-requests':
        return <PullRequestSecurity />;
      case '/attack-paths':
        return <AttackPaths />;
      case '/dependencies':
        return <DependenciesPage />;
      case '/services':
        return <ServicesPage />;
      case '/apis':
        return <ApisPage />;
      case '/history':
        return <HistoryPage />;
      case '/regressions':
        return <RegressionsPage />;
      case '/policies':
        return <PoliciesPage />;
      case '/compliance':
        return <CompliancePage />;
      case '/reports':
        return <ReportsPage />;
      case '/audit':
        return <AuditPage />;
      case '/settings':
        return <SettingsPage />;
      default:
        return null;
    }
  };

  return (
    <Layout
      currentRoute={currentRoute}
      onNavigate={handleNavigate}
      user={user}
      onLogout={() => {
        api.setToken(null);
        setUser(null);
        setSelectedScanId('');
        setSelectedFinding(null);
      }}
    >
      {renderContent()}
    </Layout>
  );
}

export default App;
