import { Navigate, Route, Routes } from "react-router-dom";
import ProtectedRoute from "./components/ProtectedRoute.jsx";
import DashboardLayout from "./layouts/DashboardLayout.jsx";
import AdminDashboard from "./pages/AdminDashboard.jsx";
import AnalystDashboard from "./pages/AnalystDashboard.jsx";
import Analyze from "./pages/Analyze.jsx";
import CaseDetail from "./pages/CaseDetail.jsx";
import Cases from "./pages/Cases.jsx";
import AccountSettings from "./pages/AccountSettings.jsx";
import Login from "./pages/Login.jsx";
import Reports from "./pages/Reports.jsx";
import SystemStatus from "./pages/SystemStatus.jsx";
import AuditLogs from "./pages/admin/AuditLogs.jsx";
import Settings from "./pages/admin/Settings.jsx";
import UsersAndAnalysts from "./pages/admin/UsersAndAnalysts.jsx";
import { useAuth } from "./hooks/useAuth.js";
import { ROLES, homeForRole } from "./utils/mockUsers.js";

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<RootRedirect />} />

      <Route path="/login" element={<Login />} />

      <Route path="/dashboard" element={<RootRedirect />} />

      <Route
        element={
          <ProtectedRoute>
            <DashboardLayout />
          </ProtectedRoute>
        }
      >
        <Route
          path="/admin/dashboard"
          element={
            <ProtectedRoute roles={[ROLES.ADMIN]}>
              <AdminDashboard />
            </ProtectedRoute>
          }
        />
        <Route
          path="/admin/users"
          element={
            <ProtectedRoute roles={[ROLES.ADMIN]}>
              <UsersAndAnalysts />
            </ProtectedRoute>
          }
        />
        <Route
          path="/admin/audit"
          element={
            <ProtectedRoute roles={[ROLES.ADMIN]}>
              <AuditLogs />
            </ProtectedRoute>
          }
        />
        <Route
          path="/admin/settings"
          element={
            <ProtectedRoute roles={[ROLES.ADMIN]}>
              <Settings />
            </ProtectedRoute>
          }
        />

        <Route
          path="/analyst/dashboard"
          element={
            <ProtectedRoute roles={[ROLES.ANALYST]}>
              <AnalystDashboard />
            </ProtectedRoute>
          }
        />

        <Route path="/analyze" element={<Analyze />} />
        <Route path="/cases" element={<Cases />} />
        <Route path="/cases/:id" element={<CaseDetail />} />
        <Route path="/account" element={<AccountSettings />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/status" element={<SystemStatus />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function RootRedirect() {
  const { currentUser } = useAuth();
  if (!currentUser) return <Navigate to="/login" replace />;
  return <Navigate to={homeForRole(currentUser.role)} replace />;
}
