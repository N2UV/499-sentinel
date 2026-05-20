import {
  AlertCircle,
  KeyRound,
  Pencil,
  RefreshCw,
  Trash2,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import Badge from "../../components/Badge.jsx";
import Card, { CardHeader } from "../../components/Card.jsx";
import { useAuth } from "../../hooks/useAuth.js";
import {
  ApiError,
  createUser,
  deleteUser,
  listUsers,
  updateUser,
  updateUserPassword,
} from "../../services/api.js";
import { ROLES, roleLabel } from "../../utils/mockUsers.js";

export default function UsersAndAnalysts() {
  const { currentUser } = useAuth();
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [formError, setFormError] = useState(null);
  const [banner, setBanner] = useState(null);

  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState(ROLES.ANALYST);
  const [newUserPassword, setNewUserPassword] = useState("");

  const [editUser, setEditUser] = useState(null);
  const [editEmail, setEditEmail] = useState("");
  const [editDisplayName, setEditDisplayName] = useState("");
  const [editRole, setEditRole] = useState(ROLES.ANALYST);
  const [editActive, setEditActive] = useState(true);
  const [editSaving, setEditSaving] = useState(false);
  const [editErr, setEditErr] = useState(null);

  const [resetUser, setResetUser] = useState(null);
  const [resetPass, setResetPass] = useState("");
  const [resetConfirm, setResetConfirm] = useState("");
  const [resetSaving, setResetSaving] = useState(false);
  const [resetErr, setResetErr] = useState(null);

  const [deactivateUserRow, setDeactivateUserRow] = useState(null);
  const [deactivateSaving, setDeactivateSaving] = useState(false);
  const [deactivateErr, setDeactivateErr] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listUsers({ includeInactive: true });
      setUsers(Array.isArray(items) ? items : []);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to load users.");
      setUsers([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!banner) return;
    const t = setTimeout(() => setBanner(null), 4000);
    return () => clearTimeout(t);
  }, [banner]);

  const openEdit = (u) => {
    setEditErr(null);
    setEditUser(u);
    setEditEmail(u.email || "");
    setEditDisplayName(u.display_name || "");
    setEditRole(u.role || ROLES.ANALYST);
    setEditActive(u.is_active !== false);
  };

  const closeEdit = () => {
    setEditUser(null);
    setEditErr(null);
  };

  const saveEdit = async (e) => {
    e.preventDefault();
    if (!editUser) return;
    setEditErr(null);
    setEditSaving(true);
    try {
      await updateUser(editUser.id, {
        email: editEmail.trim(),
        display_name: editDisplayName.trim(),
        role: editRole,
        is_active: editActive,
      });
      setBanner("User updated.");
      closeEdit();
      await load();
    } catch (err) {
      setEditErr(err instanceof ApiError ? err.message : "Save failed.");
    } finally {
      setEditSaving(false);
    }
  };

  const openReset = (u) => {
    setResetErr(null);
    setResetUser(u);
    setResetPass("");
    setResetConfirm("");
  };

  const closeReset = () => {
    setResetUser(null);
    setResetErr(null);
  };

  const saveReset = async (e) => {
    e.preventDefault();
    if (!resetUser) return;
    if (resetPass.length < 8) {
      setResetErr("Password must be at least 8 characters.");
      return;
    }
    if (resetPass !== resetConfirm) {
      setResetErr("Passwords do not match.");
      return;
    }
    setResetSaving(true);
    setResetErr(null);
    try {
      await updateUserPassword(resetUser.id, { new_password: resetPass });
      setBanner(`Password reset for ${resetUser.email}.`);
      closeReset();
    } catch (err) {
      setResetErr(err instanceof ApiError ? err.message : "Reset failed.");
    } finally {
      setResetSaving(false);
    }
  };

  const openDeactivate = (u) => {
    setDeactivateErr(null);
    setDeactivateUserRow(u);
  };

  const closeDeactivate = () => {
    setDeactivateUserRow(null);
    setDeactivateErr(null);
  };

  const confirmDeactivate = async () => {
    if (!deactivateUserRow) return;
    setDeactivateSaving(true);
    setDeactivateErr(null);
    try {
      await deleteUser(deactivateUserRow.id);
      setBanner(`Account deactivated: ${deactivateUserRow.email}.`);
      closeDeactivate();
      await load();
    } catch (err) {
      setDeactivateErr(
        err instanceof ApiError ? err.message : "Could not deactivate user.",
      );
    } finally {
      setDeactivateSaving(false);
    }
  };

  const onSubmit = async (e) => {
    e.preventDefault();
    setFormError(null);
    const pw = newUserPassword.trim();
    if (pw.length < 8) {
      setFormError("Password is required (min 8 characters).");
      return;
    }
    setSaving(true);
    try {
      await createUser({
        email: email.trim(),
        display_name: displayName.trim(),
        role,
        password: pw,
      });
      setEmail("");
      setDisplayName("");
      setRole(ROLES.ANALYST);
      setNewUserPassword("");
      setBanner("User created.");
      await load();
    } catch (err) {
      setFormError(
        err instanceof ApiError ? err.message : "Could not create user.",
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Manage Users
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Signed in as{" "}
            <span className="text-slate-800 dark:text-slate-200">
              {currentUser?.email}
            </span>{" "}
            — add accounts, edit directory fields, or reset passwords.
          </p>
        </div>
        <button
          type="button"
          onClick={load}
          className="btn-secondary"
          disabled={loading}
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {banner && (
        <Card className="border-emerald-500/30 bg-emerald-500/5">
          <p className="text-sm text-emerald-200">{banner}</p>
        </Card>
      )}

      {error && (
        <Card className="border-rose-500/30">
          <p className="flex items-center gap-2 text-sm text-rose-200">
            <AlertCircle className="h-4 w-4 shrink-0" />
            {error}
          </p>
        </Card>
      )}

      <Card>
        <CardHeader
          icon={UserPlus}
          title="Add user"
          subtitle="New users receive the password you set here (min 8 characters)."
        />
        <form
          onSubmit={onSubmit}
          className="grid gap-4 sm:grid-cols-2 lg:grid-cols-6"
        >
          <div className="sm:col-span-2">
            <label className="label">Email</label>
            <input
              type="email"
              className="input text-sm"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              placeholder="newanalyst@example.com"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="label">Display name</label>
            <input
              type="text"
              className="input text-sm"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              required
              placeholder="Full name"
            />
          </div>
          <div>
            <label className="label">Role</label>
            <select
              className="input text-sm"
              value={role}
              onChange={(e) => setRole(e.target.value)}
            >
              <option value={ROLES.ANALYST}>Analyst</option>
              <option value={ROLES.ADMIN}>Admin</option>
            </select>
          </div>
          <div>
            <label className="label">Password</label>
            <input
              type="password"
              autoComplete="new-password"
              className="input text-sm"
              value={newUserPassword}
              onChange={(e) => setNewUserPassword(e.target.value)}
              required
              minLength={8}
              placeholder="Min 8 chars"
            />
          </div>
          <div className="flex items-end lg:col-span-6">
            <button type="submit" className="btn-primary" disabled={saving}>
              {saving ? "Saving…" : "Create user"}
            </button>
          </div>
          {formError && (
            <p className="sm:col-span-2 text-xs text-rose-300 lg:col-span-6">
              {formError}
            </p>
          )}
        </form>
      </Card>

      <Card>
        <CardHeader
          icon={Users}
          title="Directory"
          subtitle={`${users.length} user${users.length === 1 ? "" : "s"} (including inactive)`}
        />
        {loading ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">Loading…</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200/90 dark:border-white/5 text-[11px] uppercase tracking-[0.14em] text-slate-600 dark:text-slate-500">
                  <th className="py-2.5 pr-3 font-semibold">Display name</th>
                  <th className="py-2.5 pr-3 font-semibold">Email</th>
                  <th className="py-2.5 pr-3 font-semibold">Role</th>
                  <th className="py-2.5 pr-3 font-semibold">Status</th>
                  <th className="py-2.5 pr-3 font-semibold text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/90 dark:divide-white/5">
                {users.map((u) => {
                  const isSelf =
                    currentUser?.id && String(currentUser.id) === String(u.id);
                  const canDeactivate = u.is_active !== false && !isSelf;
                  return (
                    <tr
                      key={u.id}
                      className={u.is_active === false ? "opacity-60" : ""}
                    >
                      <td className="py-2.5 pr-3 text-slate-800 dark:text-slate-200">
                        {u.display_name}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {u.email}
                      </td>
                      <td className="py-2.5 pr-3">
                        <Badge
                          className={
                            u.role === ROLES.ADMIN
                              ? "border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan"
                              : "border-slate-200 dark:border-white/10 bg-white/5 text-slate-700 dark:text-slate-300"
                          }
                        >
                          {roleLabel(u.role)}
                        </Badge>
                      </td>
                      <td className="py-2.5 pr-3">
                        {u.is_active !== false ? (
                          <Badge className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                            Active
                          </Badge>
                        ) : (
                          <Badge className="border-slate-500/30 bg-slate-500/10 text-slate-600 dark:text-slate-400">
                            Inactive
                          </Badge>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 text-right">
                        <div className="flex flex-wrap justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => openEdit(u)}
                            className="btn-secondary inline-flex items-center gap-1 px-2 py-1 text-xs"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                            Edit
                          </button>
                          <button
                            type="button"
                            onClick={() => openReset(u)}
                            className="btn-secondary inline-flex items-center gap-1 px-2 py-1 text-xs"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            Reset password
                          </button>
                          <span
                            className="inline-flex"
                            title={
                              isSelf
                                ? "You cannot deactivate your own account"
                                : u.is_active === false
                                  ? "Already inactive"
                                  : undefined
                            }
                          >
                            <button
                              type="button"
                              onClick={() => openDeactivate(u)}
                              disabled={!canDeactivate}
                              className="inline-flex items-center gap-1 border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              Deactivate
                            </button>
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {editUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-white/10 bg-white p-6 shadow-xl dark:bg-base-900">
            <div className="mb-4 flex items-start justify-between gap-3">
              <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Edit user
              </h3>
              <button
                type="button"
                onClick={closeEdit}
                className="rounded-md p-1 text-slate-600 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/5 hover:text-slate-200"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={saveEdit} className="space-y-3">
              <div>
                <label className="label">Display name</label>
                <input
                  className="input text-sm"
                  value={editDisplayName}
                  onChange={(e) => setEditDisplayName(e.target.value)}
                  required
                />
              </div>
              <div>
                <label className="label">Email</label>
                <input
                  type="email"
                  className="input text-sm"
                  value={editEmail}
                  onChange={(e) => setEditEmail(e.target.value)}
                  required
                />
              </div>
              <div>
                <label className="label">Role</label>
                <select
                  className="input text-sm"
                  value={editRole}
                  onChange={(e) => setEditRole(e.target.value)}
                >
                  <option value={ROLES.ANALYST}>Analyst</option>
                  <option value={ROLES.ADMIN}>Admin</option>
                </select>
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={editActive}
                  onChange={(e) => setEditActive(e.target.checked)}
                  className="rounded border-slate-300 bg-slate-100 dark:border-white/20 dark:bg-base-850"
                />
                Active
              </label>
              {editErr && <p className="text-xs text-rose-300">{editErr}</p>}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={closeEdit}
                  className="btn-secondary"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn-primary"
                  disabled={editSaving}
                >
                  {editSaving ? "Saving…" : "Save"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {resetUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-white/10 bg-white p-6 shadow-xl dark:bg-base-900">
            <div className="mb-4 flex items-start justify-between gap-3">
              <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Reset password
              </h3>
              <button
                type="button"
                onClick={closeReset}
                className="rounded-md p-1 text-slate-600 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/5 hover:text-slate-200"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mb-3 text-xs text-slate-600 dark:text-slate-400">
              Set a new password for{" "}
              <span className="text-slate-800 dark:text-slate-200">
                {resetUser.email}
              </span>
              .
            </p>
            <form onSubmit={saveReset} className="space-y-3">
              <div>
                <label className="label">New password</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  className="input text-sm"
                  value={resetPass}
                  onChange={(e) => setResetPass(e.target.value)}
                  minLength={8}
                  required
                />
              </div>
              <div>
                <label className="label">Confirm password</label>
                <input
                  type="password"
                  autoComplete="new-password"
                  className="input text-sm"
                  value={resetConfirm}
                  onChange={(e) => setResetConfirm(e.target.value)}
                  minLength={8}
                  required
                />
              </div>
              {resetErr && <p className="text-xs text-rose-300">{resetErr}</p>}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={closeReset}
                  className="btn-secondary"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn-primary"
                  disabled={resetSaving}
                >
                  {resetSaving ? "Saving…" : "Reset password"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {deactivateUserRow && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-white/10 bg-white p-6 shadow-xl dark:bg-base-900">
            <div className="mb-4 flex items-start justify-between gap-3">
              <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Deactivate user
              </h3>
              <button
                type="button"
                onClick={closeDeactivate}
                className="rounded-md p-1 text-slate-600 dark:text-slate-400 hover:bg-slate-200/70 dark:hover:bg-white/5 hover:text-slate-200"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-sm text-slate-700 dark:text-slate-300">
              Deactivate this user account?
            </p>
            <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
              This will prevent login but keep case history intact.
            </p>
            <p className="mt-2 font-mono text-xs text-slate-700 dark:text-slate-300">
              {deactivateUserRow.email}
            </p>
            {deactivateErr && (
              <p className="mt-3 text-xs text-rose-300">{deactivateErr}</p>
            )}
            <div className="mt-6 flex justify-end gap-2">
              <button
                type="button"
                onClick={closeDeactivate}
                className="btn-secondary"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={confirmDeactivate}
                className="border border-rose-500/50 bg-rose-500/15 px-3 py-2 text-sm font-medium text-rose-100 hover:bg-rose-500/25"
                disabled={deactivateSaving}
              >
                {deactivateSaving ? "Working…" : "Deactivate user"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
