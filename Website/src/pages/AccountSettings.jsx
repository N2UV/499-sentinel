import { AlertCircle, ArrowLeft, CheckCircle2, User } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import Card, { CardHeader } from "../components/Card.jsx";
import { useAuth } from "../hooks/useAuth.js";
import { ApiError, updateUser, updateUserPassword } from "../services/api.js";
import { roleLabel } from "../utils/mockUsers.js";

export default function AccountSettings() {
  const { user, updateLocalUser } = useAuth();
  const [displayName, setDisplayName] = useState("");
  const [profileMsg, setProfileMsg] = useState(null);
  const [profileErr, setProfileErr] = useState(null);
  const [profileSaving, setProfileSaving] = useState(false);

  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [pwMsg, setPwMsg] = useState(null);
  const [pwErr, setPwErr] = useState(null);
  const [pwSaving, setPwSaving] = useState(false);

  useEffect(() => {
    setDisplayName(user?.displayName || "");
  }, [user?.id, user?.displayName]);

  const saveProfile = async (e) => {
    e.preventDefault();
    if (!user) return;
    setProfileErr(null);
    setProfileMsg(null);
    const dn = displayName.trim();
    if (!dn) {
      setProfileErr("Display name is required.");
      return;
    }
    setProfileSaving(true);
    try {
      await updateUser(user.id, { display_name: dn });
      updateLocalUser({ displayName: dn });
      setProfileMsg("Display name saved.");
    } catch (err) {
      setProfileErr(err instanceof ApiError ? err.message : "Could not save.");
    } finally {
      setProfileSaving(false);
    }
  };

  const savePassword = async (e) => {
    e.preventDefault();
    if (!user) return;
    setPwErr(null);
    setPwMsg(null);
    if (!currentPw) {
      setPwErr("Current password is required.");
      return;
    }
    if (newPw.length < 8) {
      setPwErr("New password must be at least 8 characters.");
      return;
    }
    if (newPw !== confirmPw) {
      setPwErr("New passwords do not match.");
      return;
    }
    setPwSaving(true);
    try {
      await updateUserPassword(user.id, {
        current_password: currentPw,
        new_password: newPw,
      });
      setPwMsg("Password updated.");
      setCurrentPw("");
      setNewPw("");
      setConfirmPw("");
    } catch (err) {
      setPwErr(
        err instanceof ApiError ? err.message : "Could not update password.",
      );
    } finally {
      setPwSaving(false);
    }
  };

  if (!user) return null;

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <Link
        to="/cases"
        className="inline-flex w-fit items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-200"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Back
      </Link>

      <div>
        <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Account
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Signed in as{" "}
          <span className="text-slate-800 dark:text-slate-200">
            {user.email}
          </span>{" "}
          ({roleLabel(user.role)}).
        </p>
      </div>

      <Card>
        <CardHeader
          icon={User}
          title="Profile"
          subtitle="Update how your name appears in Sentinel."
        />
        <form onSubmit={saveProfile} className="space-y-4">
          <div>
            <label className="label">Display name</label>
            <input
              type="text"
              className="input text-sm"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              required
            />
          </div>
          {profileErr && (
            <p className="flex items-center gap-2 text-xs text-rose-300">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              {profileErr}
            </p>
          )}
          {profileMsg && (
            <p className="flex items-center gap-2 text-xs text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              {profileMsg}
            </p>
          )}
          <button
            type="submit"
            className="btn-primary"
            disabled={profileSaving}
          >
            {profileSaving ? "Saving…" : "Save display name"}
          </button>
        </form>
      </Card>

      <Card>
        <CardHeader
          icon={User}
          title="Password"
          subtitle="Change your password. You must enter your current password."
        />
        <form onSubmit={savePassword} className="space-y-4">
          <div>
            <label className="label">Current password</label>
            <input
              type="password"
              autoComplete="current-password"
              className="input text-sm"
              value={currentPw}
              onChange={(e) => setCurrentPw(e.target.value)}
            />
          </div>
          <div>
            <label className="label">New password</label>
            <input
              type="password"
              autoComplete="new-password"
              className="input text-sm"
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              minLength={8}
            />
          </div>
          <div>
            <label className="label">Confirm new password</label>
            <input
              type="password"
              autoComplete="new-password"
              className="input text-sm"
              value={confirmPw}
              onChange={(e) => setConfirmPw(e.target.value)}
              minLength={8}
            />
          </div>
          {pwErr && (
            <p className="flex items-center gap-2 text-xs text-rose-300">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              {pwErr}
            </p>
          )}
          {pwMsg && (
            <p className="flex items-center gap-2 text-xs text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              {pwMsg}
            </p>
          )}
          <button type="submit" className="btn-primary" disabled={pwSaving}>
            {pwSaving ? "Updating…" : "Change password"}
          </button>
        </form>
      </Card>
    </div>
  );
}
