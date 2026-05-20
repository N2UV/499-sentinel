import { useContext } from "react";
import { AuthContext } from "../context/AuthContext.jsx";

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  const {
    user,
    accessToken,
    login: loginBase,
    logout,
    updateLocalUser,
    isAdmin,
    isAnalyst,
    ...rest
  } = ctx;
  return {
    ...rest,
    user,
    currentUser: user,
    accessToken,
    login: loginBase,
    logout,
    updateLocalUser,
    isAdmin,
    isAnalyst,
  };
}
