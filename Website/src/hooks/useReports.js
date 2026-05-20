import { useCallback, useEffect, useState } from "react";
import {
  clearReports,
  deleteReport,
  loadReports,
  saveReport,
} from "../utils/storage.js";

export function useReports() {
  const [reports, setReports] = useState(() => loadReports());

  useEffect(() => {
    const onStorage = (e) => {
      if (e.key && e.key.startsWith("ati.reports")) setReports(loadReports());
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const add = useCallback((entry) => {
    const next = saveReport(entry);
    setReports(next);
  }, []);

  const remove = useCallback((id) => {
    const next = deleteReport(id);
    setReports(next);
  }, []);

  const clear = useCallback(() => {
    clearReports();
    setReports([]);
  }, []);

  return { reports, add, remove, clear };
}
