export const STATS_REFRESH_EVENT = "sentinel:refresh-stats";
export const CASES_REFRESH_EVENT = "sentinel:refresh-cases";

export function requestStatsRefresh() {
  window.dispatchEvent(new CustomEvent(STATS_REFRESH_EVENT));
}

export function requestCasesRefresh() {
  window.dispatchEvent(new CustomEvent(CASES_REFRESH_EVENT));
}

export function requestDashboardRefresh() {
  requestStatsRefresh();
  requestCasesRefresh();
}
