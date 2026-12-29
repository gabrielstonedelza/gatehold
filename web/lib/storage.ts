import { useApi } from "./api";
import type { Health } from "./types";

const REFRESH_MS = 15_000;

/** Whether Gatehold can save what happens. Known without a login, and announced by the live stream. */
export const useStorage = () => useApi<Health>("health", { refresh: REFRESH_MS }).data?.components.storage;
