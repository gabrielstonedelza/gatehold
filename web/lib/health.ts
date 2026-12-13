import "server-only";

const API_URL = process.env.GATEHOLD_API_URL ?? "http://127.0.0.1:7470";

export type Health = {
  status: "ok" | "error";
  version: string;
  components: Record<string, "ok" | "error">;
};

/** The server's health, or null if it cannot be reached. An unhealthy server answers 503 with a body. */
export async function getHealth(): Promise<Health | null> {
  try {
    const response = await fetch(`${API_URL}/api/health`, {
      cache: "no-store",
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok && response.status !== 503) return null;
    return (await response.json()) as Health;
  } catch {
    return null;
  }
}
