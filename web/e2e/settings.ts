import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const API = "http://localhost:7570";
export const CONSOLE = "http://localhost:7571";
export const BACKEND = join(__dirname, "../../backend");
// Workers of Playwright load this too, and have to find what its main process chose.
process.env.E2E_DIR ??= mkdtempSync(join(tmpdir(), "gatehold-e2e-"));
export const DIRECTORY = process.env.E2E_DIR;

/** Stands in for an AI provider and for the receiver of a webhook. */
export const OUTSIDE = "http://localhost:7572";

export const ADMIN_TOKEN = "only-for-these-tests-admin";
export const PASSWORD = "only for these tests";
export const ENVIRONMENT = {
  GATEHOLD_CONFIG: join(__dirname, "empty.toml"),
  GATEHOLD_DATA_DIR: join(DIRECTORY, "data"),
  GATEHOLD_PORT: "7570",
  GATEHOLD_CONSOLE_URL: CONSOLE,
  GATEHOLD_INGEST_TOKEN: "only-for-these-tests-ingest",
  GATEHOLD_ADMIN_TOKEN: ADMIN_TOKEN,
  GATEHOLD_ENCRYPTION_KEY: "only-for-these-tests-encryption-key",
  GATEHOLD_ANALYST_URL: OUTSIDE,
  // Never the real one of this computer.
  PYTHON_KEYRING_BACKEND: "keyring.backends.fail.Keyring",
};
