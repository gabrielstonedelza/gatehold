import { createHmac } from "node:crypto";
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
  // Long enough for the whole run. Asking again is tested in the backend.
  GATEHOLD_STEP_UP_MINUTES: "60",
  GATEHOLD_ANALYST_URL: OUTSIDE,
  // Never the real one of this computer.
  PYTHON_KEYRING_BACKEND: "keyring.backends.fail.Keyring",
};

/** A code from an authenticator app (RFC 6238), as the console's users would type it. */
export function totp(secret: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret.replace(/[\s=]/g, "")].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const digest = createHmac("sha1", key).update(counter).digest();
  const offset = (digest.at(-1) ?? 0) & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
