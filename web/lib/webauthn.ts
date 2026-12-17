import { call } from "./api";
import type { Me, Passkey } from "./types";

type Json = Record<string, unknown>;

const supported = () =>
  typeof PublicKeyCredential !== "undefined" &&
  "parseCreationOptionsFromJSON" in PublicKeyCredential;

function explain(error: unknown): never {
  if (error instanceof DOMException) {
    if (error.name === "InvalidStateError") {
      throw new Error("This device already has a passkey for this account.");
    }
    if (error.name === "SecurityError") {
      throw new Error("Passkeys only work at the address that is set as GATEHOLD_CONSOLE_URL.");
    }
    throw new Error("No passkey was used. Try again, or use your password.");
  }
  throw error;
}

function check() {
  if (!supported()) {
    throw new Error("This browser cannot use passkeys here. Open the console at its own address.");
  }
}

export async function addPasskey(name: string): Promise<Passkey & { recovery_codes: string[] }> {
  check();
  const options = await call<PublicKeyCredentialCreationOptionsJSON>("auth/passkeys/options", {
    method: "POST",
  });
  const credential = (await navigator.credentials
    .create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
    .catch(explain)) as PublicKeyCredential;
  return call<Passkey & { recovery_codes: string[] }>("auth/passkeys", {
    method: "POST",
    json: { name, credential: credential.toJSON() as Json },
  });
}

/** Proves again who is logged in, for changes that need it. */
export async function passkeyStepUp(): Promise<void> {
  check();
  const options = await call<PublicKeyCredentialRequestOptionsJSON>("auth/step-up/options", { method: "POST" });
  const credential = (await navigator.credentials
    .get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })
    .catch(explain)) as PublicKeyCredential;
  await call("auth/step-up/passkey", { method: "POST", json: { credential: credential.toJSON() as Json } });
}

export async function passkeyLogin(): Promise<Me> {
  check();
  const options = await call<PublicKeyCredentialRequestOptionsJSON>("auth/passkey-login/options", {
    method: "POST",
  });
  const credential = (await navigator.credentials
    .get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })
    .catch(explain)) as PublicKeyCredential;
  return call<Me>("auth/passkey-login", {
    method: "POST",
    json: { credential: credential.toJSON() as Json },
  });
}
