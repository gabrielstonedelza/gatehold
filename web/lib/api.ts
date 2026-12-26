"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { useToast } from "@/components/ui/toast";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** What the server wants first: "passkey", "code", "passkey_or_code", "recovery_code", "step_up" or "second_factor". */
    readonly needs?: string,
  ) {
    super(message);
  }
}

let confirmIdentity: (() => Promise<boolean>) | null = null;

/** Asks the person to prove again who they are, for changes that need it. */
export function onStepUp(handler: (() => Promise<boolean>) | null) {
  confirmIdentity = handler;
}

const GENERAL: Record<number, string> = {
  401: "You are not logged in.",
  403: "Your role does not allow this.",
  404: "This no longer exists.",
  429: "Too many attempts. Wait a few minutes.",
};

function explain(status: number, detail: unknown): string {
  if (detail && typeof detail === "object" && "message" in detail) return String(detail.message);
  if (typeof detail === "string" && detail !== "Not Found" && detail !== "Unauthorized") {
    return detail;
  }
  if (Array.isArray(detail)) {
    // Validation problems, as FastAPI reports them.
    const messages = detail.map((problem: { msg?: string }) =>
      (problem.msg ?? "").replace(/^Value error, /, ""),
    );
    return messages.join(". ") || "The server did not accept this.";
  }
  return GENERAL[status] ?? `The server answered with an error (${status}).`;
}

type Options = { method?: string; json?: unknown; text?: string; again?: boolean };

export async function call<T = void>(path: string, options: Options = {}): Promise<T> {
  const { method = "GET", json, text } = options;
  let response: Response;
  try {
    response = await fetch(`/api/${path}`, {
      method,
      headers: {
        "X-Gatehold": "1",
        ...(json !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(text !== undefined ? { "Content-Type": "application/yaml" } : {}),
      },
      body: json !== undefined ? JSON.stringify(json) : text,
    });
  } catch {
    throw new ApiError(0, "The console cannot be reached.");
  }
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { detail?: unknown };
    const needs =
      body.detail && typeof body.detail === "object" && "needs" in body.detail ? String(body.detail.needs) : undefined;
    if (needs === "step_up" && confirmIdentity && !options.again && (await confirmIdentity())) {
      return call<T>(path, { ...options, again: true });
    }
    throw new ApiError(response.status, explain(response.status, body.detail), needs);
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

/** Keys start with the kind of resource, so that live updates can refresh all of one kind. */
export function keyOf(path: string): [string, string] {
  return [path.split(/[/?]/)[0] ?? "", path];
}

export function useApi<T>(path: string | null, options: { refresh?: number | ((data: T | undefined) => number | false); list?: boolean } = {}) {
  const { refresh } = options;
  return useQuery({
    queryKey: keyOf(path ?? ""),
    queryFn: () => call<T>(path ?? ""),
    enabled: path !== null,
    refetchInterval: typeof refresh === "function" ? (query) => refresh(query.state.data) : refresh,
    // Lists keep their rows until those for another filter have come. Details never do: their
    // buttons would act on something else than what was asked for.
    placeholderData: options.list ? keepPreviousData : undefined,
  });
}

/** Something that changes data. Failures are shown, and everything on the page is refreshed. */
export function useAction<Input = void, Result = unknown>(
  run: (input: Input) => Promise<Result>,
  options: { said?: string; quiet?: boolean; done?: (result: Result, input: Input) => void } = {},
) {
  const client = useQueryClient();
  const toast = useToast();
  return useMutation({
    mutationFn: run,
    onSuccess: (result, input) => {
      if (options.said) toast(options.said);
      options.done?.(result, input);
    },
    onError: (error) => {
      if (!options.quiet) toast(error.message, "problem");
    },
    // Also after a failure, which often means that what is shown is out of date.
    onSettled: () => void client.invalidateQueries(),
  });
}

/** A query string without the parts that are not set. */
export function query(values: Record<string, string | string[] | number | null | undefined>) {
  const parameters = new URLSearchParams();
  for (const [name, value] of Object.entries(values)) {
    for (const one of Array.isArray(value) ? value : [value]) {
      if (one !== null && one !== undefined && one !== "") parameters.append(name, String(one));
    }
  }
  const text = parameters.toString();
  return text && `?${text}`;
}
