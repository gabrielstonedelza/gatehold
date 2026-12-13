import type { NextRequest } from "next/server";

import { API_URL } from "@/lib/server";

export const dynamic = "force-dynamic";

const COOKIE = "gatehold_session";
const SENT = ["accept", "content-type", "x-gatehold"];
const RETURNED = [
  "cache-control",
  "content-disposition",
  "content-type",
  "retry-after",
  "x-content-type-options",
];

/**
 * Passes requests on to the server, so that the browser only ever talks to the console, and the
 * login cookie belongs to one address. Bearer tokens are not passed on: those are for scripts,
 * which talk to the server directly.
 */
async function forward(request: NextRequest): Promise<Response> {
  const headers = new Headers();
  for (const name of SENT) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const login = request.cookies.get(COOKIE)?.value;
  if (login) headers.set("cookie", `${COOKIE}=${encodeURIComponent(login)}`);

  const { pathname, search } = request.nextUrl;
  let answer: Response;
  try {
    answer = await fetch(new URL(pathname + search, API_URL), {
      method: request.method,
      headers,
      body: request.body,
      // Required by fetch for a body that is a stream.
      ...(request.body ? { duplex: "half" } : {}),
      cache: "no-store",
      redirect: "manual",
      signal: request.signal,
    } as RequestInit);
  } catch {
    return Response.json({ detail: "The Gatehold server cannot be reached." }, { status: 502 });
  }

  const returned = new Headers();
  for (const name of RETURNED) {
    const value = answer.headers.get(name);
    if (value) returned.set(name, value);
  }
  for (const cookie of answer.headers.getSetCookie()) returned.append("set-cookie", cookie);
  return new Response(answer.body, { status: answer.status, headers: returned });
}

export { forward as DELETE, forward as GET, forward as PATCH, forward as POST, forward as PUT };
