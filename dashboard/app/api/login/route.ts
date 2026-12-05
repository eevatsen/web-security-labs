import { API_BASE } from "../../../lib/api";
import { isSameOriginRequest, csrfRejectedResponse } from "../../../lib/csrf";

export async function POST(req: Request) {
  if (!isSameOriginRequest(req)) return csrfRejectedResponse();

  const body = await req.text();
  const upstream = await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body,
  });
  const res = new Response(await upstream.text(), {
    status: upstream.status,
    headers: { "content-type": "application/json" },
  });
  for (const c of upstream.headers.getSetCookie()) res.headers.append("set-cookie", c);
  return res;
}
