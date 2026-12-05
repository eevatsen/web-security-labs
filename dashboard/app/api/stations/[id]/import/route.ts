import { cookies } from "next/headers";
import { API_BASE } from "../../../../../lib/api";
import { isSameOriginRequest, csrfRejectedResponse } from "../../../../../lib/csrf";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  if (!isSameOriginRequest(req)) return csrfRejectedResponse();

  const { id } = await params;
  const token = (await cookies()).get("accessToken")?.value || "";
  const csrf = req.headers.get("x-csrf-token") || "";
  const body = await req.text();
  const upstream = await fetch(`${API_BASE}/api/stations/${encodeURIComponent(id)}/import`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      cookie: `accessToken=${token}`,
      "x-csrf-token": csrf,
    },
    body,
  });
  return new Response(await upstream.text(), {
    status: upstream.status,
    headers: { "content-type": "application/json" },
  });
}
