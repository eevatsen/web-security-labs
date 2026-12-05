// Перевірка походження запиту для Route Handlers дашборда (Fetch Metadata + fallback Origin, fail-closed)
export function isSameOriginRequest(req: Request): boolean {
  const fetchSite = (req.headers.get("sec-fetch-site") || "").toLowerCase();
  if (fetchSite) {
    return fetchSite === "same-origin";
  }
  const origin = req.headers.get("origin");
  if (!origin) {
    return false;
  }
  try {
    const reqOrigin = new URL(req.url).origin;
    return origin === reqOrigin;
  } catch {
    return false;
  }
}

export function csrfRejectedResponse(): Response {
  return new Response(JSON.stringify({ error: "csrf_rejected" }), {
    status: 403,
    headers: { "content-type": "application/json" },
  });
}
