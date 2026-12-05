import { NextResponse } from "next/server";
import crypto from "node:crypto";

export function errorResponse(e: unknown, status = 500) {
  const err = e as Error;
  const reqId = crypto.randomUUID();
  console.error(`[${reqId}]`, err.name, err.message, err.stack);
  return NextResponse.json(
    { type: "about:blank", title: "Request failed", status, reqId },
    { status }
  );
}
