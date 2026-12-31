import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "./api";

function textResponse(body: string, ok = true, status = 200): Response {
  return {
    ok,
    status,
    text: vi.fn().mockResolvedValue(body),
  } as unknown as Response;
}

describe("api client", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("skips empty query values and joins arrays with commas", () => {
    expect(
      api.findingsExportUrl({
        status: ["open", "critical"],
        q: "",
        repo: undefined,
        page: null,
        severity: [],
      }),
    ).toBe("/api/findings/export.csv?status=open%2Ccritical");
    expect(api.findingsExportUrl()).toBe("/api/findings/export.csv");
  });

  it("builds the query string for an endpoint helper end to end", async () => {
    fetchMock.mockResolvedValue(textResponse('{"items":[],"total":0}'));

    await expect(
      api.pulls({ page: 2, status: ["open", "triaged"], q: "", archived: false }),
    ).resolves.toEqual({ items: [], total: 0 });

    expect(fetchMock).toHaveBeenCalledWith("/api/pulls?page=2&status=open%2Ctriaged&archived=false", {
      headers: {},
    });
  });

  it("reads the error field from a JSON error body", async () => {
    fetchMock.mockResolvedValue(textResponse('{"error":"scanner is busy"}', false, 503));

    const failure = await api.health().catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({ message: "scanner is busy", status: 503 });
  });

  it("falls back to the HTTP status for a non-JSON error body", async () => {
    fetchMock.mockResolvedValue(textResponse("gateway exploded", false, 502));

    const failure = await api.health().catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({ message: "Request failed with HTTP 502", status: 502 });
  });

  it("throws ApiError with status 0 when fetch itself rejects", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));

    const failure = await api.health().catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({ status: 0 });
    expect((failure as ApiError).message).toContain("Cannot reach the CyberShield API");
  });

  it("adds the JSON content type only when a body is sent", async () => {
    fetchMock.mockResolvedValue(textResponse("{}"));

    await api.connectRepo("owner/repo");
    expect(fetchMock).toHaveBeenLastCalledWith("/api/repos", {
      method: "POST",
      body: JSON.stringify({ fullName: "owner/repo" }),
      headers: { "content-type": "application/json" },
    });

    await api.syncRepo("owner/repo");
    expect(fetchMock).toHaveBeenLastCalledWith("/api/repos/owner/repo/sync", {
      method: "POST",
      headers: {},
    });
  });
});
