import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useApi, useDebouncedValue } from "./hooks";

type Payload = { name: string };

function jsonResponse(payload: Payload, ok = true, status = 200): Response {
  return {
    ok,
    status,
    json: vi.fn().mockResolvedValue(payload),
  } as unknown as Response;
}

describe("useApi", () => {
  it("loads data on mount and clears the loading flag", async () => {
    const fetcher = vi.fn().mockResolvedValue({ name: "shield" });
    const { result } = renderHook(() => useApi<Payload>(fetcher));

    expect(result.current.loading).toBe(true);

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.data).toEqual({ name: "shield" });
    expect(result.current.error).toBeUndefined();
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("surfaces errors when fetching fails", async () => {
    const fetcher = vi.fn().mockRejectedValue(new Error("offline"));
    const { result } = renderHook(() => useApi<Payload>(fetcher));

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.error).toBe("offline");
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("refetches when refetch is called", async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce({ name: "first" })
      .mockResolvedValueOnce({ name: "second" });

    const { result } = renderHook(() => useApi<Payload>(fetcher));

    await waitFor(() => expect(result.current.data).toEqual({ name: "first" }));

    await act(async () => {
      result.current.refetch();
    });

    await waitFor(() => expect(result.current.data).toEqual({ name: "second" }));

    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("fetches again when dependencies change", async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce({ name: "first" })
      .mockResolvedValueOnce({ name: "second" });

    const { result, rerender } = renderHook(
      ({ id }: { id: number }) => useApi<Payload>(fetcher, [id]),
      { initialProps: { id: 1 } },
    );

    await waitFor(() => expect(result.current.data).toEqual({ name: "first" }));

    rerender({ id: 2 });

    await waitFor(() => expect(result.current.data).toEqual({ name: "second" }));

    expect(fetcher).toHaveBeenCalledTimes(2);
  });
});

describe("useDebouncedValue", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("returns the starting value straight away", () => {
    const { result } = renderHook(() => useDebouncedValue("alpha", 300));

    expect(result.current).toBe("alpha");
  });

  it("holds the old value until the delay runs out", () => {
    const { result, rerender } = renderHook(
      ({ value }: { value: string }) => useDebouncedValue(value, 300),
      { initialProps: { value: "alpha" } },
    );

    rerender({ value: "beta" });

    act(() => {
      vi.advanceTimersByTime(299);
    });
    expect(result.current).toBe("alpha");

    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(result.current).toBe("beta");
  });

  it("restarts the wait when the value changes again", () => {
    const { result, rerender } = renderHook(
      ({ value }: { value: string }) => useDebouncedValue(value, 300),
      { initialProps: { value: "alpha" } },
    );

    rerender({ value: "beta" });
    act(() => {
      vi.advanceTimersByTime(200);
    });

    rerender({ value: "gamma" });
    act(() => {
      vi.advanceTimersByTime(200);
    });
    expect(result.current).toBe("alpha");

    act(() => {
      vi.advanceTimersByTime(100);
    });
    expect(result.current).toBe("gamma");
  });

  it("uses a default delay of 300 milliseconds", () => {
    const { result, rerender } = renderHook(
      ({ value }: { value: string }) => useDebouncedValue(value),
      { initialProps: { value: "alpha" } },
    );

    rerender({ value: "beta" });
    act(() => {
      vi.advanceTimersByTime(300);
    });

    expect(result.current).toBe("beta");
  });

  it("clears the pending timer on unmount", () => {
    const { rerender, unmount } = renderHook(
      ({ value }: { value: string }) => useDebouncedValue(value, 300),
      { initialProps: { value: "alpha" } },
    );

    rerender({ value: "beta" });
    expect(vi.getTimerCount()).toBeGreaterThan(0);

    unmount();

    expect(vi.getTimerCount()).toBe(0);
  });
});
