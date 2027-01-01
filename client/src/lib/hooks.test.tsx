import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useApi, useDebouncedValue } from "./hooks";

type Payload = { name: string };

describe("useApi", () => {
  it("loads data on mount and clears the loading flag", async () => {
    const fetcher = vi.fn<() => Promise<Payload>>().mockResolvedValue({ name: "shield" });

    const { result } = renderHook(() => useApi<Payload>(fetcher));

    expect(result.current.loading).toBe(true);
    expect(result.current.data).toBeUndefined();
    expect(result.current.error).toBeUndefined();

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.data).toEqual({ name: "shield" });
    expect(result.current.error).toBeUndefined();
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("surfaces the error message when the fetcher rejects", async () => {
    const fetcher = vi.fn<() => Promise<Payload>>().mockRejectedValue(new Error("offline"));

    const { result } = renderHook(() => useApi<Payload>(fetcher));

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.data).toBeUndefined();
    expect(result.current.error).toBe("offline");
  });

  it("stringifies non-Error rejection values", async () => {
    const fetcher = vi.fn<() => Promise<Payload>>().mockRejectedValue("boom");

    const { result } = renderHook(() => useApi<Payload>(fetcher));

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.data).toBeUndefined();
    expect(result.current.error).toBe("boom");
  });

  it("re-runs the fetcher when deps change", async () => {
    const fetcher = vi
      .fn<(id: string) => Promise<Payload>>()
      .mockResolvedValueOnce({ name: "first" })
      .mockResolvedValueOnce({ name: "second" });

    const { result, rerender } = renderHook(
      ({ id }: { id: string }) => useApi<Payload>(() => fetcher(id), [id]),
      { initialProps: { id: "one" } },
    );

    await waitFor(() => expect(result.current.data).toEqual({ name: "first" }));

    rerender({ id: "two" });

    await waitFor(() => expect(result.current.data).toEqual({ name: "second" }));
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(fetcher).toHaveBeenNthCalledWith(1, "one");
    expect(fetcher).toHaveBeenNthCalledWith(2, "two");
  });

  it("re-runs the fetcher on refetch and preserves previous data on error", async () => {
    const fetcher = vi
      .fn<() => Promise<Payload>>()
      .mockResolvedValueOnce({ name: "initial" })
      .mockRejectedValueOnce(new Error("temporary failure"));

    const { result } = renderHook(() => useApi<Payload>(fetcher));

    await waitFor(() => expect(result.current.data).toEqual({ name: "initial" }));

    act(() => {
      result.current.refetch();
    });

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(result.current.data).toEqual({ name: "initial" });
    expect(result.current.error).toBe("temporary failure");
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
