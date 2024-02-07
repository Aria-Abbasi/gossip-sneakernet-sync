// @vitest-environment jsdom

import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import jsQR from "jsqr";
import { afterEach, expect, it, vi } from "vitest";

import { App } from "./App";

vi.mock("jsqr", () => ({ default: vi.fn() }));

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it.each(["Stop camera", "Decode Now"])("flushes three captured frames with %s", async (action) => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const frames = ["first", "second", "third"];
  let scan = 0;
  vi.mocked(jsQR).mockImplementation(() => ({
    data: frames[scan++],
  } as ReturnType<typeof jsQR>));
  const post = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ payload_b64: "aGk=" }),
  });
  vi.stubGlobal("fetch", post);

  const stop = vi.fn();
  const media = vi.fn().mockResolvedValue({ getTracks: () => [{ stop }] });
  vi.stubGlobal("navigator", { mediaDevices: { getUserMedia: media } });
  vi.spyOn(HTMLVideoElement.prototype, "readyState", "get").mockReturnValue(2);
  vi.spyOn(HTMLVideoElement.prototype, "play").mockResolvedValue();
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
    drawImage: vi.fn(),
    getImageData: () => ({ data: new Uint8ClampedArray(4), width: 1, height: 1 }),
  } as unknown as CanvasRenderingContext2D);

  let tick: FrameRequestCallback | undefined;
  vi.stubGlobal("requestAnimationFrame", (callback: FrameRequestCallback) => {
    tick = callback;
    return 1;
  });
  vi.stubGlobal("cancelAnimationFrame", vi.fn());

  const container = document.createElement("div");
  const root = createRoot(container);
  const button = (label: string) =>
    Array.from(container.querySelectorAll("button")).find((item) => item.textContent?.trim() === label)!;
  try {
    await act(async () => root.render(createElement(App)));
    await act(async () => button("Scan with camera").click());
    act(() => {
      for (const frame of frames.keys()) {
        tick!(frame);
      }
    });
    expect(post).not.toHaveBeenCalled();

    await act(async () => button(action).click());
    expect(post).toHaveBeenCalledTimes(1);
    expect(post).toHaveBeenCalledWith("/api/qr/decode", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ frames }),
    });
    expect(stop).toHaveBeenCalledTimes(1);
    expect(container.querySelector("pre")?.textContent).toBe("hi");
  } finally {
    act(() => root.unmount());
  }
});
