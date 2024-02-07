import { describe, expect, it } from "vitest";

import { decodeBase64, dominantSession, groupBySession, nextIndex, sessionOf } from "./frames";

/** Build a frame with the documented binary header, base64url encoded like the server does. */
function makeFrame(sessionHex: string, block = 0): string {
  const bytes = new Uint8Array(26);
  bytes[0] = 0x4d;
  bytes[1] = 1;
  for (let index = 0; index < 8; index += 1) {
    bytes[2 + index] = parseInt(sessionHex.slice(index * 2, index * 2 + 2), 16);
  }
  bytes[10] = block & 0xff;
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("frame sessions", () => {
  it("reads the session id out of the binary header", () => {
    expect(sessionOf(makeFrame("0011223344556677"))).toBe("0011223344556677");
  });

  it("rejects a frame shorter than its header", () => {
    expect(() => sessionOf("AAAA")).toThrow(RangeError);
  });

  it("groups frames and drops duplicates", () => {
    const grouped = groupBySession([
      makeFrame("aa00000000000001", 0),
      makeFrame("aa00000000000001", 1),
      makeFrame("aa00000000000001", 0),
      makeFrame("bb00000000000002", 0),
    ]);
    expect(grouped.get("aa00000000000001")?.length).toBe(2);
    expect(grouped.get("bb00000000000002")?.length).toBe(1);
  });

  it("ignores unparsable frames instead of throwing", () => {
    expect(groupBySession(["nope", makeFrame("cc00000000000003")]).size).toBe(1);
  });

  it("picks the most represented session", () => {
    const frames = [
      makeFrame("aa00000000000001"),
      makeFrame("bb00000000000002"),
      makeFrame("bb00000000000002", 1),
      makeFrame("bb00000000000002", 2),
    ];
    expect(dominantSession(frames)).toBe("bb00000000000002");
    expect(dominantSession([])).toBeNull();
  });

  it("wraps the playback index", () => {
    expect(nextIndex(0, 3)).toBe(1);
    expect(nextIndex(2, 3)).toBe(0);
    expect(nextIndex(5, 0)).toBe(0);
  });

  it("advances through every frame and loops", () => {
    let index = 0;
    const seen: number[] = [];
    for (let step = 0; step < 5; step += 1) {
      index = nextIndex(index, 3);
      seen.push(index);
    }
    expect(seen).toEqual([1, 2, 0, 1, 2]);
  });

  it("decodes base64 to bytes", () => {
    expect(Array.from(decodeBase64("aGk="))).toEqual([104, 105]);
    expect(decodeBase64("").length).toBe(0);
  });
});
