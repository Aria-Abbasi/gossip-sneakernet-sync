/** Frame bookkeeping shared by the QR transmitter and the camera receiver.
 *
 * A frame is base64url text over the binary layout
 *   [magic 1][version 1][session 8][block 4][k 2][seed 4][len 2][crc 4][fragment]
 * so the session id is the base64-decoded bytes 2..10, not a text prefix.
 */

export interface EncodeResponse {
  frames: string[];
  session_id: string;
  bytes: number;
  fps: number;
}

export interface DecodeResponse {
  payload_b64: string;
  bytes: number;
}

const HEADER_BYTES = 10;

function base64UrlBytes(frame: string): Uint8Array {
  const normalised = frame.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalised + "=".repeat((4 - (normalised.length % 4)) % 4);
  const raw = atob(padded);
  const bytes = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index += 1) {
    bytes[index] = raw.charCodeAt(index);
  }
  return bytes;
}

export function sessionOf(frame: string): string {
  const bytes = base64UrlBytes(frame);
  if (bytes.length < HEADER_BYTES) {
    throw new RangeError("frame is shorter than its header");
  }
  let hex = "";
  for (let index = 2; index < HEADER_BYTES; index += 1) {
    hex += (bytes[index] ?? 0).toString(16).padStart(2, "0");
  }
  return hex;
}

export function groupBySession(frames: string[]): Map<string, string[]> {
  const grouped = new Map<string, string[]>();
  for (const frame of frames) {
    let session: string;
    try {
      session = sessionOf(frame);
    } catch {
      continue;
    }
    const bucket = grouped.get(session);
    if (bucket === undefined) {
      grouped.set(session, [frame]);
    } else if (!bucket.includes(frame)) {
      bucket.push(frame);
    }
  }
  return grouped;
}

/** The most represented session is the one the camera is actually pointed at. */
export function dominantSession(frames: string[]): string | null {
  let best: string | null = null;
  let bestCount = 0;
  for (const [session, bucket] of groupBySession(frames)) {
    if (bucket.length > bestCount) {
      best = session;
      bestCount = bucket.length;
    }
  }
  return best;
}

export function nextIndex(index: number, length: number): number {
  if (length <= 0) {
    return 0;
  }
  return (index + 1) % length;
}

export function decodeBase64(value: string): Uint8Array {
  const raw = atob(value);
  const bytes = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index += 1) {
    bytes[index] = raw.charCodeAt(index);
  }
  return bytes;
}
