import { useCallback, useEffect, useRef, useState } from "react";
import jsQR from "jsqr";
import QRCode from "qrcode";

import { decodeBase64, nextIndex } from "./lib/frames";

const API_BASE = (import.meta.env.VITE_API_BASE ?? "").replace(/\/+$/, "");
type Mode = "idle" | "sending" | "receiving" | "done" | "error";

export function App(): JSX.Element {
  const [text, setText] = useState("mesh note for the air gap");
  const [mode, setMode] = useState<Mode>("idle");
  const [frames, setFrames] = useState<string[]>([]);
  const [index, setIndex] = useState(0);
  const [received, setReceived] = useState<string[]>([]);
  const [payload, setPayload] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const collectedRef = useRef<string[]>([]);

  const draw = useCallback(async (frame: string) => {
    const canvas = canvasRef.current;
    if (!canvas) {
      return;
    }
    await QRCode.toCanvas(canvas, frame, { margin: 1, width: 360, errorCorrectionLevel: "L" });
  }, []);

  useEffect(() => {
    if (frames.length === 0) {
      return;
    }
    void draw(frames[index] ?? frames[0] ?? "");
  }, [draw, frames, index]);

  useEffect(() => {
    if (mode !== "sending" || frames.length < 2) {
      return;
    }
    const timer = window.setInterval(() => setIndex((value) => nextIndex(value, frames.length)), 160);
    return () => window.clearInterval(timer);
  }, [frames.length, mode]);

  const transmit = useCallback(async () => {
    setError(null);
    setMode("sending");
    try {
      const payloadB64 = btoa(String.fromCharCode(...new TextEncoder().encode(text)));
      const response = await fetch(`${API_BASE}/api/qr/encode`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ payload_b64: payloadB64 }),
      });
      const body = await response.json();
      if (!response.ok) {
        throw new Error(body?.detail ?? `encode failed with ${response.status}`);
      }
      setFrames(body.frames as string[]);
      setIndex(0);
    } catch (cause) {
      setMode("error");
      setError(cause instanceof Error ? cause.message : "encode failed");
    }
  }, [text]);

  const closeCamera = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    streamRef.current?.getTracks().forEach((track) => track.stop());
    streamRef.current = null;
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  const finishReceive = useCallback(async (collected: string[]) => {
    // The server picks the dominant session and ignores frames from another transmitter, so the
    // client forwards everything it saw rather than filtering on a guessed id.
    const response = await fetch(`${API_BASE}/api/qr/decode`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ frames: collected }),
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body?.detail ?? `decode failed with ${response.status}`);
    }
    if (collected !== collectedRef.current) {
      return;
    }
    closeCamera();
    setError(null);
    setPayload(new TextDecoder().decode(decodeBase64(body.payload_b64)));
    setMode("done");
  }, [closeCamera]);

  const decodeNow = useCallback(() => {
    const collected = collectedRef.current;
    if (collected.length > 0) {
      setError(null);
      void finishReceive(collected).catch((cause: unknown) => {
        if (collected === collectedRef.current) {
          setError(cause instanceof Error ? cause.message : "decode failed");
        }
      });
    }
  }, [finishReceive]);

  const stopReceiver = useCallback(() => {
    closeCamera();
    setMode("idle");
    if (collectedRef.current.length === 0) {
      collectedRef.current = [];
    }
    decodeNow();
  }, [closeCamera, decodeNow]);

  const receive = useCallback(async () => {
    setError(null);
    setReceived([]);
    setPayload(null);
    setMode("receiving");
    const collected: string[] = [];
    collectedRef.current = collected;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      const video = videoRef.current;
      if (collected !== collectedRef.current || !video) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      streamRef.current = stream;
      video.srcObject = stream;
      await video.play();
      if (streamRef.current !== stream) {
        return;
      }
      const canvas = document.createElement("canvas");
      const context = canvas.getContext("2d", { willReadFrequently: true });
      const tick = () => {
        if (streamRef.current !== stream) {
          return;
        }
        if (!context || video.readyState < 2) {
          rafRef.current = requestAnimationFrame(tick);
          return;
        }
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        context.drawImage(video, 0, 0, canvas.width, canvas.height);
        const image = context.getImageData(0, 0, canvas.width, canvas.height);
        const found = jsQR(image.data, image.width, image.height, { inversionAttempts: "dontInvert" });
        if (found && found.data && !collected.includes(found.data)) {
          collected.push(found.data);
          setReceived([...collected]);
          if (collected.length % 20 === 0) {
            void finishReceive(collected).catch(() => undefined);
          }
        }
        rafRef.current = requestAnimationFrame(tick);
      };
      rafRef.current = requestAnimationFrame(tick);
    } catch (cause) {
      if (collected === collectedRef.current) {
        closeCamera();
        setMode("error");
        setError(cause instanceof Error ? cause.message : "camera unavailable");
      }
    }
  }, [closeCamera, finishReceive]);

  useEffect(() => () => {
    collectedRef.current = [];
    closeCamera();
  }, [closeCamera]);

  return (
    <main className="shell">
      <header>
        <h1>Mesh sneakernet</h1>
        <p className="lede">
          Move a payload across an air gap: this page animates the fountain-coded QR frames the
          service produces, and the camera side collects frames back into the original bytes.
        </p>
      </header>

      <section className="panel">
        <h2>Transmit</h2>
        <label htmlFor="payload">Payload</label>
        <textarea id="payload" rows={3} value={text} onChange={(event) => setText(event.target.value)} />
        <div className="row">
          <button type="button" onClick={transmit} disabled={mode === "sending" && frames.length > 0}>
            Generate frames
          </button>
          <span className="chip">{frames.length} frames</span>
          <span className="chip">frame {frames.length ? index + 1 : 0}/{frames.length}</span>
        </div>
        <canvas ref={canvasRef} width={360} height={360} aria-label="Animated QR frame" role="img" />
      </section>

      <section className="panel">
        <h2>Receive</h2>
        <div className="row">
          <button type="button" onClick={mode === "receiving" ? stopReceiver : receive}>
            {mode === "receiving" ? "Stop camera" : "Scan with camera"}
          </button>
          <button type="button" onClick={decodeNow} disabled={received.length === 0}>
            Decode Now
          </button>
          <span className="chip">{received.length} frames captured</span>
        </div>
        <video ref={videoRef} muted playsInline className="video" aria-label="Camera preview" />
        {payload !== null ? (
          <div className="decoded">
            <h3>Recovered payload</h3>
            <pre>{payload}</pre>
          </div>
        ) : null}
        {error ? <p className="error" role="alert">{error}</p> : null}
        <p className="hint">
          Frames decode server-side with the same fountain codec the CLI uses, so a partial capture
          from a broken screen still recovers once enough droplets arrive.
        </p>
      </section>
    </main>
  );
}
