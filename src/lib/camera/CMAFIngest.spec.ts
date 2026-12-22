import crypto from "crypto";
import { EventEmitter } from "events";
import http2 from "http2";
import {
  buildMediaPlaylist,
  buildMultivariantPlaylist,
  CMAFIngest,
  deriveClipKey,
  mapStatus,
  ntpToDate,
  sealSegment,
  sealStart,
} from "./CMAFIngest";
import { CMAFError } from "./SecureVideoTypes";

const cameraKey = crypto.randomBytes(32);
const key = deriveClipKey(0x1234n, cameraKey);

function open(sealed: Buffer): Buffer {
  const iv = sealed.subarray(0, 16);
  const tag = sealed.subarray(sealed.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key.contentKey, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(sealed.subarray(16, sealed.length - 16)), decipher.final()]);
}

describe("CMAFIngest", () => {
  test("derives the clip key id and content key from the camera key", () => {
    // key number in the upper bits, key type CMAF (1) at bit 14
    expect(key.keyIdString).toBe("12344000");
    expect(key.contentKey).toHaveLength(32);
    expect(key.contentKey).toEqual(Buffer.from(crypto.hkdfSync("sha256", cameraKey, Buffer.alloc(0), "HomeKit 1.0 CMAF Content", 32)));
    expect(deriveClipKey(0x1234n, cameraKey).contentKey).toEqual(key.contentKey);
  });

  test("seals segments as iv, ciphertext, tag", () => {
    const plaintext = crypto.randomBytes(1000);
    const sealed = sealSegment(key, plaintext);
    expect(sealed).toHaveLength(plaintext.length + 32);
    expect(open(sealed)).toEqual(plaintext);
    expect(sealSegment(key, plaintext)).not.toEqual(sealed);
  });

  test("seals the clip start as base64 json", () => {
    const startedAt = new Date("2026-09-15T00:00:00.000Z");
    const value = JSON.parse(Buffer.from(sealStart(key, startedAt), "base64").toString("utf8"));
    expect(value.method).toBe("AES-256-GCM");
    expect(value.kid).toBe(key.keyIdString);
    const sealed = Buffer.concat([
      Buffer.from(value.iv, "base64"),
      Buffer.from(value.ciphertext, "base64"),
      Buffer.from(value.tag, "base64"),
    ]);
    expect(open(sealed).toString("utf8")).toBe("2026-09-15T00:00:00.000Z");
  });

  test("builds the multivariant playlist", () => {
    const sensor = "6d3b7b46-8a7d-4a8f-9c5a-1f7e0f0c0b1a";
    const playlist = buildMultivariantPlaylist(key, new Date("2026-09-15T00:00:00.000Z"), sensor, {
      codecs: "hvc1.1.6.L120.B0",
      width: 1920,
      height: 1080,
      bitrate: 1700000,
    });
    const lines = playlist.split("\n");
    expect(lines[0]).toBe("#EXTM3U");
    expect(lines).toContain("#EXT-X-VERSION:11");
    expect(lines).toContain("#EXT-X-INDEPENDENT-SEGMENTS");
    expect(lines).toContain(`#EXT-X-SESSION-KEY:METHOD=AES-256-GCM,URI="hksv3:${key.keyIdString}.key"`);
    expect(lines).toContain(`#EXT-X-SESSION-DATA:DATA-ID="com.apple.homekit.sensor-id",VALUE="${sensor.toUpperCase()}"`);
    expect(lines).toContain("#EXT-X-STREAM-INF:BANDWIDTH=1700000,AVERAGE-BANDWIDTH=1700000,CODECS=\"hvc1.1.6.L120.B0\",RESOLUTION=1920x1080");
    expect(lines[lines.indexOf("#EXT-X-STREAM-INF:BANDWIDTH=1700000,AVERAGE-BANDWIDTH=1700000,CODECS=\"hvc1.1.6.L120.B0\",RESOLUTION=1920x1080") + 1]).toBe("video/index.m3u8");

    const timestamp = lines.find(line => line.includes("com.apple.encrypted-datetime.timestamp"))!;
    const value = JSON.parse(Buffer.from(/VALUE="([^"]+)"/.exec(timestamp)![1], "base64").toString("utf8"));
    const sealed = Buffer.concat([
      Buffer.from(value.iv, "base64"),
      Buffer.from(value.ciphertext, "base64"),
      Buffer.from(value.tag, "base64"),
    ]);
    expect(value.kid).toBe(key.keyIdString);
    expect(open(sealed).toString("utf8")).toBe("2026-09-15T00:00:00.000Z");
  });

  test("builds the media playlist from the segment durations", () => {
    const initial = buildMediaPlaylist(key, [], false).split("\n");
    expect(initial).toContain("#EXT-X-VERSION:11");
    expect(initial).toContain("#EXT-X-TARGETDURATION:15");
    expect(initial).toContain("#EXT-X-MEDIA-SEQUENCE:1001");
    expect(initial).toContain("#EXT-X-MAP:URI=\"video.init\"");
    expect(initial).toContain(`#EXT-X-KEY:METHOD=AES-256-GCM,URI="hksv3:${key.keyIdString}.key"`);
    expect(initial.some(line => line.startsWith("#EXTINF"))).toBe(false);
    expect(initial).not.toContain("#EXT-X-ENDLIST");

    const ended = buildMediaPlaylist(key, [4, 4.5], true).split("\n");
    expect(ended).toContain("#EXT-X-TARGETDURATION:15");
    expect(ended.slice(ended.indexOf("#EXTINF:4.000000,"))).toEqual([
      "#EXTINF:4.000000,",
      "segment_1001.m4s",
      "#EXTINF:4.500000,",
      "segment_1002.m4s",
      "#EXT-X-ENDLIST",
      "",
    ]);
  });

  test("maps http statuses to cmaf errors", () => {
    expect(mapStatus(400)).toBe(CMAFError.HTTP_BAD_REQUEST);
    expect(mapStatus(401)).toBe(CMAFError.HTTP_INVALID_TOKEN);
    expect(mapStatus(403)).toBe(CMAFError.HTTP_INVALID_TOKEN);
    expect(mapStatus(404)).toBe(CMAFError.HTTP_NOT_FOUND);
    expect(mapStatus(412)).toBe(CMAFError.HTTP_INIT_MISSING);
    expect(mapStatus(415)).toBe(CMAFError.HTTP_UNSUPPORTED_MEDIA_TYPE);
    expect(mapStatus(503)).toBe(CMAFError.HTTP_SERVICE_UNAVAILABLE);
    expect(mapStatus(500)).toBe(CMAFError.HTTP_INTERNAL_SERVER_ERROR);
    expect(mapStatus(418)).toBe(CMAFError.UNKNOWN);
  });

  test("uploads a clip in the accepted CMAF/HLS order and headers", async () => {
    const requests: { path: string, headers: Record<string, string>, body: Buffer }[] = [];
    const client = {
      on() { return this; },
      close() { },
      request(options: Record<string, string>) {
        const request = new EventEmitter() as EventEmitter & { end(body: Buffer): void };
        request.end = body => {
          requests.push({ path: options[":path"], headers: options, body });
          process.nextTick(() => {
            request.emit("response", { ":status": 201 });
            request.emit("data", Buffer.from("created"));
            request.emit("end");
          });
        };
        return request;
      },
    };
    const connect = jest.spyOn(http2, "connect").mockReturnValue(client as any);
    let stopped: () => void;
    const done = new Promise<void>(resolve => stopped = resolve);

    const ingest = new CMAFIngest({
      async *streamClip() {
        yield { type: "init" as const, data: Buffer.from("init"), startedAt: new Date("2026-09-15T00:00:00.000Z") };
        yield { type: "media" as const, data: Buffer.from("segment"), duration: 2.5, last: true };
      },
    }, {
      sensorUUID: "6d3b7b46-8a7d-4a8f-9c5a-1f7e0f0c0b1a",
      media: { codecs: "hvc1.1.6.L120.B0", width: 3840, height: 2160, bitrate: 4500000 },
      userAgent: "HKSV/3.0 Test-1.0 (Test; Camera; 1.0)",
      nextSessionId: () => 7n,
      credentials: () => ({
        publishingPoint: { url: "https://ingest.test/point/", serverCACertificates: [Buffer.from("ca")] },
        privateKey: "private-key",
        clientCertificate: Buffer.from("certificate"),
        keys: [{ keyNumber: 0x1234n, key: Buffer.alloc(32, 1) }],
        currentKeyNumber: 0x1234n,
      }),
      reportSessionStart() { },
      reportSessionStop() { stopped(); },
      reportError(_id, error, detail) { throw new Error(`${error}: ${detail}`); },
    });

    try {
      const clipId = ingest.handleUploadCommand({
        sessionId: 4242n,
        command: 1 as any,
        start: (BigInt(Math.floor(Date.now() / 1000) + 2_208_988_800) << 32n),
      });
      expect(clipId).toBe(7n);
      await done;
      expect(requests.map(request => request.path)).toEqual([
        "/point/session_7/index.m3u8",
        "/point/session_7/video/index.m3u8",
        "/point/session_7/video/video.init",
        "/point/session_7/video/segment_1001.m4s",
        "/point/session_7/video/index.m3u8",
      ]);
      for (const request of requests)
        expect(request.headers["user-agent"]).toBe("HKSV/3.0 Test-1.0 (Test; Camera; 1.0)");
      expect(requests[3].headers["x-extinf-duration"]).toBe("2.50000");
      expect(requests[3].headers["content-type"]).toBe("video/iso.segment");
      expect(requests[1].body.toString()).toContain("#EXT-X-TARGETDURATION:15");
      expect(requests[1].body.toString()).not.toContain("#EXTINF");
      const closing = requests[4].body.toString();
      expect(closing).toContain("#EXT-X-TARGETDURATION:15");
      expect(closing).toContain("#EXTINF:2.500000,");
      expect(closing).toContain("segment_1001.m4s");
      expect(closing).toContain("#EXT-X-ENDLIST");
      expect(requests[0].body.toString()).toContain('URI="hksv3:12344000.key"');
    }
    finally {
      ingest.destroy();
      connect.mockRestore();
    }
  });

  test("STOP aborts the clip generator and closes the upload", async () => {
    const requests: { path: string, headers: Record<string, string>, body: Buffer }[] = [];
    const client = {
      on() { return this; },
      close() { },
      request(options: Record<string, string>) {
        const request = new EventEmitter() as EventEmitter & { end(body: Buffer): void };
        request.end = body => {
          requests.push({ path: options[":path"], headers: options, body });
          process.nextTick(() => {
            request.emit("response", { ":status": 201 });
            request.emit("data", Buffer.from("created"));
            request.emit("end");
          });
        };
        return request;
      },
    };
    const connect = jest.spyOn(http2, "connect").mockReturnValue(client as any);
    let aborted = false;
    let stopped: () => void;
    const done = new Promise<void>(resolve => stopped = resolve);

    const ingest = new CMAFIngest({
      async *streamClip(request) {
        yield { type: "init" as const, data: Buffer.from("init"), startedAt: new Date() };
        await new Promise<void>(resolve => {
          if (request.signal.aborted)
            return resolve();
          request.signal.addEventListener("abort", () => resolve(), { once: true });
        });
        aborted = true;
      },
    }, {
      sensorUUID: "6d3b7b46-8a7d-4a8f-9c5a-1f7e0f0c0b1a",
      media: { codecs: "hvc1.1.6.L120.B0", width: 3840, height: 2160, bitrate: 4500000 },
      userAgent: "HKSV/3.0 Test-1.0 (Test; Camera; 1.0)",
      nextSessionId: () => 9n,
      credentials: () => ({
        publishingPoint: { url: "https://ingest.test/point/", serverCACertificates: [Buffer.from("ca")] },
        privateKey: "private-key",
        clientCertificate: Buffer.from("certificate"),
        keys: [{ keyNumber: 0x1234n, key: Buffer.alloc(32, 1) }],
        currentKeyNumber: 0x1234n,
      }),
      reportSessionStart() { },
      reportSessionStop() { stopped(); },
      reportError(_id, error, detail) { throw new Error(`${error}: ${detail}`); },
    });

    try {
      const clipId = ingest.handleUploadCommand({
        sessionId: 77n,
        command: 1 as any,
        start: (BigInt(Math.floor(Date.now() / 1000) + 2_208_988_800) << 32n),
      });
      expect(clipId).toBe(9n);
      await new Promise(resolve => setTimeout(resolve, 25));
      expect(requests.map(request => request.path)).toEqual([
        "/point/session_9/index.m3u8",
        "/point/session_9/video/index.m3u8",
        "/point/session_9/video/video.init",
      ]);
      expect(ingest.handleUploadCommand({ sessionId: 77n, command: 3 as any })).toBe(9n);
      await done;
      expect(aborted).toBe(true);
      expect(requests[requests.length - 1].path).toBe("/point/session_9/video/index.m3u8");
      expect(requests[requests.length - 1].body.toString()).toContain("#EXT-X-ENDLIST");
    }
    finally {
      ingest.destroy();
      connect.mockRestore();
    }
  });

  test("converts ntp timestamps", () => {
    const unixSeconds = Math.floor(Date.UTC(2026, 8, 14, 14, 54, 44) / 1000);
    const ntp = (BigInt(unixSeconds) + 2_208_988_800n) << 32n;
    expect(ntpToDate(ntp).toISOString()).toBe("2026-09-14T14:54:44.000Z");
    expect(Math.abs(ntpToDate(undefined).getTime() - Date.now())).toBeLessThan(1000);
    expect(Math.abs(ntpToDate(5n).getTime() - Date.now())).toBeLessThan(1000);
  });
});
