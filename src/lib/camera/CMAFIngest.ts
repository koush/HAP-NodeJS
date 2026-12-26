import crypto from "crypto";
import createDebug from "debug";
import http2 from "http2";

import { BufferUploadCommandType, CMAFError } from "./SecureVideoTypes";

import type { BufferUploadCommandRequest } from "./SecureVideoTypes";
import type { CMAFRecordingDelegate, SecureVideoIngestCredentials } from "../controller/SecureVideoController";

const debug = createDebug("HAP-NodeJS:SecureVideo:Ingest");

const TRACK_NAME = "video";
const FIRST_SEGMENT_NUMBER = 1001;
const SEGMENT_DURATION_SECONDS = 2;
const TARGET_DURATION_SECONDS = 15;
const PLAYLIST_CONTENT_TYPE = "application/vnd.apple.mpegurl";

// the HomeKit HomeHub derives the clip content key from the camera key with HKDF-SHA256, empty salt, and
// expects every segment as AES-256-GCM with a 16-byte IV in front and the tag behind
const CONTENT_KEY_INFO = "HomeKit 1.0 CMAF Content";
const CONTENT_KEY_LENGTH = 32;
const KEY_TYPE_CMAF = 1n;
const IV_LENGTH = 16;
const TAG_LENGTH = 16;
const NTP_EPOCH_OFFSET_SECONDS = 2_208_988_800;
const NTP_SECOND = 1n << 32n;

/**
 * Media description the controller advertises in the HLS multivariant playlist.
 *
 * @group Camera Secure Video
 */
export interface CMAFMediaDescription {
  /** HLS codecs attribute, e.g. `hvc1.1.6.L120.B0` */
  codecs: string;
  width: number;
  height: number;
  /** bits per second */
  bitrate: number;
}

/**
 * Everything the ingest needs from the controller: the negotiated credentials, the advertised media description and
 * the event reporters. Keeps the credential and event handling internal to the controller.
 *
 * @group Camera Secure Video
 */
export interface CMAFIngestContext {
  sensorUUID: string;
  media: CMAFMediaDescription;
  /** the HKSV/3.0 User-Agent required by the iCloud ingest service on every request */
  userAgent: string;
  /** camera-owned, persistent, monotonically increasing clip session number (folder / clip id) */
  nextSessionId(): bigint;
  credentials(): SecureVideoIngestCredentials;
  reportSessionStart(cmafSessionId: bigint): void;
  /** `detail` summarizes the optional playlist requests, for logging only */
  reportSessionStop(cmafSessionId: bigint, detail?: string): void;
  /** `detail` names the failed request or the transport error, for logging only */
  reportError(cmafSessionId: bigint, error: CMAFError, detail?: string): void;
}

/**
 * Content key of one clip, derived from the camera key the HomeKit HomeHub provisioned.
 *
 * @group Camera Secure Video
 */
export interface ClipKey {
  /** key id as it appears in the HLS key URIs */
  keyIdString: string;
  contentKey: Buffer;
}

interface UploadSession {
  clipId: bigint;
  cmafSessionId: bigint;
  startedAt: Date;
  abort: AbortController;
  /** Privacy shutdown cancels any pending PUTs. A normal hub STOP still finalizes the playlist. */
  cancelled?: boolean;
  client?: http2.ClientHttp2Session;
  /** no further hub command is expected, the session is dropped once the upload ends */
  finalize: boolean;
  /** the hub sent stop, the upload ends with the next fragment */
  stopRequested: boolean;
  finished: boolean;
}

interface PutResult {
  status: number;
  /** first bytes of the response body, the ingest edge explains rejections there */
  body: string;
}

function put(client: http2.ClientHttp2Session, path: string, body: Buffer, contentType: string, headers: Record<string, string>): Promise<PutResult> {
  return new Promise((resolve, reject) => {
    const request = client.request({
      ":method": "PUT",
      ":path": path,
      "content-type": contentType,
      "content-length": body.length,
      ...headers,
    });

    let status = 0;
    const chunks: Buffer[] = [];
    request.on("response", headers => {
      status = Number(headers[":status"]);
    });
    request.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
    });
    request.on("end", () => {
      const response = Buffer.concat(chunks).toString("utf8").slice(0, 512);
      debug("PUT %s (%d bytes) -> %d %s", path.slice(path.indexOf("session_")), body.length, status, response);
      resolve({ status, body: response });
    });
    request.on("error", reject);
    request.on("close", () => reject(new Error("ingest request closed before response")));
    request.end(body);
  });
}

/**
 * Derives the clip content key and key id from a provisioned camera key.
 *
 * @group Camera Secure Video
 */
export function deriveClipKey(keyNumber: bigint, cameraKey: Buffer): ClipKey {
  const keyId = (keyNumber << 16n) | (KEY_TYPE_CMAF << 14n);
  return {
    keyIdString: keyId.toString(16),
    contentKey: Buffer.from(crypto.hkdfSync("sha256", cameraKey, Buffer.alloc(0), CONTENT_KEY_INFO, CONTENT_KEY_LENGTH)),
  };
}

function seal(key: ClipKey, plaintext: Buffer): { iv: Buffer, ciphertext: Buffer, tag: Buffer } {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv("aes-256-gcm", key.contentKey, iv, { authTagLength: TAG_LENGTH });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, ciphertext, tag: cipher.getAuthTag() };
}

/**
 * Seals an fMP4 segment for upload: 16-byte IV, AES-256-GCM ciphertext, 16-byte tag.
 *
 * @group Camera Secure Video
 */
export function sealSegment(key: ClipKey, plaintext: Buffer): Buffer {
  const { iv, ciphertext, tag } = seal(key, plaintext);
  return Buffer.concat([iv, ciphertext, tag]);
}

/**
 * Seals a playlist session data value: JSON with base64 fields, itself base64 inside the VALUE attribute.
 *
 * @group Camera Secure Video
 */
export function sealStart(key: ClipKey, startedAt: Date): string {
  const { iv, ciphertext, tag } = seal(key, Buffer.from(startedAt.toISOString(), "utf8"));
  const value = {
    method: "AES-256-GCM",
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    tag: tag.toString("base64"),
    kid: key.keyIdString,
  };
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64");
}

function keyAttributes(key: ClipKey): string {
  return `METHOD=AES-256-GCM,URI="hksv3:${key.keyIdString}.key"`;
}

/**
 * Builds the HLS multivariant playlist of a clip.
 *
 * @group Camera Secure Video
 */
export function buildMultivariantPlaylist(key: ClipKey, startedAt: Date, sensorUUID: string, media: CMAFMediaDescription): string {
  const { codecs, width, height, bitrate } = media;
  return [
    "#EXTM3U",
    "#EXT-X-VERSION:11",
    "#EXT-X-INDEPENDENT-SEGMENTS",
    `#EXT-X-SESSION-KEY:${keyAttributes(key)}`,
    `#EXT-X-SESSION-DATA:DATA-ID="com.apple.encrypted-datetime.timestamp",VALUE="${sealStart(key, startedAt)}"`,
    `#EXT-X-SESSION-DATA:DATA-ID="com.apple.homekit.sensor-id",VALUE="${sensorUUID.toUpperCase()}"`,
    `#EXT-X-STREAM-INF:BANDWIDTH=${bitrate},AVERAGE-BANDWIDTH=${bitrate},CODECS="${codecs}",RESOLUTION=${width}x${height}`,
    `${TRACK_NAME}/index.m3u8`,
    "",
  ].join("\n");
}

/**
 * Builds the HLS media playlist of a clip from the uploaded segment durations in seconds.
 *
 * @group Camera Secure Video
 */
export function buildMediaPlaylist(key: ClipKey, durations: number[], ended: boolean): string {
  const lines = [
    "#EXTM3U",
    "#EXT-X-VERSION:11",
    `#EXT-X-TARGETDURATION:${TARGET_DURATION_SECONDS}`,
    `#EXT-X-MEDIA-SEQUENCE:${FIRST_SEGMENT_NUMBER}`,
    "#EXT-X-PLAYLIST-TYPE:EVENT",
    "#EXT-X-INDEPENDENT-SEGMENTS",
    `#EXT-X-KEY:${keyAttributes(key)}`,
    `#EXT-X-MAP:URI="${TRACK_NAME}.init"`,
  ];
  durations.forEach((duration, index) => {
    lines.push(`#EXTINF:${duration.toFixed(6)},`, `segment_${FIRST_SEGMENT_NUMBER + index}.m4s`);
  });
  if (ended) {
    lines.push("#EXT-X-ENDLIST");
  }
  lines.push("");
  return lines.join("\n");
}

/**
 * Converts an NTP timestamp of the buffer upload command to a date, falling back to now.
 *
 * @group Camera Secure Video
 */
export function ntpToDate(ntp: bigint | undefined): Date {
  if (ntp === undefined || ntp < 1n << 32n) {
    return new Date();
  }
  const seconds = Number(ntp >> 32n) - NTP_EPOCH_OFFSET_SECONDS;
  const fraction = Number(ntp & 0xffffffffn) / 0x100000000;
  return new Date((seconds + fraction) * 1000);
}

/**
 * The hub advances from the first producer time by whole milliseconds. Its activity and upload commands
 * omit the sensor UUID, so give each sensor a distinct fraction of a millisecond in the HDS fragment.
 * @group Camera Secure Video
 */
export function stampSensorTime(data: Buffer, index: number, count: number): Buffer {
  if (count <= 1) {
    return data;
  }
  let stamped: Buffer | undefined;
  for (let offset = 0; offset + 8 <= data.length;) {
    const size = data.readUInt32BE(offset);
    if (size < 8 || offset + size > data.length) {
      break;
    }
    // FFmpeg writes top-level prft boxes. Never search inside the encoded media or mutate a delegate's buffer.
    if (size >= 28 && data.toString("latin1", offset + 4, offset + 8) === "prft") {
      const time = data.readBigUInt64BE(offset + 16);
      const ms = (time * 1000n + NTP_SECOND / 2n) / NTP_SECOND;
      const slot = BigInt(index) * NTP_SECOND / (1000n * BigInt(count));
      stamped ??= Buffer.from(data);
      stamped.writeBigUInt64BE(BigInt.asUintN(64, ms * NTP_SECOND / 1000n + slot), offset + 16);
    }
    offset += size;
  }
  return stamped ?? data;
}

/**
 * Round to the nearest sensor slot, wrapping a timestamp just below a whole millisecond back to sensor zero.
 * @group Camera Secure Video
 */
export function sensorIndexForTime(start: bigint, count: number): number {
  const fraction = BigInt.asUintN(32, start * 1000n);
  return Number((fraction * BigInt(count) + NTP_SECOND / 2n) / NTP_SECOND) % count;
}

function trailingSlash(pathname: string): string {
  return pathname.endsWith("/") ? pathname : `${pathname}/`;
}

function toPem(der: Buffer): string {
  const lines = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

/**
 * Maps a publishing point HTTP status to the CMAF error reported to the HomeKit HomeHub.
 *
 * @group Camera Secure Video
 */
export function mapStatus(status: number): CMAFError {
  switch (status) {
  case 400:
    return CMAFError.HTTP_BAD_REQUEST;
  case 401:
  case 403:
    return CMAFError.HTTP_INVALID_TOKEN;
  case 404:
    return CMAFError.HTTP_NOT_FOUND;
  case 412:
    return CMAFError.HTTP_INIT_MISSING;
  case 415:
    return CMAFError.HTTP_UNSUPPORTED_MEDIA_TYPE;
  case 503:
    return CMAFError.HTTP_SERVICE_UNAVAILABLE;
  default:
    return status >= 500 ? CMAFError.HTTP_INTERNAL_SERVER_ERROR : CMAFError.UNKNOWN;
  }
}

/**
 * Uploads HomeKit Secure Video clips to the CMAF publishing point. The media is supplied by a {@link CMAFRecordingDelegate}
 * as raw fMP4 segments; this seals them, builds the HLS playlists and PUTs everything over HTTP/2 with the client
 * certificate the controller manages.
 *
 * @group Camera Secure Video
 */
export class CMAFIngest {
  private readonly sessions = new Map<bigint, UploadSession>();

  constructor(private readonly delegate: CMAFRecordingDelegate, private readonly context: CMAFIngestContext) {}

  /** Only a new Start needs a timestamp. Retries and Stop belong to the original hub session. */
  static routeUploadCommand(ingests: readonly (CMAFIngest | undefined)[], request: BufferUploadCommandRequest): bigint {
    const existing = ingests.find(ingest => ingest?.sessions.has(request.sessionId));
    if (existing) {
      return existing.handleUploadCommand(request);
    }
    if (ingests.length > 1 && request.start === undefined) {
      return 0n;
    }
    const index = request.start === undefined ? 0 : sensorIndexForTime(request.start, ingests.length);
    return ingests[index]?.handleUploadCommand(request) ?? 0n;
  }

  handleUploadCommand(request: BufferUploadCommandRequest): bigint {
    const existing = this.sessions.get(request.sessionId);

    if (request.command === BufferUploadCommandType.STOP) {
      if (existing) {
        existing.finalize = true;
        existing.stopRequested = true;
        existing.abort.abort();
        if (existing.finished) {
          this.sessions.delete(request.sessionId);
        }
        return existing.clipId;
      }
      debug("stop for unknown session %s", request.sessionId);
      return 0n;
    }

    if (existing) {
      return existing.clipId;
    }

    const cmafSessionId = this.context.nextSessionId();
    const session: UploadSession = {
      clipId: cmafSessionId,
      cmafSessionId,
      startedAt: ntpToDate(request.start),
      abort: new AbortController(),
      finalize: request.command === BufferUploadCommandType.START_AND_STOP,
      stopRequested: false,
      finished: false,
    };
    this.sessions.set(request.sessionId, session);

    // the session ends with the hub's stop command, which may arrive after the upload itself ended
    this.upload(request, session).finally(() => {
      session.finished = true;
      if (session.finalize && this.sessions.get(request.sessionId) === session) {
        this.sessions.delete(request.sessionId);
      }
    });
    return session.clipId;
  }

  destroy(): void {
    for (const session of this.sessions.values()) {
      session.cancelled = true;
      session.abort.abort();
      session.client?.destroy?.();
    }
    this.sessions.clear();
  }

  private async upload(request: BufferUploadCommandRequest, session: UploadSession): Promise<void> {
    const cmafSessionId = session.cmafSessionId;
    const credentials = this.context.credentials();
    const { publishingPoint, privateKey, clientCertificate, ca } = credentials;
    const cameraKey = credentials.keys.find(entry => entry.keyNumber === credentials.currentKeyNumber) ?? credentials.keys.at(-1);
    if (!publishingPoint || !privateKey || !clientCertificate || !cameraKey) {
      debug("upload ignored, ingest is not provisioned");
      this.context.reportError(cmafSessionId, CMAFError.INVALID_STATE);
      return;
    }

    const clipKey = deriveClipKey(cameraKey.keyNumber, cameraKey.key);
    const url = new URL(publishingPoint.url);
    const userAgent = this.context.userAgent;
    const client = http2.connect(url.origin, {
      key: privateKey,
      cert: [toPem(clientCertificate), ...(ca ? [toPem(ca)] : [])].join(""),
      ca: publishingPoint.serverCACertificates.map(toPem),
    });
    session.client = client;
    client.on("error", error => debug("http2 session error: %s", error.message));

    // the ingest edge routes exactly session_<N>/index.m3u8, session_<N>/<track>/index.m3u8,
    // session_<N>/<track>/<track>.init and session_<N>/<track>/segment_<n>.m4s
    const base = trailingSlash(url.pathname) + `session_${cmafSessionId}/`;
    const multivariantPath = `${base}index.m3u8`;
    const mediaPlaylistPath = `${base}${TRACK_NAME}/index.m3u8`;
    const initPath = `${base}${TRACK_NAME}/${TRACK_NAME}.init`;

    this.context.reportSessionStart(cmafSessionId);
    debug("session %s starting (clip %s, key %s)", cmafSessionId, session.clipId, cameraKey.keyNumber);

    const clip = this.delegate.streamClip({ cmafSessionId, command: request, signal: session.abort.signal });
    let index = 0;
    try {
      const first = await clip.next();
      if (session.cancelled) {
        return;
      }
      if (first.done || first.value.type !== "init") {
        throw new Error("delegate did not yield an init segment first");
      }

      const media = first.value.media ?? this.context.media;
      const startedAt = first.value.startedAt ?? session.startedAt;
      const durations: number[] = [];

      if (!(await this.putChecked(session, client, multivariantPath,
        Buffer.from(buildMultivariantPlaylist(clipKey, startedAt, this.context.sensorUUID, media)), PLAYLIST_CONTENT_TYPE, userAgent))) {
        return;
      }
      if (!(await this.putChecked(session, client, mediaPlaylistPath,
        Buffer.from(buildMediaPlaylist(clipKey, durations, false)), PLAYLIST_CONTENT_TYPE, userAgent))) {
        return;
      }
      if (!(await this.putChecked(session, client, initPath,
        sealSegment(clipKey, first.value.data), "video/mp4", userAgent))) {
        return;
      }

      let finished = false;
      for await (const segment of clip) {
        if (session.cancelled) {
          return;
        }
        if (segment.type !== "media") {
          continue;
        }
        const duration = segment.duration ?? SEGMENT_DURATION_SECONDS;
        const segmentPath = `${base}${TRACK_NAME}/segment_${FIRST_SEGMENT_NUMBER + index}.m4s`;
        if (!(await this.putChecked(session, client, segmentPath,
          sealSegment(clipKey, segment.data), "video/iso.segment", userAgent,
          { "x-extinf-duration": duration.toFixed(5) }))) {
          return;
        }
        index++;
        durations.push(duration);
        finished = session.stopRequested || !!segment.last;
        if (finished) {
          break;
        }
      }

      if (!(await this.putChecked(session, client, mediaPlaylistPath,
        Buffer.from(buildMediaPlaylist(clipKey, durations, true)), PLAYLIST_CONTENT_TYPE, userAgent))) {
        return;
      }

      if (!session.cancelled) {
        this.context.reportSessionStop(cmafSessionId, finished ? "stopped by hub" : undefined);
      }
      debug("session %s finished after %d segments", cmafSessionId, index);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      debug("session %s failed: %s", cmafSessionId, message);
      if (!session.cancelled) {
        this.context.reportError(cmafSessionId, CMAFError.CONNECTION_FAILED, message);
      }
    } finally {
      await clip.return?.(undefined).catch(() => undefined);
      client.close();
      session.client = undefined;
    }
  }

  private async putChecked(session: UploadSession, client: http2.ClientHttp2Session, path: string, body: Buffer, contentType: string,
    userAgent: string, headers: Record<string, string> = {}): Promise<boolean> {
    if (session.cancelled) {
      return false;
    }
    const result = await put(client, path, body, contentType, { "user-agent": userAgent, ...headers });
    if (session.cancelled) {
      return false;
    }
    if ((result.status >= 200 && result.status < 300) || result.status === 208) {
      return true;
    }
    const detail = `PUT ${path.slice(path.indexOf("session_"))} (${body.length} bytes) -> ${result.status} ${result.body}`.trim();
    this.context.reportError(session.cmafSessionId, mapStatus(result.status), detail);
    return false;
  }
}
