export interface PendingUpload {
  uid: string;
  chunks: Map<number, Buffer>;
  totalChunks: number;
  totalBytes: number;
  expiresAt: number;
}

export interface PendingObfuscatedDownload {
  uid: string;
  content: Buffer;
  expiresAt: number;
}

export const INLINE_OBFUSCATE_RESPONSE_BYTES = 12 * 1024 * 1024;
export const OBFUSCATE_DOWNLOAD_SLICE_MAX = 12 * 1024 * 1024;

export const pendingUploads = new Map<string, PendingUpload>();
export const pendingObfuscatedDownloads = new Map<string, PendingObfuscatedDownload>();

let cleanupTimer: ReturnType<typeof setInterval> | null = null;

export function startPendingStateCleanup(): void {
  if (cleanupTimer) return;
  cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [uploadId, entry] of pendingUploads.entries()) {
      if (entry.expiresAt < now) {
        pendingUploads.delete(uploadId);
      }
    }
    for (const [downloadToken, entry] of pendingObfuscatedDownloads.entries()) {
      if (entry.expiresAt < now) {
        pendingObfuscatedDownloads.delete(downloadToken);
      }
    }
  }, 60_000);
  cleanupTimer.unref();
}
