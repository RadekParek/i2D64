package org.i2d64;

import android.media.MediaCodec;
import android.media.MediaExtractor;
import android.media.MediaFormat;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;

/**
 * One-shot compressed-audio decode through Android's own MediaCodec
 * (hardware AAC/MP3 where available). The emulator's Apple-audio layer
 * hands us the raw file bytes (m4a/mp4 container, ADTS AAC, MP3, ...) and
 * gets interleaved 16-bit PCM back. Real platform decode - no emulated
 * decoder cost on the guest side.
 *
 * Return layout: [sampleRate:int LE][channels:short LE][pad:short] + PCM.
 */
public final class AudioDecoder {
    private AudioDecoder() {}

    /** @return header+PCM bytes, or null when the data is not decodable. */
    public static byte[] decode(byte[] data) {
        if (data == null || data.length < 4) return null;
        try {
            File tmp = File.createTempFile("i2d64dec", ".bin");
            try {
                FileOutputStream fos = new FileOutputStream(tmp);
                fos.write(data);
                fos.close();
                byte[] out = decodeWithExtractor(tmp);
                if (out != null) return out;
            } finally {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            return decodeRaw(data);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] decodeWithExtractor(File file) {
        MediaExtractor ex = new MediaExtractor();
        try {
            ex.setDataSource(file.getPath());
            for (int i = 0; i < ex.getTrackCount(); i++) {
                MediaFormat fmt = ex.getTrackFormat(i);
                String mime = fmt.getString(MediaFormat.KEY_MIME);
                if (mime == null || !mime.startsWith("audio/")) continue;
                ex.selectTrack(i);
                byte[] pcm = runCodec(fmt, mime, ex, null);
                if (pcm != null) return pcm;
            }
        } catch (Throwable ignored) {
        } finally {
            try {
                ex.release();
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static byte[] decodeRaw(byte[] data) {
        String mime = null;
        int b0 = data[0] & 0xFF, b1 = data[1] & 0xFF;
        if (b0 == 0xFF && (b1 & 0xF6) == 0xF0) {
            mime = "audio/mp4a-latm"; // ADTS AAC
        } else if (data.length > 2 && data[0] == 'I' && data[1] == 'D' && data[2] == '3') {
            mime = "audio/mpeg"; // MP3 with ID3
        } else if (b0 == 0xFF && (b1 & 0xE0) == 0xE0) {
            mime = "audio/mpeg"; // raw MP3 frame sync
        }
        if (mime == null) return null;
        try {
            MediaFormat fmt = MediaFormat.createAudioFormat(mime, 44100, 2);
            return runCodec(fmt, mime, null, data);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] runCodec(MediaFormat fmt, String mime, MediaExtractor ex, byte[] raw) {
        MediaCodec codec = null;
        try {
            codec = MediaCodec.createDecoderByType(mime);
            codec.configure(fmt, null, null, 0);
            codec.start();
            return pump(codec, ex, raw);
        } catch (Throwable t) {
            return null;
        } finally {
            if (codec != null) {
                try {
                    codec.stop();
                } catch (Throwable ignored) {
                }
                codec.release();
            }
        }
    }

    private static byte[] pump(MediaCodec codec, MediaExtractor ex, byte[] raw) {
        MediaFormat outFmt = null;
        ByteArrayOutputStream pcm = new ByteArrayOutputStream();
        MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
        boolean inputDone = false;
        int rawPos = 0;
        for (int guard = 0; guard < 4096; guard++) {
            if (!inputDone) {
                int inIdx = codec.dequeueInputBuffer(5_000);
                if (inIdx >= 0) {
                    ByteBuffer in = codec.getInputBuffer(inIdx);
                    if (in == null) {
                        inputDone = true;
                    } else {
                        in.clear();
                        if (ex != null) {
                            int size = ex.readSampleData(in, 0);
                            if (size < 0) {
                                codec.queueInputBuffer(inIdx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                                inputDone = true;
                            } else {
                                codec.queueInputBuffer(inIdx, 0, size, ex.getSampleTime(), 0);
                                ex.advance();
                            }
                        } else if (rawPos >= raw.length) {
                            codec.queueInputBuffer(inIdx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                            inputDone = true;
                        } else {
                            int size = Math.min(raw.length - rawPos, in.capacity());
                            in.put(raw, rawPos, size);
                            codec.queueInputBuffer(inIdx, 0, size, 0, 0);
                            rawPos += size;
                        }
                    }
                }
            }
            int outIdx = codec.dequeueOutputBuffer(info, 5_000);
            if (outIdx >= 0) {
                ByteBuffer out = codec.getOutputBuffer(outIdx);
                if (out != null && info.size > 0) {
                    byte[] chunk = new byte[info.size];
                    out.position(info.offset);
                    out.get(chunk);
                    pcm.write(chunk, 0, chunk.length);
                }
                boolean eos = (info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
                codec.releaseOutputBuffer(outIdx, false);
                if (eos) break;
            } else if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                outFmt = codec.getOutputFormat();
            }
        }
        byte[] body = pcm.toByteArray();
        if (body.length == 0) return null;
        if (outFmt == null) {
            try {
                outFmt = codec.getOutputFormat();
            } catch (Throwable t) {
                return null;
            }
        }
        int rate = 44100;
        int ch = 2;
        try {
            if (outFmt.containsKey(MediaFormat.KEY_SAMPLE_RATE)) {
                rate = outFmt.getInteger(MediaFormat.KEY_SAMPLE_RATE);
            }
            if (outFmt.containsKey(MediaFormat.KEY_CHANNEL_COUNT)) {
                ch = outFmt.getInteger(MediaFormat.KEY_CHANNEL_COUNT);
            }
        } catch (Throwable ignored) {
        }
        if (rate <= 0) rate = 44100;
        if (ch <= 0) ch = 2;
        byte[] res = new byte[8 + body.length];
        res[0] = (byte) rate;
        res[1] = (byte) (rate >> 8);
        res[2] = (byte) (rate >> 16);
        res[3] = (byte) (rate >> 24);
        res[4] = (byte) ch;
        res[5] = (byte) (ch >> 8);
        System.arraycopy(body, 0, res, 8, body.length);
        return res;
    }
}
