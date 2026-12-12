// Match the on-device transcriber. Keep at most two minutes in memory, never in storage.
const SAMPLE_RATE = 16_000;
const MAX_BYTES = SAMPLE_RATE * 2 * 120;

export function encodeWatchWav(pcm16: Uint8Array): ArrayBuffer {
  if (!pcm16.byteLength || pcm16.byteLength > MAX_BYTES || pcm16.byteLength % 2 !== 0) {
    throw new Error('Invalid Watch PCM recording.');
  }
  const bytes = new Uint8Array(44 + pcm16.byteLength);
  const view = new DataView(bytes.buffer);
  const tag = (offset: number, name: string) => bytes.set(new TextEncoder().encode(name), offset);
  tag(0, 'RIFF');
  view.setUint32(4, bytes.length - 8, true);
  tag(8, 'WAVEfmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, SAMPLE_RATE, true);
  view.setUint32(28, SAMPLE_RATE * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  tag(36, 'data');
  view.setUint32(40, pcm16.length, true);
  bytes.set(pcm16, 44);
  return bytes.buffer;
}

export class WatchMicrophone {
  private readonly pcm = new Uint8Array(MAX_BYTES);
  private length = 0;
  private closed = false;

  private readonly stream: MediaStream;
  private readonly context: AudioContext;
  private readonly processor: AudioWorkletNode;
  private constructor(
    stream: MediaStream,
    context: AudioContext,
    processor: AudioWorkletNode,
    onEnded: () => void
  ) {
    this.stream = stream;
    this.context = context;
    this.processor = processor;
    const track = stream.getAudioTracks()[0]!;
    track.onended = () => { if (!this.closed) onEnded(); };
    processor.port.onmessage = ({ data }) => {
      if (this.closed || !track.enabled || !(data instanceof ArrayBuffer)) return;
      const count = Math.min(data.byteLength, MAX_BYTES - this.length);
      this.pcm.set(new Uint8Array(data, 0, count), this.length);
      this.length += count;
      if (this.length >= MAX_BYTES) onEnded();
    };
  }

  static async open(onEnded: () => void): Promise<WatchMicrophone> {
    const context = new AudioContext({ sampleRate: SAMPLE_RATE });
    let stream: MediaStream | undefined;
    try {
      await context.resume();
      await context.audioWorklet.addModule('/pcm-worklet.js');
      stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1 } });
      if (stream.getAudioTracks()[0]?.readyState !== 'live') throw new Error('No live microphone track.');
      const processor = new AudioWorkletNode(context, 'wingwalk-pcm16');
      context.createMediaStreamSource(stream).connect(processor);
      // The processor only posts PCM and writes silence to its output.
      processor.connect(context.destination);
      return new WatchMicrophone(stream, context, processor, onEnded);
    } catch (err) {
      stream?.getTracks().forEach(track => track.stop());
      await context.close();
      throw err;
    }
  }

  mute(muted: boolean): void {
    this.stream.getAudioTracks().forEach(track => { track.enabled = !muted; });
  }

  close(discard: boolean): File | null {
    if (this.closed) return null;
    this.closed = true;
    this.stream.getTracks().forEach(track => track.stop());
    this.processor.port.close();
    this.processor.disconnect();
    void this.context.close();
    const wav = discard || !this.length ? null : encodeWatchWav(this.pcm.subarray(0, this.length));
    this.pcm.fill(0);
    return wav ? new File([wav], 'watch.wav', { type: 'audio/wav' }) : null;
  }
}
