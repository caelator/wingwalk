// Off-main-thread AudioWorkletProcessor resampling browser mic input to 16 kHz Int16 PCM.
declare class AudioWorkletProcessor {
  readonly port: MessagePort;
  process(inputs: Float32Array[][], outputs: Float32Array[][]): boolean;
}
declare function registerProcessor(name: string, ctor: new () => AudioWorkletProcessor): void;
declare const sampleRate: number;

class WingwalkPcm16Processor extends AudioWorkletProcessor {
  override process(inputs: Float32Array[][]): boolean {
    const channel = inputs[0]?.[0];
    if (!channel || channel.length === 0) return true;
    const ratio = (sampleRate || 48000) / 16000;
    const outLen = Math.max(1, Math.floor(channel.length / ratio));
    const pcm = new Int16Array(outLen);
    for (let i = 0; i < outLen; i++) {
      const pos = i * ratio;
      const idx = Math.floor(pos);
      const frac = pos - idx;
      const s0 = channel[idx] ?? 0;
      const s1 = channel[Math.min(channel.length - 1, idx + 1)] ?? 0;
      const clamped = Math.max(-1, Math.min(1, s0 + (s1 - s0) * frac));
      pcm[i] = clamped < 0 ? Math.round(clamped * 0x8000) : Math.round(clamped * 0x7fff);
    }
    this.port.postMessage(pcm.buffer, [pcm.buffer]);
    return true;
  }
}

if (typeof registerProcessor === 'function') {
  registerProcessor('wingwalk-pcm16', WingwalkPcm16Processor);
}
