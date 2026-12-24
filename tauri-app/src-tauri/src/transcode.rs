//! 音频转码：把解密后的音频（Ogg / FLAC / WAV / M4A 等）解码为 PCM，
//! 再用 LAME 单声道/立体声编码成 MP3。
//!
//! 仅用于“转码输出”选项，解密流程本身不依赖这里。

use symphonia::core::audio::sample::Sample;
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error as SymError;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
use symphonia::core::meta::MetadataOptions;

/// 转码后的输出格式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    /// 保持解密后的原始音频格式，不做任何编码。
    Original,
    /// 编码为 MP3。
    Mp3,
}

impl OutputFormat {
    /// 解析前端传来的目标格式，未知值一律按原始格式处理。
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "mp3" => OutputFormat::Mp3,
            _ => OutputFormat::Original,
        }
    }
}

/// 一段解码后的 PCM 音频。
struct PcmAudio {
    sample_rate: u32,
    channels: u16,
    /// 交错排列的 i16 采样（单声道或立体声）。
    samples: Vec<i16>,
}

/// 把任意受支持的音频字节解码为 PCM。
fn decode_to_pcm(data: &[u8]) -> Result<PcmAudio, String> {
    let source = std::io::Cursor::new(data.to_vec());
    let mss = MediaSourceStream::new(Box::new(source), MediaSourceStreamOptions::default());

    let hint = Hint::new();
    let fmt_opts = FormatOptions::default();
    let meta_opts = MetadataOptions::default();

    let mut format = symphonia::default::get_probe()
        .probe(&hint, mss, fmt_opts, meta_opts)
        .map_err(|e| format!("无法识别音频格式: {e}"))?;

    let track = format
        .default_track(TrackType::Audio)
        .ok_or("音频中找不到可解码的轨道")?;
    let track_id = track.id;
    let codec_params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or("缺少音频编码参数")?
        .clone();

    let dec_opts = AudioDecoderOptions::default();
    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(&codec_params, &dec_opts)
        .map_err(|e| format!("不支持的音频编码: {e}"))?;

    let mut sample_rate = 0u32;
    let mut channels = 0u16;
    let mut interleaved: Vec<i16> = Vec::new();

    loop {
        let packet = match format.next_packet() {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(SymError::IoError(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break
            }
            Err(SymError::ResetRequired) => break,
            Err(e) => return Err(format!("读取音频包失败: {e}")),
        };
        if packet.track_id != track_id {
            continue;
        }
        match decoder.decode(&packet) {
            Ok(audio_buf) => {
                let spec = audio_buf.spec();
                if sample_rate == 0 {
                    sample_rate = spec.rate();
                    channels = spec.channels().count() as u16;
                }
                let needed = audio_buf.samples_interleaved();
                let start = interleaved.len();
                interleaved.resize(start + needed, i16::MID);
                audio_buf.copy_to_slice_interleaved(&mut interleaved[start..]);
            }
            Err(SymError::DecodeError(_)) => continue,
            Err(SymError::IoError(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break
            }
            Err(e) => return Err(format!("解码音频失败: {e}")),
        }
    }

    if sample_rate == 0 || channels == 0 {
        return Err("未解码出任何音频数据".into());
    }
    if interleaved.is_empty() {
        return Err("未解码出任何音频数据".into());
    }
    // LAME 只接受 1 或 2 声道；多声道直接报错，让用户回退原始格式。
    if channels > 2 {
        return Err(format!("不支持转码 {channels} 声道音频，请选择原始格式"));
    }
    Ok(PcmAudio { sample_rate, channels, samples: interleaved })
}

/// 把 PCM 编码为 MP3（192kbps CBR，LAME 质量 2）。
fn encode_mp3(pcm: &PcmAudio) -> Result<Vec<u8>, String> {
    use mp3lame_encoder::{Bitrate, Builder, FlushNoGap, InterleavedPcm, MonoPcm, Quality};

    let mut builder = Builder::new().ok_or("无法初始化 MP3 编码器")?;
    builder = builder
        .with_num_channels(pcm.channels as u8)
        .map_err(|e| format!("设置声道数失败: {e}"))?;
    builder = builder
        .with_sample_rate(pcm.sample_rate)
        .map_err(|e| format!("设置采样率失败: {e}"))?;
    builder = builder
        .with_brate(Bitrate::Kbps192)
        .map_err(|e| format!("设置码率失败: {e}"))?;
    builder = builder
        .with_quality(Quality::NearBest)
        .map_err(|e| format!("设置编码质量失败: {e}"))?;
    let mut encoder = builder.build().map_err(|e| format!("创建 MP3 编码器失败: {e}"))?;

    let mut out: Vec<u8> = Vec::new();
    out.reserve(mp3lame_encoder::max_required_buffer_size(pcm.samples.len()));

    if pcm.channels == 1 {
        encoder
            .encode_to_vec(MonoPcm(&pcm.samples), &mut out)
            .map_err(|e| format!("MP3 编码失败: {e}"))?;
    } else {
        // 双声道交错数据：InterleavedPcm 内部按两声道交错处理。
        encoder
            .encode_to_vec(InterleavedPcm(&pcm.samples), &mut out)
            .map_err(|e| format!("MP3 编码失败: {e}"))?;
    }
    // 确保 flush 有足够空间，编码器收尾需要至少 7200 字节缓存。
    out.reserve(mp3lame_encoder::max_required_buffer_size(0));
    encoder
        .flush_to_vec::<FlushNoGap>(&mut out)
        .map_err(|e| format!("MP3 编码收尾失败: {e}"))?;

    if out.is_empty() {
        return Err("MP3 编码结果为空".into());
    }
    Ok(out)
}

/// 转码入口：输入任意受支持的音频字节，输出 MP3 字节。
pub fn transcode_to_mp3(data: &[u8]) -> Result<Vec<u8>, String> {
    let pcm = decode_to_pcm(data)?;
    encode_mp3(&pcm)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 生成一段 44.1kHz 单声道 16bit PCM WAV 测试音频（0.5 秒 440Hz 正弦波）。
    fn build_wav() -> Vec<u8> {
        let sr = 44100u32;
        let secs = 0.5f32;
        let n = (sr as f32 * secs) as usize;
        let mut samples = Vec::with_capacity(n * 2);
        for i in 0..n {
            let v = (12000.0 * (2.0 * std::f32::consts::PI * 440.0 * i as f32 / sr as f32).sin()) as i16;
            samples.extend_from_slice(&v.to_le_bytes());
        }
        let data_len = samples.len() as u32;
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + data_len).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
        wav.extend_from_slice(&1u16.to_le_bytes()); // 单声道
        wav.extend_from_slice(&sr.to_le_bytes());
        wav.extend_from_slice(&(sr * 2).to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_len.to_le_bytes());
        wav.extend_from_slice(&samples);
        wav
    }

    #[test]
    fn wav_transcodes_to_frame_sync_mp3() {
        let wav = build_wav();
        let mp3 = transcode_to_mp3(&wav).expect("WAV 应能转码为 MP3");
        assert!(mp3.len() > 1000, "MP3 输出过小: {}", mp3.len());
        // MP3 帧同步字：0xFF 且下一字节高 3 位全 1；或带 ID3 头。
        let starts_with_frame = mp3.len() >= 2 && mp3[0] == 0xFF && (mp3[1] & 0xE0) == 0xE0;
        let starts_with_id3 = mp3.starts_with(b"ID3");
        assert!(starts_with_frame || starts_with_id3, "输出不像 MP3: {:02x?}", &mp3[..mp3.len().min(2)]);
        // 再解码一次验证转码结果可被 symphonia 识别为 MP3。
        let pcm = decode_to_pcm(&mp3).expect("转码结果应可再次解码");
        assert_eq!(pcm.sample_rate, 44100);
        assert_eq!(pcm.channels, 1);
        assert!(pcm.samples.len() > 10000);
    }

    #[test]
    fn empty_or_garbage_input_is_rejected() {
        assert!(transcode_to_mp3(b"").is_err());
        assert!(transcode_to_mp3(b"not audio at all").is_err());
    }

    #[test]
    fn parse_only_accepts_mp3() {
        assert_eq!(OutputFormat::parse("mp3"), OutputFormat::Mp3);
        assert_eq!(OutputFormat::parse(" MP3 "), OutputFormat::Mp3);
        assert_eq!(OutputFormat::parse(""), OutputFormat::Original);
        assert_eq!(OutputFormat::parse("wav"), OutputFormat::Original);
    }

    /// 可选的真实样本回归测试：设置 KUG_SAMPLE 指向任意受支持音频（如解密后的 MP3/Ogg/FLAC）
    /// 才会执行，未设置时直接跳过，保证在无样本的机器上测试仍可运行。
    #[test]
    fn optional_real_sample_decode_and_transcode() {
        let Ok(path) = std::env::var("KUG_SAMPLE") else { return };
        let data = std::fs::read(&path).expect("读取 KUG_SAMPLE 失败");
        let pcm = decode_to_pcm(&data).expect("真实样本应能解码");
        assert!(pcm.sample_rate >= 8000);
        assert!((1..=2).contains(&pcm.channels));
        assert!(pcm.samples.len() > 1000);
        let mp3 = transcode_to_mp3(&data).expect("真实样本应能转码为 MP3");
        assert!(mp3.len() > 1000);
        assert!(mp3.starts_with(b"ID3") || (mp3[0] == 0xFF && (mp3[1] & 0xE0) == 0xE0));
    }
}
