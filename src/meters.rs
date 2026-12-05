//! Typed decode layer over the raw meter frames [`WingConsole::read_meters`](crate::WingConsole::read_meters)
//! returns (U8/U9).
//!
//! **Provenance:** every layout, word count, and scaling constant here is *spec-derived*
//! (WING Remote Protocols V3.1-03, pages 98-99 and 122-124), except the source/output group
//! sizes, which are observed in the WING 3.1.1 firmware (static analysis + emulator) — none of
//! it has been confirmed against a stock WING Rack. Treat it as the best available reading of the spec, not a
//! hardware-verified contract, until a captured fixture replaces the hand-built ones in
//! `tests/meter_decode.rs` / `tests/rta_decode.rs`.
//!
//! [`WingConsole::read_meters`](crate::WingConsole::read_meters) itself stays untyped (a raw
//! `Vec<i16>`) — that transport-level contract is unchanged. This module adds [`decode_frame`],
//! which splits that raw frame into one [`MeterFrameEntry`] per meter in the *request* that
//! produced it (order matters: the console echoes meters back in request order, and there is no
//! per-meter framing on the wire to recover that split otherwise).
//!
//! **Stream behaviour** (observed in the WING 3.1.1 firmware, static analysis + emulator; not
//! hardware-verified): the console sends one UDP datagram every 48 ms while the list was
//! requested or renewed in the last 7 s (the spec says 5 s; libwing renews every 3 s). A new
//! report id stops the old stream, the same id renews it. One list holds at most 256 entries
//! and 2,002 values; an entry that does not fit, or whose index is out of range, is silently
//! left out (so the frame is shorter than [`decode_frame`] expects). On the console the strip
//! types run on into the next kind up to strip 75 (channel index 45 is aux 6); libwing keeps
//! its stricter per-family range check. Values are big-endian `i16`, never below -32768.

use crate::console::Meter;
use crate::{Error, Result};

/// Level in dB from a raw `i16` meter sample (1/256 dB, spec p.98/122).
pub fn level_db(raw: i16) -> f32 {
    raw as f32 / 256.0
}

/// Gain reduction in dB (positive = reduction, negative = boost) from a strip meter's raw
/// `gate_gain`/`dyn_gain` word, for the slot's model label (the `gate/mdl` or `dyn/mdl` item,
/// e.g. `"COMP"`). The console clamps raw at the model's limit, so an idle slot (no signal)
/// reads that limit (GATE 60 dB, COMP 20 dB). `None` for an unknown label and for WAVE (its own
/// ±15 transient scale, `15 * raw / 256`) and WARM (an input level, not reduction). Same table
/// for channel, aux, bus, main and matrix strips. Observed in the WING 3.1.1 firmware (static
/// analysis); hardware-verified at one point only (COMP: raw 145 = 11.3 dB).
pub fn dyn_gr_db(model: &str, raw: i16) -> Option<f32> {
    let r = raw as f32 / 256.0;
    Some(match model {
        "GATE" | "DUCK" => 60.0 * r,
        "D241G" => 1.0 + 11.0 * r,
        "76LA" | "L100" => -20.0 * r,
        "DEQ" | "DEQ2" | "RIDE" => -15.0 * r,
        "COMP" | "EXP" | "9000G" | "DS902" | "PSE" | "CMB" | "ECL33" | "9000C" | "RED3" | "LA"
        | "F670" | "BLISS" | "2250" | "E88C" | "LMT" | "E88" | "B560" | "D241C" | "NSTR"
        | "B160" | "SBUS" | "ONEC" => 20.0 * r,
        _ => return None,
    })
}

/// FX-processor band gain-reduction in dB from a raw state-meter `i16` (spec p.98: `dB = value *
/// 6.0 / 2048.0`). Only meaningful for [`FxMeter::state`] entries 0..5 (band GR); entry 5 is not
/// documented as GR and is passed through undecoded.
pub fn fx_band_gr_db(raw: i16) -> f32 {
    raw as f32 * 6.0 / 2048.0
}

/// Word count of the (channel/aux/bus/main/matrix) family: 8 `i16`s.
pub const CHANNEL_WORDS: usize = 8;
/// Word count of the `dca` family: 4 `i16`s.
pub const DCA_WORDS: usize = 4;
/// Word count of the `fx` family: 10 `i16`s.
pub const FX_WORDS: usize = 10;
/// Word count of each `source` group, by 1-based [`Meter::Source`] index minus one. One entry
/// is a whole source group: one value per source, `5120 * log10(peak / 65536)` (1/256 dB; a
/// zero peak reads -32512). Groups 1-16 follow the spec's list (p.95 footnote 89): local, aux,
/// AES50 A, B, C, StageConnect, USB audio, card, module, USB player, AES/EBU, user signals,
/// oscillator, buses, mains, matrices; groups 17 and 18 are unnamed there. Counts observed in
/// the WING 3.1.1 firmware (static analysis + emulator), not hardware-verified.
pub const SOURCE_GROUP_WORDS: [usize; 18] = [
    24, 8, 48, 48, 48, 32, 48, 64, 64, 4, 2, 56, 2, 32, 8, 16, 32, 4,
];
/// Word count of each `output` group, by 1-based [`Meter::Output`] index minus one: local,
/// aux, AES50 A, B, C, StageConnect, USB audio, card, module, USB recorder, AES/EBU (spec p.95
/// footnote 90). Scaling as [`SOURCE_GROUP_WORDS`]; same provenance.
pub const OUTPUT_GROUP_WORDS: [usize; 11] = [8, 8, 48, 48, 48, 32, 48, 64, 64, 4, 2];
/// Word count of the `monitor` family: 6 `i16`s.
pub const MONITOR_WORDS: usize = 6;
/// Word count of the `rta` family: 120 `i16`s.
pub const RTA_WORDS: usize = 120;

/// Centre frequency in Hz of RTA band `band` (0-based, lowest first): equal-tempered semitones
/// at A = 440 Hz, band 53 = 440 Hz, so band 0 = 20.6 Hz (E0) and band 119 = 19.9 kHz.
/// Observed in the WING 3.1.1 firmware's RTA filterbank (static analysis, same at 44.1 and
/// 48 kHz, independent of the `/cfg/rta` settings); not hardware-verified.
pub fn rta_band_hz(band: usize) -> f32 {
    440.0 * 2f32.powf((band as f32 - 53.0) / 12.0)
}
/// Word count of the V2 (channel/aux/bus/main/matrix) family: 11 `i16`s.
pub const CHANNEL_V2_WORDS: usize = 11;

/// One (channel/aux/bus/main/matrix) meter object: 8 words (spec p.98/122).
///
/// `gate_gain`/`dyn_gain` scale by the slot's model: decode them with [`dyn_gr_db`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelMeter {
    pub input_l: i16,
    pub input_r: i16,
    pub output_l: i16,
    pub output_r: i16,
    pub gate_key: i16,
    pub gate_gain: i16,
    pub dyn_key: i16,
    pub dyn_gain: i16,
}

impl ChannelMeter {
    /// Decode one `CHANNEL_WORDS`-sized (8) slice. Panics (as an internal invariant, not a data
    /// error) if `words.len() != CHANNEL_WORDS`; callers should slice on family-size boundaries
    /// first (see [`decode_frame`]).
    pub fn from_slice(words: &[i16]) -> Self {
        assert_eq!(words.len(), CHANNEL_WORDS);
        ChannelMeter {
            input_l: words[0],
            input_r: words[1],
            output_l: words[2],
            output_r: words[3],
            gate_key: words[4],
            gate_gain: words[5],
            dyn_key: words[6],
            dyn_gain: words[7],
        }
    }
}

/// One `dca` meter object: 4 words (spec p.98/122).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DcaMeter {
    pub pre_fader_l: i16,
    pub pre_fader_r: i16,
    pub post_fader_l: i16,
    pub post_fader_r: i16,
}

impl DcaMeter {
    pub fn from_slice(words: &[i16]) -> Self {
        assert_eq!(words.len(), DCA_WORDS);
        DcaMeter {
            pre_fader_l: words[0],
            pre_fader_r: words[1],
            post_fader_l: words[2],
            post_fader_r: words[3],
        }
    }
}

/// One `fx` meter object: 10 words (spec p.98/122) — 4 levels + 6 state meters. The first 5
/// state entries are band gain-reduction (convert with [`fx_band_gr_db`]); the 6th is undocumented.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FxMeter {
    pub input_l: i16,
    pub input_r: i16,
    pub output_l: i16,
    pub output_r: i16,
    pub state: [i16; 6],
}

impl FxMeter {
    pub fn from_slice(words: &[i16]) -> Self {
        assert_eq!(words.len(), FX_WORDS);
        FxMeter {
            input_l: words[0],
            input_r: words[1],
            output_l: words[2],
            output_r: words[3],
            state: [words[4], words[5], words[6], words[7], words[8], words[9]],
        }
    }
}

/// One `monitor` meter object: 6 words (spec p.98/122; no index — single global object).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonitorMeter {
    pub solo_l: i16,
    pub solo_r: i16,
    pub mon1_l: i16,
    pub mon1_r: i16,
    pub mon2_l: i16,
    pub mon2_r: i16,
}

impl MonitorMeter {
    pub fn from_slice(words: &[i16]) -> Self {
        assert_eq!(words.len(), MONITOR_WORDS);
        MonitorMeter {
            solo_l: words[0],
            solo_r: words[1],
            mon1_l: words[2],
            mon1_r: words[3],
            mon2_l: words[4],
            mon2_r: words[5],
        }
    }
}

/// One V2 (channel/aux/bus/main/matrix) meter object: 11 words (spec p.98/122). Decode
/// `gate_gain`/`dyn_gain` with [`dyn_gr_db`]. `gate_led`/`dyn_state` are activity, not levels: 0
/// idle, 2 active (9000G: 1); B560 gives 0, 1 or 2 for its lamp; D241C gives a second reduction
/// in tenths of a dB (1270 idle); DS902, DEQ, DEQ2, WAVE and WARM always 0. Observed in the WING
/// 3.1.1 firmware (static analysis); not hardware-verified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelMeterV2 {
    pub input_l: i16,
    pub input_r: i16,
    pub output_l: i16,
    pub output_r: i16,
    pub gate_key: i16,
    pub gate_gain: i16,
    pub gate_led: i16,
    pub dyn_key: i16,
    pub dyn_gain: i16,
    pub dyn_state: i16,
    pub automix_gain: i16,
}

impl ChannelMeterV2 {
    pub fn from_slice(words: &[i16]) -> Self {
        assert_eq!(words.len(), CHANNEL_V2_WORDS);
        ChannelMeterV2 {
            input_l: words[0],
            input_r: words[1],
            output_l: words[2],
            output_r: words[3],
            gate_key: words[4],
            gate_gain: words[5],
            gate_led: words[6],
            dyn_key: words[7],
            dyn_gain: words[8],
            dyn_state: words[9],
            automix_gain: words[10],
        }
    }
}

/// One decoded meter object, tagged by which requested [`Meter`] it came from (so a caller
/// matching on this enum can tell e.g. `Channel` from `Aux` even though both carry a
/// [`ChannelMeter`]).
///
/// `#[non_exhaustive]`: new families (or corrected variants) may be added without that being a
/// breaking change for callers who already match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub enum MeterFrameEntry {
    Channel(ChannelMeter),
    Aux(ChannelMeter),
    Bus(ChannelMeter),
    Main(ChannelMeter),
    Matrix(ChannelMeter),
    Dca(DcaMeter),
    Fx(FxMeter),
    /// One source group's levels; length per [`SOURCE_GROUP_WORDS`].
    Source(Vec<i16>),
    /// One output group's levels; length per [`OUTPUT_GROUP_WORDS`].
    Output(Vec<i16>),
    Monitor(MonitorMeter),
    /// `rta` slot meters (spec-derived count: 120; see module docs).
    Rta(Vec<i16>),
    Channel2(ChannelMeterV2),
    Aux2(ChannelMeterV2),
    Bus2(ChannelMeterV2),
    Main2(ChannelMeterV2),
    Matrix2(ChannelMeterV2),
}

/// Word count of the family a given [`Meter`] request element decodes to.
pub fn meter_word_count(meter: &Meter) -> usize {
    match meter {
        Meter::Channel(_) | Meter::Aux(_) | Meter::Bus(_) | Meter::Main(_) | Meter::Matrix(_) => {
            CHANNEL_WORDS
        }
        Meter::Dca(_) => DCA_WORDS,
        Meter::Fx(_) => FX_WORDS,
        // An out-of-range group is left out by the console, so it contributes no words.
        Meter::Source(n) => group_words(&SOURCE_GROUP_WORDS, *n),
        Meter::Output(n) => group_words(&OUTPUT_GROUP_WORDS, *n),
        Meter::Monitor => MONITOR_WORDS,
        Meter::Rta => RTA_WORDS,
        Meter::Channel2(_)
        | Meter::Aux2(_)
        | Meter::Bus2(_)
        | Meter::Main2(_)
        | Meter::Matrix2(_) => CHANNEL_V2_WORDS,
    }
}

fn group_words(table: &[usize], n: u8) -> usize {
    (n as usize)
        .checked_sub(1)
        .and_then(|i| table.get(i))
        .copied()
        .unwrap_or(0)
}

/// Splits a raw meter frame (the `Vec<i16>` from
/// [`WingConsole::read_meters`](crate::WingConsole::read_meters)) into one [`MeterFrameEntry`]
/// per element of `request`, in request order (the order the console echoes meters back in —
/// see spec p.98: "Specified meters are sent back in the sequence corresponding to the request
/// message").
///
/// `request` must be the *same* meter list passed to
/// [`WingConsole::request_meter`](crate::WingConsole::request_meter) that produced `raw` —
/// there's no per-meter framing on the wire, so the split is entirely dependent on knowing what
/// was asked for.
///
/// Validates the frame length up front: if `raw.len()` doesn't match the sum of each requested
/// meter's family word count, returns [`Error::MeterFrameLength`] naming both the expected and
/// actual word count (feeds R28 — a caller can surface this as a clear "insufficient capacity"
/// signal rather than a panic or silently-misaligned decode).
pub fn decode_frame(request: &[Meter], raw: &[i16]) -> Result<Vec<MeterFrameEntry>> {
    let expected: usize = request.iter().map(meter_word_count).sum();
    if raw.len() != expected {
        return Err(Error::MeterFrameLength {
            expected,
            actual: raw.len(),
        });
    }

    let mut out = Vec::with_capacity(request.len());
    let mut offset = 0;
    for meter in request {
        let n = meter_word_count(meter);
        let words = &raw[offset..offset + n];
        out.push(match meter {
            Meter::Channel(_) => MeterFrameEntry::Channel(ChannelMeter::from_slice(words)),
            Meter::Aux(_) => MeterFrameEntry::Aux(ChannelMeter::from_slice(words)),
            Meter::Bus(_) => MeterFrameEntry::Bus(ChannelMeter::from_slice(words)),
            Meter::Main(_) => MeterFrameEntry::Main(ChannelMeter::from_slice(words)),
            Meter::Matrix(_) => MeterFrameEntry::Matrix(ChannelMeter::from_slice(words)),
            Meter::Dca(_) => MeterFrameEntry::Dca(DcaMeter::from_slice(words)),
            Meter::Fx(_) => MeterFrameEntry::Fx(FxMeter::from_slice(words)),
            Meter::Source(_) => MeterFrameEntry::Source(words.to_vec()),
            Meter::Output(_) => MeterFrameEntry::Output(words.to_vec()),
            Meter::Monitor => MeterFrameEntry::Monitor(MonitorMeter::from_slice(words)),
            Meter::Rta => MeterFrameEntry::Rta(words.to_vec()),
            Meter::Channel2(_) => MeterFrameEntry::Channel2(ChannelMeterV2::from_slice(words)),
            Meter::Aux2(_) => MeterFrameEntry::Aux2(ChannelMeterV2::from_slice(words)),
            Meter::Bus2(_) => MeterFrameEntry::Bus2(ChannelMeterV2::from_slice(words)),
            Meter::Main2(_) => MeterFrameEntry::Main2(ChannelMeterV2::from_slice(words)),
            Meter::Matrix2(_) => MeterFrameEntry::Matrix2(ChannelMeterV2::from_slice(words)),
        });
        offset += n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_db_scales_by_256() {
        assert_eq!(level_db(0), 0.0);
        assert_eq!(level_db(-256), -1.0);
        assert_eq!(level_db(256 * 6), 6.0);
    }

    #[test]
    fn fx_band_gr_scales_per_spec_formula() {
        assert_eq!(fx_band_gr_db(0), 0.0);
        // value * 6.0 / 2048.0
        assert!((fx_band_gr_db(2048) - 6.0).abs() < 1e-6);
    }

    #[test]
    fn channel_meter_decodes_word_order() {
        let words: [i16; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        let m = ChannelMeter::from_slice(&words);
        assert_eq!(
            m,
            ChannelMeter {
                input_l: 1,
                input_r: 2,
                output_l: 3,
                output_r: 4,
                gate_key: 5,
                gate_gain: 6,
                dyn_key: 7,
                dyn_gain: 8,
            }
        );
    }

    #[test]
    fn decode_frame_single_channel() {
        let raw = [1i16, 2, 3, 4, 5, 6, 7, 8];
        let entries = decode_frame(&[Meter::Channel(1)], &raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            MeterFrameEntry::Channel(ChannelMeter {
                input_l: 1,
                input_r: 2,
                output_l: 3,
                output_r: 4,
                gate_key: 5,
                gate_gain: 6,
                dyn_key: 7,
                dyn_gain: 8,
            })
        );
    }

    #[test]
    fn decode_frame_length_mismatch_is_typed_error() {
        let raw = [0i16; 7]; // one short of CHANNEL_WORDS
        let err = decode_frame(&[Meter::Channel(1)], &raw).unwrap_err();
        match err {
            Error::MeterFrameLength { expected, actual } => {
                assert_eq!(expected, 8);
                assert_eq!(actual, 7);
            }
            other => panic!("expected MeterFrameLength, got {other:?}"),
        }
    }
}
