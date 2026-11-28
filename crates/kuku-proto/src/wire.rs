//! Binary wire codec for `KRP v1` real-time channels (`ch-input` & `ch-video`, `docs/08` §5.2–5.3).
//!
//! - `ch-input` opcodes `0x01..=0x08` avoid all JSON overhead on the hot input path; `0x01`
//!   (`MultitouchBatch`) uses the exact 16-byte Little-Endian `TouchSlotRecord` layout proven in
//!   `apps/kukuvm/src-tauri/src/frame_ws.rs`, while `0x06..=0x08` reserve native desktop pointer,
//!   high-res scroll, and zero-lag cursor shape sync for future Windows/macOS host remote control.
//! - `ch-video` opcode `0x10` frames carry a compact 24-byte header (`source_id`, `codec`,
//!   `rotation_deg`, `width`, `height`, `seq`, `payload`) supporting H.264/HEVC Annex-B NALUs,
//!   zlib-compressed RGBA, or raw RGBA.

use kuku_core::TouchSlotCommand;
use serde::{Deserialize, Serialize};

use crate::KrpError;

pub const OP_INPUT_MULTITOUCH: u8 = 0x01;
pub const OP_INPUT_HID_KEY: u8 = 0x02;
pub const OP_INPUT_NAV_ACTION: u8 = 0x03;
pub const OP_INPUT_TEXT_COMMIT: u8 = 0x04;
pub const OP_INPUT_GAMEPAD: u8 = 0x05;
/// Reserved for future Windows/macOS/Linux host remote desktop (`docs/08` §5.3).
pub const OP_INPUT_POINTER_MOUSE: u8 = 0x06;
/// Reserved for future Windows/macOS/Linux high-resolution pixel/line scroll.
pub const OP_INPUT_WHEEL_SCROLL: u8 = 0x07;
/// Downstream cursor shape sync (reserved for desktop remote control).
pub const OP_CURSOR_SHAPE_SYNC: u8 = 0x08;
/// Downstream video frame packet (`ch-video`).
pub const OP_VIDEO_FRAME: u8 = 0x10;
/// Upstream video frame acknowledgement & keyframe request (`ch-video` QoS feedback).
pub const OP_VIDEO_ACK: u8 = 0x11;
/// Downstream 12-byte pipeline stage latency & FEC/QoS telemetry packet (`ch-ctrl`).
pub const OP_QOS_TELEMETRY: u8 = 0x12;
/// Flag bit in `VideoFrameAck::flags` requesting an immediate keyframe (IDR / full frame).
pub const VIDEO_ACK_FLAG_REQUEST_KEYFRAME: u8 = 0x01;
/// Flag bit in `VideoFrameAck::flags` signaling UDP fragment loss observed by the receiver.
pub const VIDEO_ACK_FLAG_UDP_LOSS_HINT: u8 = 0x02;
/// Flag bit in `VideoFrameAck::flags` signaling that a lost UDP fragment was recovered via parity FEC.
pub const VIDEO_ACK_FLAG_FEC_RECOVERED: u8 = 0x04;

pub const VIDEO_HEADER_LEN: usize = 24;
pub const VIDEO_ACK_LEN: usize = 8;
pub const VIDEO_ACK_EXT_LEN: usize = 12;
pub const QOS_TELEMETRY_LEN: usize = 12;
pub const CURSOR_SHAPE_LEN: usize = 7;

/// Explicit session health & negotiation lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleState {
    #[default]
    Idle,
    Preflighting,
    Signaling,
    Negotiating,
    Connected,
    Degraded,
    Reconnecting,
    Closed,
}

impl SessionLifecycleState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Preflighting => "preflighting",
            Self::Signaling => "signaling",
            Self::Negotiating => "negotiating",
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Reconnecting => "reconnecting",
            Self::Closed => "closed",
        }
    }
}

/// Dirty bounding rectangle describing modified pixels between consecutive frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DirtyRect {
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

/// Standard remote desktop cursor shape identifier (`OP_CURSOR_SHAPE_SYNC = 0x08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CursorShapeKind {
    #[default]
    Default = 0,
    Pointer = 1,
    Text = 2,
    Crosshair = 3,
    Grab = 4,
    Grabbing = 5,
    EwResize = 6,
    NsResize = 7,
    NwseResize = 8,
    NeswResize = 9,
    NotAllowed = 10,
    Wait = 11,
    Hidden = 12,
}

impl CursorShapeKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Default),
            1 => Some(Self::Pointer),
            2 => Some(Self::Text),
            3 => Some(Self::Crosshair),
            4 => Some(Self::Grab),
            5 => Some(Self::Grabbing),
            6 => Some(Self::EwResize),
            7 => Some(Self::NsResize),
            8 => Some(Self::NwseResize),
            9 => Some(Self::NeswResize),
            10 => Some(Self::NotAllowed),
            11 => Some(Self::Wait),
            12 => Some(Self::Hidden),
            _ => None,
        }
    }

    pub fn as_css_cursor(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Pointer => "pointer",
            Self::Text => "text",
            Self::Crosshair => "crosshair",
            Self::Grab => "grab",
            Self::Grabbing => "grabbing",
            Self::EwResize => "ew-resize",
            Self::NsResize => "ns-resize",
            Self::NwseResize => "nwse-resize",
            Self::NeswResize => "nesw-resize",
            Self::NotAllowed => "not-allowed",
            Self::Wait => "wait",
            Self::Hidden => "none",
        }
    }
}

/// Compact 7-byte downstream cursor shape sync packet (`OP_CURSOR_SHAPE_SYNC = 0x08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CursorShapeSync {
    pub shape: CursorShapeKind,
    pub visible: bool,
    pub hot_x: u16,
    pub hot_y: u16,
}

impl CursorShapeSync {
    pub fn encode(&self) -> [u8; CURSOR_SHAPE_LEN] {
        let mut out = [0u8; CURSOR_SHAPE_LEN];
        out[0] = OP_CURSOR_SHAPE_SYNC;
        out[1] = self.shape as u8;
        out[2] = u8::from(self.visible);
        out[3..5].copy_from_slice(&self.hot_x.to_le_bytes());
        out[5..7].copy_from_slice(&self.hot_y.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < CURSOR_SHAPE_LEN || packet[0] != OP_CURSOR_SHAPE_SYNC {
            return Err(KrpError::InvalidWirePacket(
                "invalid cursor shape sync packet".into(),
            ));
        }
        let shape = CursorShapeKind::from_u8(packet[1]).unwrap_or(CursorShapeKind::Default);
        Ok(Self {
            shape,
            visible: packet[2] != 0,
            hot_x: u16::from_le_bytes([packet[3], packet[4]]),
            hot_y: u16::from_le_bytes([packet[5], packet[6]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NavActionCode {
    Back = 1,
    Home = 2,
    Recents = 3,
    VolumeUp = 4,
    VolumeDown = 5,
    RotateScreen = 6,
    WakeScreen = 7,
    LockScreen = 8,
}

impl NavActionCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Back),
            2 => Some(Self::Home),
            3 => Some(Self::Recents),
            4 => Some(Self::VolumeUp),
            5 => Some(Self::VolumeDown),
            6 => Some(Self::RotateScreen),
            7 => Some(Self::WakeScreen),
            8 => Some(Self::LockScreen),
            _ => None,
        }
    }

    pub fn to_vm_key_name(self) -> Option<&'static str> {
        match self {
            Self::Back => Some("GoBack"),
            Self::Home => Some("GoHome"),
            Self::Recents => Some("AppSwitch"),
            Self::VolumeUp => Some("AudioVolumeUp"),
            Self::VolumeDown => Some("AudioVolumeDown"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum VideoFrameCodec {
    RawRgba = 1,
    ZlibRgba = 2,
    H264AnnexB = 3,
    HevcAnnexB = 4,
    Png = 5,
    ZlibRgb565 = 6,
    ZlibRgb565Delta = 7,
}

impl VideoFrameCodec {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::RawRgba),
            2 => Some(Self::ZlibRgba),
            3 => Some(Self::H264AnnexB),
            4 => Some(Self::HevcAnnexB),
            5 => Some(Self::Png),
            6 => Some(Self::ZlibRgb565),
            7 => Some(Self::ZlibRgb565Delta),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum KrpInputPacket {
    Multitouch {
        normalized: bool,
        slots: Vec<TouchSlotCommand>,
    },
    HidKey {
        usb_hid_usage: u16,
        pressed: bool,
        modifiers: u8,
    },
    NavAction(NavActionCode),
    TextCommit(String),
    Gamepad {
        buttons: u32,
        lx: i16,
        ly: i16,
        rx: i16,
        ry: i16,
        lt: u16,
        rt: u16,
    },
    /// Reserved desktop pointer packet (`mode`: `false` = absolute, `true` = relative delta).
    PointerMouse {
        relative: bool,
        buttons: u8,
        x_or_dx: i32,
        y_or_dy: i32,
    },
    /// Reserved desktop scroll packet.
    WheelScroll {
        line_units: bool,
        dx: f32,
        dy: f32,
    },
}

impl KrpInputPacket {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Multitouch { normalized, slots } => {
                let mut buf = Vec::with_capacity(1 + slots.len() * 16);
                buf.push(OP_INPUT_MULTITOUCH);
                let flags = u8::from(*normalized);
                for s in slots {
                    buf.push((s.slot & 0xff) as u8);
                    buf.push(flags);
                    buf.extend_from_slice(&s.pressure.to_le_bytes());
                    buf.extend_from_slice(&s.tracking_id.to_le_bytes());
                    buf.extend_from_slice(&s.x.to_le_bytes());
                    buf.extend_from_slice(&s.y.to_le_bytes());
                }
                buf
            }
            Self::HidKey {
                usb_hid_usage,
                pressed,
                modifiers,
            } => {
                let mut buf = Vec::with_capacity(5);
                buf.push(OP_INPUT_HID_KEY);
                buf.extend_from_slice(&usb_hid_usage.to_le_bytes());
                buf.push(u8::from(*pressed));
                buf.push(*modifiers);
                buf
            }
            Self::NavAction(code) => vec![OP_INPUT_NAV_ACTION, *code as u8],
            Self::TextCommit(text) => {
                let bytes = text.as_bytes();
                let len = bytes.len().min(u16::MAX as usize);
                let mut buf = Vec::with_capacity(3 + len);
                buf.push(OP_INPUT_TEXT_COMMIT);
                buf.extend_from_slice(&(len as u16).to_le_bytes());
                buf.extend_from_slice(&bytes[..len]);
                buf
            }
            Self::Gamepad {
                buttons,
                lx,
                ly,
                rx,
                ry,
                lt,
                rt,
            } => {
                let mut buf = Vec::with_capacity(17);
                buf.push(OP_INPUT_GAMEPAD);
                buf.extend_from_slice(&buttons.to_le_bytes());
                buf.extend_from_slice(&lx.to_le_bytes());
                buf.extend_from_slice(&ly.to_le_bytes());
                buf.extend_from_slice(&rx.to_le_bytes());
                buf.extend_from_slice(&ry.to_le_bytes());
                buf.extend_from_slice(&lt.to_le_bytes());
                buf.extend_from_slice(&rt.to_le_bytes());
                buf
            }
            Self::PointerMouse {
                relative,
                buttons,
                x_or_dx,
                y_or_dy,
            } => {
                let mut buf = Vec::with_capacity(11);
                buf.push(OP_INPUT_POINTER_MOUSE);
                buf.push(u8::from(*relative));
                buf.push(*buttons);
                buf.extend_from_slice(&x_or_dx.to_le_bytes());
                buf.extend_from_slice(&y_or_dy.to_le_bytes());
                buf
            }
            Self::WheelScroll { line_units, dx, dy } => {
                let mut buf = Vec::with_capacity(10);
                buf.push(OP_INPUT_WHEEL_SCROLL);
                buf.push(u8::from(*line_units));
                buf.extend_from_slice(&dx.to_le_bytes());
                buf.extend_from_slice(&dy.to_le_bytes());
                buf
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KrpError> {
        let Some((&opcode, rest)) = bytes.split_first() else {
            return Err(KrpError::InvalidWirePacket("empty input packet".into()));
        };
        match opcode {
            OP_INPUT_MULTITOUCH => {
                if rest.len() % 16 != 0 {
                    return Err(KrpError::InvalidWirePacket(
                        "multitouch payload length is not a multiple of 16 bytes".into(),
                    ));
                }
                let mut normalized = false;
                let mut slots = Vec::with_capacity(rest.len() / 16);
                for rec in rest.chunks_exact(16) {
                    let slot = u32::from(rec[0]);
                    if (rec[1] & 0x01) != 0 {
                        normalized = true;
                    }
                    let pressure = u16::from_le_bytes([rec[2], rec[3]]);
                    let tracking_id = i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
                    let x = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
                    let y = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]);
                    slots.push(TouchSlotCommand {
                        slot,
                        tracking_id,
                        x,
                        y,
                        pressure,
                    });
                }
                Ok(Self::Multitouch { normalized, slots })
            }
            OP_INPUT_HID_KEY => {
                if rest.len() < 4 {
                    return Err(KrpError::InvalidWirePacket("truncated HID key packet".into()));
                }
                Ok(Self::HidKey {
                    usb_hid_usage: u16::from_le_bytes([rest[0], rest[1]]),
                    pressed: rest[2] != 0,
                    modifiers: rest[3],
                })
            }
            OP_INPUT_NAV_ACTION => {
                let raw = *rest
                    .first()
                    .ok_or_else(|| KrpError::InvalidWirePacket("missing nav action code".into()))?;
                let code = NavActionCode::from_u8(raw).ok_or_else(|| {
                    KrpError::InvalidWirePacket(format!("unknown nav action code {raw}"))
                })?;
                Ok(Self::NavAction(code))
            }
            OP_INPUT_TEXT_COMMIT => {
                if rest.len() < 2 {
                    return Err(KrpError::InvalidWirePacket("truncated text commit header".into()));
                }
                let len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
                if rest.len() < 2 + len {
                    return Err(KrpError::InvalidWirePacket("truncated text commit body".into()));
                }
                let text = std::str::from_utf8(&rest[2..2 + len])
                    .map_err(|_| KrpError::InvalidWirePacket("invalid UTF-8 in text commit".into()))?
                    .to_owned();
                Ok(Self::TextCommit(text))
            }
            OP_INPUT_GAMEPAD => {
                if rest.len() < 16 {
                    return Err(KrpError::InvalidWirePacket("truncated gamepad packet".into()));
                }
                Ok(Self::Gamepad {
                    buttons: u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]),
                    lx: i16::from_le_bytes([rest[4], rest[5]]),
                    ly: i16::from_le_bytes([rest[6], rest[7]]),
                    rx: i16::from_le_bytes([rest[8], rest[9]]),
                    ry: i16::from_le_bytes([rest[10], rest[11]]),
                    lt: u16::from_le_bytes([rest[12], rest[13]]),
                    rt: u16::from_le_bytes([rest[14], rest[15]]),
                })
            }
            OP_INPUT_POINTER_MOUSE => {
                if rest.len() < 10 {
                    return Err(KrpError::InvalidWirePacket("truncated pointer packet".into()));
                }
                Ok(Self::PointerMouse {
                    relative: rest[0] != 0,
                    buttons: rest[1],
                    x_or_dx: i32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]),
                    y_or_dy: i32::from_le_bytes([rest[6], rest[7], rest[8], rest[9]]),
                })
            }
            OP_INPUT_WHEEL_SCROLL => {
                if rest.len() < 9 {
                    return Err(KrpError::InvalidWirePacket("truncated wheel packet".into()));
                }
                Ok(Self::WheelScroll {
                    line_units: rest[0] != 0,
                    dx: f32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]),
                    dy: f32::from_le_bytes([rest[5], rest[6], rest[7], rest[8]]),
                })
            }
            other => Err(KrpError::InvalidWirePacket(format!(
                "unsupported input opcode 0x{other:02x}"
            ))),
        }
    }
}

/// Decoded header of a `ch-video` frame (`OP_VIDEO_FRAME = 0x10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFrameHeader {
    pub codec: VideoFrameCodec,
    pub keyframe: bool,
    pub yuv444: bool,
    pub source_id: u16,
    pub rotation_deg: u16,
    pub width: u32,
    pub height: u32,
    pub seq: u32,
    pub payload_len: u32,
}

impl VideoFrameHeader {
    pub fn encode_with_payload(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(VIDEO_HEADER_LEN + payload.len());
        out.push(OP_VIDEO_FRAME);
        out.push(self.codec as u8);
        let flags = u8::from(self.keyframe) | (u8::from(self.yuv444) << 1);
        out.push(flags);
        out.push(0); // reserved
        out.extend_from_slice(&self.source_id.to_le_bytes());
        out.extend_from_slice(&self.rotation_deg.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    pub fn decode_packet(packet: &[u8]) -> Result<(Self, &[u8]), KrpError> {
        if packet.len() < VIDEO_HEADER_LEN || packet[0] != OP_VIDEO_FRAME {
            return Err(KrpError::InvalidWirePacket("invalid video frame header".into()));
        }
        let codec = VideoFrameCodec::from_u8(packet[1])
            .ok_or_else(|| KrpError::InvalidWirePacket(format!("unknown codec {}", packet[1])))?;
        let flags = packet[2];
        let source_id = u16::from_le_bytes([packet[4], packet[5]]);
        let rotation_deg = u16::from_le_bytes([packet[6], packet[7]]);
        let width = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let height = u32::from_le_bytes([packet[12], packet[13], packet[14], packet[15]]);
        let seq = u32::from_le_bytes([packet[16], packet[17], packet[18], packet[19]]);
        let payload_len = u32::from_le_bytes([packet[20], packet[21], packet[22], packet[23]]);
        let body = &packet[VIDEO_HEADER_LEN..];
        if body.len() < payload_len as usize {
            return Err(KrpError::InvalidWirePacket("truncated video frame payload".into()));
        }
        Ok((
            Self {
                codec,
                keyframe: (flags & 0x01) != 0,
                yuv444: (flags & 0x02) != 0,
                source_id,
                rotation_deg,
                width,
                height,
                seq,
                payload_len,
            },
            &body[..payload_len as usize],
        ))
    }
}

/// Compact 8-or-12-byte upstream video acknowledgement (`OP_VIDEO_ACK = 0x11`) inspired by RustDesk
/// `video_qos`: lets the host track exact in-flight frames, measure RTT delay baseline, receive
/// client-measured goodput (`rx_kbps`) & arrival jitter, adapt bitrate/resolution before buffers
/// bloat, and serve instant IDR keyframe requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoFrameAck {
    pub acked_seq: u32,
    pub flags: u8,
    pub render_delay_ms: u16,
    /// Optional client-measured receive throughput (`kbps / 8`, `0` = not reported).
    pub rx_kbps_div8: u16,
    /// Optional client-measured inter-frame arrival jitter in milliseconds (`0` = not reported).
    pub jitter_ms: u16,
}

impl VideoFrameAck {
    pub fn encode(&self) -> [u8; VIDEO_ACK_LEN] {
        let mut out = [0u8; VIDEO_ACK_LEN];
        out[0] = OP_VIDEO_ACK;
        out[1..5].copy_from_slice(&self.acked_seq.to_le_bytes());
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.render_delay_ms.to_le_bytes());
        out
    }

    pub fn encode_ext(&self) -> [u8; VIDEO_ACK_EXT_LEN] {
        let mut out = [0u8; VIDEO_ACK_EXT_LEN];
        out[0] = OP_VIDEO_ACK;
        out[1..5].copy_from_slice(&self.acked_seq.to_le_bytes());
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.render_delay_ms.to_le_bytes());
        out[8..10].copy_from_slice(&self.rx_kbps_div8.to_le_bytes());
        out[10..12].copy_from_slice(&self.jitter_ms.to_le_bytes());
        out
    }

    pub fn encode_auto(&self) -> Vec<u8> {
        if self.rx_kbps_div8 > 0 || self.jitter_ms > 0 {
            self.encode_ext().to_vec()
        } else {
            self.encode().to_vec()
        }
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < VIDEO_ACK_LEN || packet[0] != OP_VIDEO_ACK {
            return Err(KrpError::InvalidWirePacket("invalid video frame ack packet".into()));
        }
        let (rx_kbps_div8, jitter_ms) = if packet.len() >= VIDEO_ACK_EXT_LEN {
            (
                u16::from_le_bytes([packet[8], packet[9]]),
                u16::from_le_bytes([packet[10], packet[11]]),
            )
        } else {
            (0, 0)
        };
        Ok(Self {
            acked_seq: u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]),
            flags: packet[5],
            render_delay_ms: u16::from_le_bytes([packet[6], packet[7]]),
            rx_kbps_div8,
            jitter_ms,
        })
    }

    pub fn reported_rx_bps(self) -> Option<u32> {
        if self.rx_kbps_div8 > 0 {
            Some(u32::from(self.rx_kbps_div8).saturating_mul(8_000))
        } else {
            None
        }
    }

    pub fn requests_keyframe(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_REQUEST_KEYFRAME) != 0
    }

    pub fn has_udp_loss_hint(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_UDP_LOSS_HINT) != 0
    }

    pub fn has_fec_recovered(self) -> bool {
        (self.flags & VIDEO_ACK_FLAG_FEC_RECOVERED) != 0
    }
}

/// Flag bit in `QosPipelineTelemetry::flags` indicating parity FEC is currently active.
pub const QOS_TELEMETRY_FLAG_FEC_ACTIVE: u8 = 0x01;
/// Flag bit in `QosPipelineTelemetry::flags` indicating the link is operating in degraded congestion protection.
pub const QOS_TELEMETRY_FLAG_DEGRADED: u8 = 0x02;
/// Flag bit in `QosPipelineTelemetry::flags` indicating capture is idling in `still_fps` power/bandwidth save mode.
pub const QOS_TELEMETRY_FLAG_STILL_MODE: u8 = 0x04;

/// Compact 12-byte downstream telemetry packet (`OP_QOS_TELEMETRY = 0x12`) reporting per-stage
/// host pipeline latency (`0.1ms` units), active quality tier, FEC group size, and RTX budget debt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QosPipelineTelemetry {
    pub flags: u8,
    pub quality_tier: u8,
    pub fec_group_size: u8,
    pub capture_tenths_ms: u16,
    pub encode_tenths_ms: u16,
    pub pacer_tenths_ms: u16,
    pub rtx_debt_kb: u16,
}

impl QosPipelineTelemetry {
    pub fn encode(&self) -> [u8; QOS_TELEMETRY_LEN] {
        let mut out = [0u8; QOS_TELEMETRY_LEN];
        out[0] = OP_QOS_TELEMETRY;
        out[1] = self.flags;
        out[2] = self.quality_tier;
        out[3] = self.fec_group_size;
        out[4..6].copy_from_slice(&self.capture_tenths_ms.to_le_bytes());
        out[6..8].copy_from_slice(&self.encode_tenths_ms.to_le_bytes());
        out[8..10].copy_from_slice(&self.pacer_tenths_ms.to_le_bytes());
        out[10..12].copy_from_slice(&self.rtx_debt_kb.to_le_bytes());
        out
    }

    pub fn decode(packet: &[u8]) -> Result<Self, KrpError> {
        if packet.len() < QOS_TELEMETRY_LEN || packet[0] != OP_QOS_TELEMETRY {
            return Err(KrpError::InvalidWirePacket(
                "invalid QoS pipeline telemetry packet".into(),
            ));
        }
        Ok(Self {
            flags: packet[1],
            quality_tier: packet[2],
            fec_group_size: packet[3],
            capture_tenths_ms: u16::from_le_bytes([packet[4], packet[5]]),
            encode_tenths_ms: u16::from_le_bytes([packet[6], packet[7]]),
            pacer_tenths_ms: u16::from_le_bytes([packet[8], packet[9]]),
            rtx_debt_kb: u16::from_le_bytes([packet[10], packet[11]]),
        })
    }

    pub fn fec_active(self) -> bool {
        (self.flags & QOS_TELEMETRY_FLAG_FEC_ACTIVE) != 0
    }

    pub fn is_degraded(self) -> bool {
        (self.flags & QOS_TELEMETRY_FLAG_DEGRADED) != 0
    }

    pub fn is_still_mode(self) -> bool {
        (self.flags & QOS_TELEMETRY_FLAG_STILL_MODE) != 0
    }
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;

    #[test]
    fn qos_pipeline_telemetry_and_ack_flags_roundtrip() {
        let telem = QosPipelineTelemetry {
            flags: QOS_TELEMETRY_FLAG_FEC_ACTIVE | QOS_TELEMETRY_FLAG_STILL_MODE,
            quality_tier: 2,
            fec_group_size: 4,
            capture_tenths_ms: 18,
            encode_tenths_ms: 42,
            pacer_tenths_ms: 9,
            rtx_debt_kb: 16,
        };
        let bytes = telem.encode();
        let decoded = QosPipelineTelemetry::decode(&bytes).expect("decode telemetry");
        assert_eq!(decoded, telem);
        assert!(decoded.fec_active());
        assert!(!decoded.is_degraded());
        assert!(decoded.is_still_mode());

        let ack = VideoFrameAck {
            acked_seq: 99,
            flags: VIDEO_ACK_FLAG_UDP_LOSS_HINT | VIDEO_ACK_FLAG_FEC_RECOVERED,
            render_delay_ms: 5,
            rx_kbps_div8: 500,
            jitter_ms: 11,
        };
        let ack_dec = VideoFrameAck::decode(&ack.encode_auto()).expect("decode ack");
        assert!(!ack_dec.requests_keyframe());
        assert!(ack_dec.has_udp_loss_hint());
        assert!(ack_dec.has_fec_recovered());
    }
}
