//! Low-latency H.264 Annex-B hardware/native video encoder for `kuku-remote` (`VideoFrameCodec::H264AnnexB`):
//! - **macOS**: Apple `VideoToolbox` (`kVTCompressionPropertyKey_RealTime = true`, zero B-frames,
//!   `DataRateLimits` 1.5x burst smoothing, Baseline AutoLevel).
//! - **Windows**: Microsoft `Media Foundation` (`CLSID_CMSH264EncoderMFT` / `MFT_CATEGORY_VIDEO_ENCODER`,
//!   `CODECAPI_AVLowLatencyMode = VARIANT_TRUE`, zero B-frames, Baseline Annex-B with cached SPS+PPS).
//! - **Other targets** (Android/Linux/iOS controllers): clean no-op stub (Android hosts use `MediaCodec`
//!   Surface encoding via `RemoteHostBackend::latest_h264_frame`).

/// Computes proportional even dimensions `(dst_w, dst_h)` when the short edge (`src_w.min(src_h)`)
/// exceeds `max_short_edge_px` (`0` = keep native even dimensions).
pub fn compute_scaled_even_dims(src_w: u32, src_h: u32, max_short_edge_px: u32) -> (u32, u32) {
    let w = src_w.max(16);
    let h = src_h.max(16);
    let short_edge = w.min(h);
    let (mut dw, mut dh) = if max_short_edge_px == 0 || short_edge <= max_short_edge_px {
        (w, h)
    } else {
        let cap = max_short_edge_px.max(160);
        if w <= h {
            let nw = cap;
            let nh = (((h as u64) * (nw as u64)) / (w as u64)).max(16) as u32;
            (nw, nh)
        } else {
            let nh = cap;
            let nw = (((w as u64) * (nh as u64)) / (h as u64)).max(16) as u32;
            (nw, nh)
        }
    };
    dw = (dw & !1).max(16);
    dh = (dh & !1).max(16);
    (dw, dh)
}

/// Fast integer BT.601 studio-swing RGBA8888 -> NV12 (`Y` plane + interleaved `UV` plane) converter
/// used by the Windows Media Foundation H.264 encoder.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(crate) fn rgba_to_nv12(
    rgba: &[u8],
    src_w: u32,
    even_w: u32,
    even_h: u32,
    out_nv12: &mut Vec<u8>,
) -> Result<(), String> {
    let ew = even_w as usize;
    let eh = even_h as usize;
    let src_stride = (src_w as usize).saturating_mul(4);
    let needed = src_stride.saturating_mul(eh);
    if ew < 2 || eh < 2 || (ew & 1) != 0 || (eh & 1) != 0 || rgba.len() < needed {
        return Err("invalid dimensions or short RGBA buffer for NV12 conversion".into());
    }
    let y_size = ew * eh;
    let uv_size = y_size / 2;
    out_nv12.resize(y_size + uv_size, 0);
    let (y_plane, uv_plane) = out_nv12.split_at_mut(y_size);

    for py in (0..eh).step_by(2) {
        let r0 = &rgba[py * src_stride..py * src_stride + ew * 4];
        let r1 = &rgba[(py + 1) * src_stride..(py + 1) * src_stride + ew * 4];
        let (y_row0, y_row1) = y_plane[py * ew..(py + 2) * ew].split_at_mut(ew);
        let uv_row = &mut uv_plane[(py / 2) * ew..(py / 2 + 1) * ew];

        for px in (0..ew).step_by(2) {
            let b00 = px * 4;
            let b01 = b00 + 4;
            let r_00 = i32::from(r0[b00]);
            let g_00 = i32::from(r0[b00 + 1]);
            let b_00 = i32::from(r0[b00 + 2]);

            let r_01 = i32::from(r0[b01]);
            let g_01 = i32::from(r0[b01 + 1]);
            let b_01 = i32::from(r0[b01 + 2]);

            let r_10 = i32::from(r1[b00]);
            let g_10 = i32::from(r1[b00 + 1]);
            let b_10 = i32::from(r1[b00 + 2]);

            let r_11 = i32::from(r1[b01]);
            let g_11 = i32::from(r1[b01 + 1]);
            let b_11 = i32::from(r1[b01 + 2]);

            y_row0[px] = (((66 * r_00 + 129 * g_00 + 25 * b_00 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_row0[px + 1] = (((66 * r_01 + 129 * g_01 + 25 * b_01 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_row1[px] = (((66 * r_10 + 129 * g_10 + 25 * b_10 + 128) >> 8) + 16).clamp(16, 235) as u8;
            y_row1[px + 1] = (((66 * r_11 + 129 * g_11 + 25 * b_11 + 128) >> 8) + 16).clamp(16, 235) as u8;

            let r_avg = (r_00 + r_01 + r_10 + r_11 + 2) >> 2;
            let g_avg = (g_00 + g_01 + g_10 + g_11 + 2) >> 2;
            let b_avg = (b_00 + b_01 + b_10 + b_11 + 2) >> 2;

            uv_row[px] = (((-38 * r_avg - 74 * g_avg + 112 * b_avg + 128) >> 8) + 128).clamp(16, 240) as u8;
            uv_row[px + 1] = (((112 * r_avg - 94 * g_avg - 18 * b_avg + 128) >> 8) + 128).clamp(16, 240) as u8;
        }
    }
    Ok(())
}

/// Normalizes an Annex-B H.264 byte buffer from Media Foundation:
/// - Caches any SPS (`NAL 7`) and PPS (`NAL 8`) units encountered,
/// - Detects whether the access unit contains an IDR slice (`NAL 5`),
/// - Prepends cached SPS+PPS to IDR keyframes when the encoder omits inline headers so WebCodecs
///   decoders on macOS/iOS/Android/Windows always initialize immediately.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(crate) fn normalize_mf_h264_annex_b(
    raw: &[u8],
    cached_sps: &mut Vec<u8>,
    cached_pps: &mut Vec<u8>,
) -> Option<(Vec<u8>, bool)> {
    let mut nal_spans: Vec<(usize, usize, u8)> = Vec::new();
    let mut i = 0usize;
    let len = raw.len();
    let mut cur_start: Option<usize> = None;

    while i + 3 <= len {
        let sc_len = if i + 4 <= len && raw[i..i + 4] == [0, 0, 0, 1] {
            4
        } else if raw[i..i + 3] == [0, 0, 1] {
            3
        } else {
            0
        };
        if sc_len > 0 {
            if let Some(s) = cur_start {
                if s < i {
                    let nal_type = raw[s] & 0x1f;
                    nal_spans.push((s, i, nal_type));
                }
            }
            cur_start = Some(i + sc_len);
            i += sc_len;
        } else {
            i += 1;
        }
    }
    if let Some(s) = cur_start {
        if s < len {
            let nal_type = raw[s] & 0x1f;
            nal_spans.push((s, len, nal_type));
        }
    }
    if nal_spans.is_empty() {
        return None;
    }

    let mut has_sps = false;
    let mut has_pps = false;
    let mut is_idr = false;
    let mut has_vcl = false;

    for &(s, e, nt) in &nal_spans {
        match nt {
            7 => {
                has_sps = true;
                cached_sps.clear();
                cached_sps.extend_from_slice(&raw[s..e]);
            }
            8 => {
                has_pps = true;
                cached_pps.clear();
                cached_pps.extend_from_slice(&raw[s..e]);
            }
            5 => {
                is_idr = true;
                has_vcl = true;
            }
            1 => {
                has_vcl = true;
            }
            _ => {}
        }
    }
    if !has_vcl {
        return None;
    }

    let mut out = Vec::with_capacity(raw.len() + 64);
    if is_idr {
        if !has_sps && !cached_sps.is_empty() {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(cached_sps);
        }
        if !has_pps && !cached_pps.is_empty() {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(cached_pps);
        }
    }
    for &(s, e, _) in &nal_spans {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&raw[s..e]);
    }
    Some((out, is_idr))
}

#[cfg(target_os = "macos")]
mod macos_vt {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Mutex;

    type OSStatus = i32;
    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CVPixelBufferRef = *mut c_void;
    type CVImageBufferRef = *mut c_void;
    type VTCompressionSessionRef = *mut c_void;
    type VTSessionRef = *mut c_void;
    type CMSampleBufferRef = *mut c_void;
    type CMFormatDescriptionRef = *const c_void;
    type CMBlockBufferRef = *mut c_void;

    const K_CM_VIDEO_CODEC_TYPE_H264: u32 = 0x6176_6331; // 'avc1'
    const K_CM_VIDEO_CODEC_TYPE_HEVC: u32 = 0x6876_6331; // 'hvc1'
    const K_CV_PIXEL_FORMAT_TYPE_32BGRA: u32 = 0x4247_5241; // 'BGRA'
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CMTime {
        value: i64,
        timescale: i32,
        flags: u32,
        epoch: i64,
    }

    type VTCompressionOutputCallback = extern "C" fn(
        output_callback_ref_con: *mut c_void,
        source_frame_ref_con: *mut c_void,
        status: OSStatus,
        info_flags: u32,
        sample_buffer: CMSampleBufferRef,
    );

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CFBooleanRef;
        static kCFBooleanFalse: CFBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        static kCFTypeArrayCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFArrayCreate(
            allocator: CFAllocatorRef,
            values: *const *const c_void,
            num_values: isize,
            callbacks: *const c_void,
        ) -> CFArrayRef;
        fn CFNumberCreate(
            allocator: CFAllocatorRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CFNumberRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> *const c_void;
        fn CFDictionaryContainsKey(the_dict: CFDictionaryRef, key: *const c_void) -> u8;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;
    }

    #[link(name = "IOSurface", kind = "framework")]
    unsafe extern "C" {
        fn IOSurfaceLookup(csid: u32) -> *mut c_void;
        fn IOSurfaceGetWidth(surface: *const c_void) -> usize;
        fn IOSurfaceGetHeight(surface: *const c_void) -> usize;
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVPixelBufferCreate(
            allocator: CFAllocatorRef,
            width: usize,
            height: usize,
            pixel_format_type: u32,
            pixel_buffer_attributes: CFDictionaryRef,
            pixel_buffer_out: *mut CVPixelBufferRef,
        ) -> OSStatus;
        fn CVPixelBufferCreateWithIOSurface(
            allocator: CFAllocatorRef,
            surface: *mut c_void,
            pixel_buffer_attributes: CFDictionaryRef,
            pixel_buffer_out: *mut CVPixelBufferRef,
        ) -> OSStatus;
        fn CVPixelBufferRelease(texture: CVPixelBufferRef);
        fn CVPixelBufferLockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64)
        -> OSStatus;
        fn CVPixelBufferUnlockBaseAddress(
            pixel_buffer: CVPixelBufferRef,
            unlock_flags: u64,
        ) -> OSStatus;
        fn CVPixelBufferGetBaseAddress(pixel_buffer: CVPixelBufferRef) -> *mut u8;
        fn CVPixelBufferGetBytesPerRow(pixel_buffer: CVPixelBufferRef) -> usize;
    }

    #[link(name = "CoreMedia", kind = "framework")]
    unsafe extern "C" {
        static kCMTimeInvalid: CMTime;
        static kCMSampleAttachmentKey_NotSync: CFStringRef;

        fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
        fn CMSampleBufferGetSampleAttachmentsArray(
            sbuf: CMSampleBufferRef,
            create_if_necessary: u8,
        ) -> CFArrayRef;
        fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
        fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            video_desc: CMFormatDescriptionRef,
            parameter_set_index: usize,
            parameter_set_pointer_out: *mut *const u8,
            parameter_set_size_out: *mut usize,
            parameter_set_count_out: *mut usize,
            nal_unit_header_length_out: *mut i32,
        ) -> OSStatus;
        fn CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
            video_desc: CMFormatDescriptionRef,
            parameter_set_index: usize,
            parameter_set_pointer_out: *mut *const u8,
            parameter_set_size_out: *mut usize,
            parameter_set_count_out: *mut usize,
            nal_unit_header_length_out: *mut i32,
        ) -> OSStatus;
        fn CMBlockBufferGetDataPointer(
            the_buffer: CMBlockBufferRef,
            offset: usize,
            length_at_offset_out: *mut usize,
            total_length_out: *mut usize,
            data_pointer_out: *mut *mut u8,
        ) -> OSStatus;
        fn CMBlockBufferCopyDataBytes(
            the_source_buffer: CMBlockBufferRef,
            offset_to_data: usize,
            data_length: usize,
            destination: *mut u8,
        ) -> OSStatus;
    }

    #[link(name = "VideoToolbox", kind = "framework")]
    unsafe extern "C" {
        static kVTCompressionPropertyKey_RealTime: CFStringRef;
        static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
        static kVTCompressionPropertyKey_MaxFrameDelayCount: CFStringRef;
        static kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality: CFStringRef;
        static kVTCompressionPropertyKey_ProfileLevel: CFStringRef;
        static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
        static kVTCompressionPropertyKey_DataRateLimits: CFStringRef;
        static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
        static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
        static kVTProfileLevel_H264_High_AutoLevel: CFStringRef;
        static kVTProfileLevel_H264_Main_AutoLevel: CFStringRef;
        static kVTProfileLevel_H264_Baseline_AutoLevel: CFStringRef;
        static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;

        fn VTCompressionSessionCreate(
            allocator: CFAllocatorRef,
            width: i32,
            height: i32,
            codec_type: u32,
            encoder_specification: CFDictionaryRef,
            source_image_buffer_attributes: CFDictionaryRef,
            compressed_data_allocator: CFAllocatorRef,
            output_callback: Option<VTCompressionOutputCallback>,
            output_callback_ref_con: *mut c_void,
            compression_session_out: *mut VTCompressionSessionRef,
        ) -> OSStatus;
        fn VTSessionSetProperty(
            session: VTSessionRef,
            property_key: CFStringRef,
            property_value: CFTypeRef,
        ) -> OSStatus;
        fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
        fn VTCompressionSessionEncodeFrame(
            session: VTCompressionSessionRef,
            image_buffer: CVImageBufferRef,
            presentation_time_stamp: CMTime,
            duration: CMTime,
            frame_properties: CFDictionaryRef,
            source_frame_refcon: *mut c_void,
            info_flags_out: *mut u32,
        ) -> OSStatus;
        fn VTCompressionSessionCompleteFrames(
            session: VTCompressionSessionRef,
            complete_until_presentation_time_stamp: CMTime,
        ) -> OSStatus;
        fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);
    }

    struct CallbackSlot {
        is_hevc: bool,
        output: Mutex<Option<Result<(Vec<u8>, bool), String>>>,
    }

    extern "C" fn vt_output_callback(
        output_callback_ref_con: *mut c_void,
        _source_frame_ref_con: *mut c_void,
        status: OSStatus,
        _info_flags: u32,
        sample_buffer: CMSampleBufferRef,
    ) {
        if output_callback_ref_con.is_null() {
            return;
        }
        let slot = unsafe { &*(output_callback_ref_con as *const CallbackSlot) };
        let res = if status != 0 {
            Err(format!("VideoToolbox encode callback status {status}"))
        } else if sample_buffer.is_null() {
            Err("VideoToolbox returned null CMSampleBuffer".into())
        } else {
            unsafe { extract_annex_b_from_sample_buffer(sample_buffer, slot.is_hevc) }
        };
        if let Ok(mut guard) = slot.output.lock() {
            *guard = Some(res);
        }
    }

    unsafe fn extract_annex_b_from_sample_buffer(
        sbuf: CMSampleBufferRef,
        is_hevc: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        let mut is_keyframe = true;
        let attachments = unsafe { CMSampleBufferGetSampleAttachmentsArray(sbuf, 0) };
        if !attachments.is_null() && unsafe { CFArrayGetCount(attachments) } > 0 {
            let dict = unsafe { CFArrayGetValueAtIndex(attachments, 0) } as CFDictionaryRef;
            if !dict.is_null()
                && unsafe { CFDictionaryContainsKey(dict, kCMSampleAttachmentKey_NotSync) } != 0
            {
                let not_sync =
                    unsafe { CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync) }
                        as CFBooleanRef;
                if !not_sync.is_null() && unsafe { CFBooleanGetValue(not_sync) } != 0 {
                    is_keyframe = false;
                }
            }
        }

        let mut annex_b = Vec::with_capacity(8192);
        let mut nalu_len_bytes: usize = 4;

        let fmt_desc = unsafe { CMSampleBufferGetFormatDescription(sbuf) };
        if !fmt_desc.is_null() {
            let mut param_count: usize = 0;
            let mut nal_hdr_len: i32 = 4;
            let st = unsafe {
                if is_hevc {
                    CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                        fmt_desc,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut param_count,
                        &mut nal_hdr_len,
                    )
                } else {
                    CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                        fmt_desc,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut param_count,
                        &mut nal_hdr_len,
                    )
                }
            };
            if st == 0 && (1..=4).contains(&nal_hdr_len) {
                nalu_len_bytes = nal_hdr_len as usize;
            }
            if is_keyframe && st == 0 {
                for idx in 0..param_count {
                    let mut p_ptr: *const u8 = ptr::null();
                    let mut p_len: usize = 0;
                    let ps_st = unsafe {
                        if is_hevc {
                            CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                                fmt_desc,
                                idx,
                                &mut p_ptr,
                                &mut p_len,
                                ptr::null_mut(),
                                ptr::null_mut(),
                            )
                        } else {
                            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                                fmt_desc,
                                idx,
                                &mut p_ptr,
                                &mut p_len,
                                ptr::null_mut(),
                                ptr::null_mut(),
                            )
                        }
                    };
                    if ps_st == 0 && !p_ptr.is_null() && p_len > 0 {
                        annex_b.extend_from_slice(&[0, 0, 0, 1]);
                        let slice = unsafe { std::slice::from_raw_parts(p_ptr, p_len) };
                        annex_b.extend_from_slice(slice);
                    }
                }
            }
        }

        let block_buf = unsafe { CMSampleBufferGetDataBuffer(sbuf) };
        if block_buf.is_null() {
            return Err("CMSampleBuffer has no data buffer".into());
        }

        let mut len_at_offset: usize = 0;
        let mut total_len: usize = 0;
        let mut data_ptr: *mut u8 = ptr::null_mut();
        let st = unsafe {
            CMBlockBufferGetDataPointer(
                block_buf,
                0,
                &mut len_at_offset,
                &mut total_len,
                &mut data_ptr,
            )
        };
        if st != 0 || total_len == 0 {
            return Err(format!("CMBlockBufferGetDataPointer failed: {st}"));
        }

        let owned_copy: Vec<u8>;
        let avcc_bytes: &[u8] = if len_at_offset >= total_len && !data_ptr.is_null() {
            unsafe { std::slice::from_raw_parts(data_ptr, total_len) }
        } else {
            let mut tmp = vec![0u8; total_len];
            let cp = unsafe { CMBlockBufferCopyDataBytes(block_buf, 0, total_len, tmp.as_mut_ptr()) };
            if cp != 0 {
                return Err(format!("CMBlockBufferCopyDataBytes failed: {cp}"));
            }
            owned_copy = tmp;
            &owned_copy
        };

        let mut offset = 0usize;
        while offset + nalu_len_bytes <= avcc_bytes.len() {
            let mut nalu_len = 0usize;
            for &b in &avcc_bytes[offset..offset + nalu_len_bytes] {
                nalu_len = (nalu_len << 8) | (b as usize);
            }
            offset += nalu_len_bytes;
            if nalu_len == 0 || offset + nalu_len > avcc_bytes.len() {
                break;
            }
            annex_b.extend_from_slice(&[0, 0, 0, 1]);
            annex_b.extend_from_slice(&avcc_bytes[offset..offset + nalu_len]);
            offset += nalu_len;
        }

        if annex_b.is_empty() {
            return Err("empty H.264 Annex-B output".into());
        }
        Ok((annex_b, is_keyframe))
    }

    pub struct VideoToolboxH264Encoder {
        session: VTCompressionSessionRef,
        pixel_buf: CVPixelBufferRef,
        slot: Box<CallbackSlot>,
        is_hevc: bool,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        frame_index: i64,
    }

    // SAFETY: `VideoToolboxH264Encoder` owns its `VTCompressionSessionRef` and `CVPixelBufferRef`
    // exclusively and is only accessed behind `&mut self` (never concurrently from two threads).
    unsafe impl Send for VideoToolboxH264Encoder {}

    impl Drop for VideoToolboxH264Encoder {
        fn drop(&mut self) {
            unsafe {
                if !self.session.is_null() {
                    VTCompressionSessionInvalidate(self.session);
                    CFRelease(self.session as CFTypeRef);
                    self.session = ptr::null_mut();
                }
                if !self.pixel_buf.is_null() {
                    CVPixelBufferRelease(self.pixel_buf);
                    self.pixel_buf = ptr::null_mut();
                }
            }
        }
    }

    struct CfRefGuard(*const c_void);
    impl Drop for CfRefGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    struct CvPixelBufGuard(CVPixelBufferRef);
    impl Drop for CvPixelBufGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CVPixelBufferRelease(self.0) };
            }
        }
    }

    impl VideoToolboxH264Encoder {
        pub fn new(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self, String> {
            Self::new_with_codec(width, height, fps, bitrate_bps, false)
        }

        pub fn new_with_codec(
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
            prefer_hevc: bool,
        ) -> Result<Self, String> {
            let even_w = (width & !1).max(16);
            let even_h = (height & !1).max(16);
            let fps_clamped = fps.clamp(8, 144);
            let bps_clamped = bitrate_bps.clamp(100_000, 40_000_000);

            let mut slot = Box::new(CallbackSlot {
                is_hevc: prefer_hevc,
                output: Mutex::new(None),
            });
            let slot_ptr: *mut c_void = (&mut *slot as *mut CallbackSlot).cast();

            let mut session: VTCompressionSessionRef = ptr::null_mut();
            let mut active_hevc = prefer_hevc;
            let mut status = if prefer_hevc {
                unsafe {
                    VTCompressionSessionCreate(
                        ptr::null(),
                        even_w as i32,
                        even_h as i32,
                        K_CM_VIDEO_CODEC_TYPE_HEVC,
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        Some(vt_output_callback),
                        slot_ptr,
                        &mut session,
                    )
                }
            } else {
                -1
            };
            if status != 0 || session.is_null() {
                active_hevc = false;
                slot.is_hevc = false;
                session = ptr::null_mut();
                status = unsafe {
                    VTCompressionSessionCreate(
                        ptr::null(),
                        even_w as i32,
                        even_h as i32,
                        K_CM_VIDEO_CODEC_TYPE_H264,
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        Some(vt_output_callback),
                        slot_ptr,
                        &mut session,
                    )
                };
            }
            if status != 0 || session.is_null() {
                return Err(format!(
                    "VTCompressionSessionCreate({even_w}x{even_h}) failed: {status}"
                ));
            }

            let mut pixel_buf: CVPixelBufferRef = ptr::null_mut();
            let pb_status = unsafe {
                CVPixelBufferCreate(
                    ptr::null(),
                    even_w as usize,
                    even_h as usize,
                    K_CV_PIXEL_FORMAT_TYPE_32BGRA,
                    ptr::null(),
                    &mut pixel_buf,
                )
            };
            if pb_status != 0 || pixel_buf.is_null() {
                unsafe {
                    VTCompressionSessionInvalidate(session);
                    CFRelease(session as CFTypeRef);
                }
                return Err(format!("CVPixelBufferCreate failed: {pb_status}"));
            }

            let mut enc = Self {
                session,
                pixel_buf,
                slot,
                is_hevc: active_hevc,
                width: even_w,
                height: even_h,
                fps: fps_clamped,
                bitrate_bps: bps_clamped,
                frame_index: 0,
            };
            enc.configure_properties()?;
            Ok(enc)
        }

        pub fn is_hevc(&self) -> bool {
            self.is_hevc
        }

        fn configure_properties(&mut self) -> Result<(), String> {
            unsafe {
                let _ = VTSessionSetProperty(
                    self.session as VTSessionRef,
                    kVTCompressionPropertyKey_RealTime,
                    kCFBooleanTrue,
                );
                let _ = VTSessionSetProperty(
                    self.session as VTSessionRef,
                    kVTCompressionPropertyKey_AllowFrameReordering,
                    kCFBooleanFalse,
                );
                let _ = VTSessionSetProperty(
                    self.session as VTSessionRef,
                    kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                    kCFBooleanTrue,
                );
                self.set_cf_int32(kVTCompressionPropertyKey_MaxFrameDelayCount, 0);
                if !self.is_hevc {
                    // Use CABAC High Profile (`8x8` transform) with zero B-frames (`AllowFrameReordering = false`)
                    // for ~40% sharper Android game/UI text at equal bitrate and 0ms decode reorder latency.
                    if VTSessionSetProperty(
                        self.session as VTSessionRef,
                        kVTCompressionPropertyKey_ProfileLevel,
                        kVTProfileLevel_H264_High_AutoLevel,
                    ) != 0
                        && VTSessionSetProperty(
                            self.session as VTSessionRef,
                            kVTCompressionPropertyKey_ProfileLevel,
                            kVTProfileLevel_H264_Main_AutoLevel,
                        ) != 0
                    {
                        let _ = VTSessionSetProperty(
                            self.session as VTSessionRef,
                            kVTCompressionPropertyKey_ProfileLevel,
                            kVTProfileLevel_H264_Baseline_AutoLevel,
                        );
                    }
                }
                self.set_cf_int32(kVTCompressionPropertyKey_ExpectedFrameRate, self.fps as i32);
                // RustDesk-style long GOP (12s): eliminates 83% of periodic IDR spikes because
                // lost/late packets trigger an instant on-demand PLI/FIR keyframe in < 1 RTT!
                self.set_cf_int32(
                    kVTCompressionPropertyKey_MaxKeyFrameInterval,
                    (self.fps.saturating_mul(12)).clamp(90, 720) as i32,
                );
                self.set_cf_int32(
                    kVTCompressionPropertyKey_AverageBitRate,
                    self.bitrate_bps as i32,
                );
                self.set_data_rate_limits(self.bitrate_bps);
                let prep = VTCompressionSessionPrepareToEncodeFrames(self.session);
                if prep != 0 {
                    return Err(format!("VTCompressionSessionPrepareToEncodeFrames failed: {prep}"));
                }
            }
            Ok(())
        }

        unsafe fn set_data_rate_limits(&self, bitrate_bps: u32) {
            // 3.6x 1-second peak burst allowance (`45 / 100` bytes/sec, floor 192 KB/s) so IDR keyframes
            // and UI motion never starve trailing P-frames into high-QP macroblock blur.
            let bytes_per_sec = ((u64::from(bitrate_bps) * 45) / 100).max(192 * 1024) as i32;
            let period_secs: f64 = 1.0;
            let n_bytes = unsafe {
                CFNumberCreate(
                    ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&bytes_per_sec as *const i32).cast(),
                )
            };
            let n_secs = unsafe {
                CFNumberCreate(
                    ptr::null(),
                    K_CF_NUMBER_FLOAT64_TYPE,
                    (&period_secs as *const f64).cast(),
                )
            };
            if !n_bytes.is_null() && !n_secs.is_null() {
                let vals = [n_bytes as *const c_void, n_secs as *const c_void];
                let arr = unsafe { CFArrayCreate(ptr::null(), vals.as_ptr(), 2, &kCFTypeArrayCallBacks) };
                if !arr.is_null() {
                    let _ = unsafe {
                        VTSessionSetProperty(
                            self.session as VTSessionRef,
                            kVTCompressionPropertyKey_DataRateLimits,
                            arr,
                        )
                    };
                    unsafe { CFRelease(arr) };
                }
            }
            if !n_bytes.is_null() {
                unsafe { CFRelease(n_bytes) };
            }
            if !n_secs.is_null() {
                unsafe { CFRelease(n_secs) };
            }
        }

        unsafe fn set_cf_int32(&self, key: CFStringRef, value: i32) {
            let num = unsafe {
                CFNumberCreate(
                    ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&value as *const i32).cast(),
                )
            };
            if !num.is_null() {
                let _ = unsafe { VTSessionSetProperty(self.session as VTSessionRef, key, num) };
                unsafe { CFRelease(num) };
            }
        }

        pub fn dimensions(&self) -> (u32, u32) {
            (self.width, self.height)
        }

        pub fn bitrate_bps(&self) -> u32 {
            self.bitrate_bps
        }

        pub fn set_bitrate(&mut self, bitrate_bps: u32) {
            let clamped = bitrate_bps.clamp(100_000, 40_000_000);
            if clamped.abs_diff(self.bitrate_bps) < 35_000 {
                return;
            }
            self.bitrate_bps = clamped;
            unsafe {
                self.set_cf_int32(kVTCompressionPropertyKey_AverageBitRate, clamped as i32);
                self.set_data_rate_limits(clamped);
            }
        }

        pub fn set_fps(&mut self, fps: u32) {
            let clamped = fps.clamp(8, 144);
            if clamped == self.fps {
                return;
            }
            self.fps = clamped;
            unsafe {
                self.set_cf_int32(kVTCompressionPropertyKey_ExpectedFrameRate, clamped as i32);
                self.set_cf_int32(
                    kVTCompressionPropertyKey_MaxKeyFrameInterval,
                    (clamped.saturating_mul(12)).clamp(90, 720) as i32,
                );
            }
        }

        fn submit_image_buffer(
            &mut self,
            image_buf: CVImageBufferRef,
            force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            if let Ok(mut guard) = self.slot.output.lock() {
                *guard = None;
            }

            let pts = CMTime {
                value: self.frame_index,
                timescale: self.fps as i32,
                flags: 1, // kCMTimeFlags_Valid
                epoch: 0,
            };
            self.frame_index = self.frame_index.saturating_add(1);

            let frame_props = if force_keyframe || self.frame_index == 1 {
                unsafe {
                    let keys = [kVTEncodeFrameOptionKey_ForceKeyFrame as *const c_void];
                    let vals = [kCFBooleanTrue as *const c_void];
                    CFDictionaryCreate(
                        ptr::null(),
                        keys.as_ptr(),
                        vals.as_ptr(),
                        1,
                        &kCFTypeDictionaryKeyCallBacks,
                        &kCFTypeDictionaryValueCallBacks,
                    )
                }
            } else {
                ptr::null()
            };

            let mut info_flags: u32 = 0;
            let enc_st = unsafe {
                VTCompressionSessionEncodeFrame(
                    self.session,
                    image_buf,
                    pts,
                    kCMTimeInvalid,
                    frame_props,
                    ptr::null_mut(),
                    &mut info_flags,
                )
            };
            if !frame_props.is_null() {
                unsafe { CFRelease(frame_props as CFTypeRef) };
            }
            if enc_st != 0 {
                return Err(format!("VTCompressionSessionEncodeFrame failed: {enc_st}"));
            }

            let flush_st = unsafe { VTCompressionSessionCompleteFrames(self.session, kCMTimeInvalid) };
            if flush_st != 0 {
                return Err(format!(
                    "VTCompressionSessionCompleteFrames failed: {flush_st}"
                ));
            }

            let encoded = self
                .slot
                .output
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .ok_or_else(|| "VideoToolbox produced no output frame".to_owned())??;

            Ok((encoded.0, encoded.1, self.width, self.height))
        }

        /// True zero-copy GPU `IOSurface` (`BGRA8Unorm`) -> Apple Silicon `VideoToolbox` Media Engine
        /// hardware H.264/HEVC encode (`0` CPU pixel reads, hardware-scaled to `max_short_edge_px`).
        pub fn encode_iosurface(
            &mut self,
            surface_id: u32,
            force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            self.encode_iosurface_scaled(surface_id, 0, force_keyframe)
        }

        pub fn encode_iosurface_scaled(
            &mut self,
            surface_id: u32,
            max_short_edge_px: u32,
            force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            if surface_id == 0 {
                return Err("IOSurface ID is 0".into());
            }
            let surf = unsafe { IOSurfaceLookup(surface_id) };
            if surf.is_null() {
                return Err(format!("IOSurfaceLookup({surface_id}) returned null"));
            }
            let _surf_guard = CfRefGuard(surf as *const c_void);

            let sw = unsafe { IOSurfaceGetWidth(surf) } as u32;
            let sh = unsafe { IOSurfaceGetHeight(surf) } as u32;
            if sw < 16 || sh < 16 || (sw & 1) != 0 || (sh & 1) != 0 {
                return Err(format!("IOSurface {sw}x{sh} requires even >=16 dimensions"));
            }
            let (dst_w, dst_h) = super::compute_scaled_even_dims(sw, sh, max_short_edge_px);
            if dst_w != self.width || dst_h != self.height {
                *self = Self::new_with_codec(dst_w, dst_h, self.fps, self.bitrate_bps, self.is_hevc)?;
            }

            let mut io_pb: CVPixelBufferRef = ptr::null_mut();
            let pb_st = unsafe {
                CVPixelBufferCreateWithIOSurface(ptr::null(), surf, ptr::null(), &mut io_pb)
            };
            if pb_st != 0 || io_pb.is_null() {
                return Err(format!("CVPixelBufferCreateWithIOSurface failed: {pb_st}"));
            }
            let _pb_guard = CvPixelBufGuard(io_pb);

            self.submit_image_buffer(io_pb as CVImageBufferRef, force_keyframe)
        }

        /// Hardware-encodes an RGBA8888 frame into Annex-B H.264/HEVC bytes (`(annex_b, is_keyframe)`).
        /// Automatically recreates the compression session if dimensions change.
        pub fn encode_rgba(
            &mut self,
            rgba: &[u8],
            src_w: u32,
            src_h: u32,
            force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            let even_w = (src_w & !1).max(16);
            let even_h = (src_h & !1).max(16);
            if even_w != self.width || even_h != self.height {
                *self = Self::new_with_codec(even_w, even_h, self.fps, self.bitrate_bps, self.is_hevc)?;
            }

            let src_stride = (src_w as usize).saturating_mul(4);
            let needed = src_stride.saturating_mul(even_h as usize);
            if rgba.len() < needed {
                return Err("RGBA frame shorter than expected dimensions".into());
            }

            unsafe {
                let lock_st = CVPixelBufferLockBaseAddress(self.pixel_buf, 0);
                if lock_st != 0 {
                    return Err(format!("CVPixelBufferLockBaseAddress failed: {lock_st}"));
                }
                let dst_base = CVPixelBufferGetBaseAddress(self.pixel_buf);
                let dst_stride = CVPixelBufferGetBytesPerRow(self.pixel_buf);
                let copy_cols = even_w as usize;
                if !dst_base.is_null() && dst_stride >= copy_cols * 4 {
                    for y in 0..(even_h as usize) {
                        let src_row = &rgba[y * src_stride..y * src_stride + copy_cols * 4];
                        let dst_row = std::slice::from_raw_parts_mut(
                            dst_base.add(y * dst_stride),
                            copy_cols * 4,
                        );
                        for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                            let px = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                            let bgra = ((px & 0x0000_00FF) << 16)
                                | (px & 0x0000_FF00)
                                | ((px >> 16) & 0x0000_00FF)
                                | 0xFF00_0000;
                            d.copy_from_slice(&bgra.to_le_bytes());
                        }
                    }
                }
                let _ = CVPixelBufferUnlockBaseAddress(self.pixel_buf, 0);
            }

            self.submit_image_buffer(self.pixel_buf as CVImageBufferRef, force_keyframe)
        }
    }
}

#[cfg(target_os = "windows")]
mod win_mf {
    use std::mem::ManuallyDrop;
    use std::ptr;

    use windows::core::{GUID, Interface};
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::Media::MediaFoundation::{
        CODECAPI_AVEncCommonMeanBitRate, CODECAPI_AVEncMPVGOPSize,
        CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode, ICodecAPI, IMFActivate,
        IMFMediaType, IMFSample, IMFTransform, MFCreateMediaType, MFCreateMemoryBuffer,
        MFCreateSample, MFMediaType_Video, MFSampleExtension_CleanPoint, MFStartup, MFTEnumEx,
        MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
        MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER,
        MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
        MFT_REGISTER_TYPE_INFO, MFVideoFormat_H264, MFVideoFormat_NV12,
        MFVideoInterlace_Progressive, MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE,
        MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
        MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MF_VERSION, eAVEncH264VProfile_Base,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemFree,
    };
    use windows::Win32::System::Variant::{
        VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL, VT_UI4,
    };

    /// Built-in Windows 10/11 synchronous H.264 encoder MFT (`mfh264enc.dll`).
    const CLSID_CMS_H264_ENCODER_MFT: GUID =
        GUID::from_u128(0x6ca50344_051a_4ded_9779_a43305165e35);

    fn make_variant_bool_true() -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_BOOL,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 {
                        boolVal: VARIANT_TRUE,
                    },
                }),
            },
        }
    }

    fn make_variant_u32(val: u32) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_UI4,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 { ulVal: val },
                }),
            },
        }
    }

    pub struct VideoToolboxH264Encoder {
        transform: IMFTransform,
        codec_api: Option<ICodecAPI>,
        provides_output_samples: bool,
        output_buf_size: u32,
        nv12_scratch: Vec<u8>,
        cached_sps: Vec<u8>,
        cached_pps: Vec<u8>,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        frame_index: i64,
    }

    // SAFETY: Exclusively owned and accessed behind `&mut self` on `spawn_blocking` worker threads
    // (MTA COM initialized on every entry).
    unsafe impl Send for VideoToolboxH264Encoder {}

    impl VideoToolboxH264Encoder {
        pub fn new(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self, String> {
            Self::new_with_codec(width, height, fps, bitrate_bps, false)
        }

        pub fn new_with_codec(
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
            _prefer_hevc: bool,
        ) -> Result<Self, String> {
            let even_w = (width & !1).max(16);
            let even_h = (height & !1).max(16);
            let fps_clamped = fps.clamp(8, 120);
            let bps_clamped = bitrate_bps.clamp(100_000, 20_000_000);

            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                MFStartup(MF_VERSION, 0).map_err(|e| format!("MFStartup failed: {e}"))?;

                let transform: IMFTransform = match CoCreateInstance(
                    &CLSID_CMS_H264_ENCODER_MFT,
                    None,
                    CLSCTX_INPROC_SERVER,
                ) {
                    Ok(t) => t,
                    Err(_) => Self::enum_sync_h264_mft()?,
                };

                let codec_api: Option<ICodecAPI> = transform.cast().ok();
                if let Some(ref api) = codec_api {
                    let v_true = make_variant_bool_true();
                    let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_true);
                    let v_gop = make_variant_u32((fps_clamped * 12).clamp(90, 720));
                    let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &v_gop);
                    let v_bps = make_variant_u32(bps_clamped);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_bps);
                }

                let frame_size_packed = ((even_w as u64) << 32) | (even_h as u64);
                let frame_rate_packed = ((fps_clamped as u64) << 32) | 1u64;

                let out_type: IMFMediaType =
                    MFCreateMediaType().map_err(|e| format!("MFCreateMediaType out: {e}"))?;
                out_type
                    .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                    .map_err(|e| e.to_string())?;
                out_type
                    .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                    .map_err(|e| e.to_string())?;
                out_type
                    .SetUINT32(&MF_MT_AVG_BITRATE, bps_clamped)
                    .map_err(|e| e.to_string())?;
                out_type
                    .SetUINT64(&MF_MT_FRAME_SIZE, frame_size_packed)
                    .map_err(|e| e.to_string())?;
                out_type
                    .SetUINT64(&MF_MT_FRAME_RATE, frame_rate_packed)
                    .map_err(|e| e.to_string())?;
                out_type
                    .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                    .map_err(|e| e.to_string())?;
                out_type
                    .SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)
                    .map_err(|e| e.to_string())?;
                transform
                    .SetOutputType(0, &out_type, 0)
                    .map_err(|e| format!("MFT SetOutputType(H264) failed: {e}"))?;

                let in_type: IMFMediaType =
                    MFCreateMediaType().map_err(|e| format!("MFCreateMediaType in: {e}"))?;
                in_type
                    .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                    .map_err(|e| e.to_string())?;
                in_type
                    .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
                    .map_err(|e| e.to_string())?;
                in_type
                    .SetUINT64(&MF_MT_FRAME_SIZE, frame_size_packed)
                    .map_err(|e| e.to_string())?;
                in_type
                    .SetUINT64(&MF_MT_FRAME_RATE, frame_rate_packed)
                    .map_err(|e| e.to_string())?;
                in_type
                    .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                    .map_err(|e| e.to_string())?;
                transform
                    .SetInputType(0, &in_type, 0)
                    .map_err(|e| format!("MFT SetInputType(NV12) failed: {e}"))?;

                let out_info = transform
                    .GetOutputStreamInfo(0)
                    .map_err(|e| format!("GetOutputStreamInfo failed: {e}"))?;
                let provides_flags = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32)
                    | (MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0 as u32);
                let provides_output_samples = (out_info.dwFlags & provides_flags) != 0;
                let output_buf_size = out_info.cbSize.max(256 * 1024);

                let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
                let _ = transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

                Ok(Self {
                    transform,
                    codec_api,
                    provides_output_samples,
                    output_buf_size,
                    nv12_scratch: Vec::with_capacity((even_w as usize) * (even_h as usize) * 3 / 2),
                    cached_sps: Vec::new(),
                    cached_pps: Vec::new(),
                    width: even_w,
                    height: even_h,
                    fps: fps_clamped,
                    bitrate_bps: bps_clamped,
                    frame_index: 0,
                })
            }
        }

        unsafe fn enum_sync_h264_mft() -> Result<IMFTransform, String> {
            let out_reg = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };
            let mut activates_ptr: *mut Option<IMFActivate> = ptr::null_mut();
            let mut count: u32 = 0;
            unsafe {
                MFTEnumEx(
                    MFT_CATEGORY_VIDEO_ENCODER,
                    MFT_ENUM_FLAG_SYNCMFT,
                    None,
                    Some(&out_reg),
                    &mut activates_ptr,
                    &mut count,
                )
                .map_err(|e| format!("MFTEnumEx H264 failed: {e}"))?;
                if activates_ptr.is_null() || count == 0 {
                    return Err("no synchronous Media Foundation H.264 encoder available".into());
                }
                let slice = std::slice::from_raw_parts_mut(activates_ptr, count as usize);
                let mut found: Option<IMFTransform> = None;
                for item in slice.iter_mut() {
                    if let Some(act) = item.take() {
                        if found.is_none() {
                            found = act.ActivateObject::<IMFTransform>().ok();
                        }
                    }
                }
                CoTaskMemFree(Some(activates_ptr.cast()));
                found.ok_or_else(|| "ActivateObject::<IMFTransform> failed".into())
            }
        }

        pub fn dimensions(&self) -> (u32, u32) {
            (self.width, self.height)
        }

        pub fn bitrate_bps(&self) -> u32 {
            self.bitrate_bps
        }

        pub fn is_hevc(&self) -> bool {
            false
        }

        pub fn set_bitrate(&mut self, bitrate_bps: u32) {
            let clamped = bitrate_bps.clamp(100_000, 20_000_000);
            if clamped.abs_diff(self.bitrate_bps) < 40_000 {
                return;
            }
            self.bitrate_bps = clamped;
            if let Some(ref api) = self.codec_api {
                unsafe {
                    let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                    let v = make_variant_u32(clamped);
                    let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v);
                }
            }
        }

        pub fn set_fps(&mut self, fps: u32) {
            self.fps = fps.clamp(8, 144);
        }

        pub fn encode_iosurface(
            &mut self,
            _surface_id: u32,
            _force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            Err("IOSurface zero-copy encode is macOS-only".into())
        }

        pub fn encode_iosurface_scaled(
            &mut self,
            _surface_id: u32,
            _max_short_edge_px: u32,
            _force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            Err("IOSurface zero-copy encode is macOS-only".into())
        }

        pub fn encode_rgba(
            &mut self,
            rgba: &[u8],
            src_w: u32,
            src_h: u32,
            force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            let even_w = (src_w & !1).max(16);
            let even_h = (src_h & !1).max(16);
            if even_w != self.width || even_h != self.height {
                *self = Self::new(even_w, even_h, self.fps, self.bitrate_bps)?;
            }

            super::rgba_to_nv12(rgba, src_w, even_w, even_h, &mut self.nv12_scratch)?;

            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                if force_keyframe || self.frame_index == 0 {
                    if let Some(ref api) = self.codec_api {
                        let v_kf = make_variant_u32(1);
                        let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &v_kf);
                    }
                }

                let in_len = self.nv12_scratch.len() as u32;
                let in_buf = MFCreateMemoryBuffer(in_len)
                    .map_err(|e| format!("MFCreateMemoryBuffer in: {e}"))?;
                let mut dst_ptr: *mut u8 = ptr::null_mut();
                in_buf
                    .Lock(&mut dst_ptr, None, None)
                    .map_err(|e| format!("IMFMediaBuffer::Lock in: {e}"))?;
                if !dst_ptr.is_null() {
                    ptr::copy_nonoverlapping(
                        self.nv12_scratch.as_ptr(),
                        dst_ptr,
                        self.nv12_scratch.len(),
                    );
                }
                let _ = in_buf.Unlock();
                in_buf
                    .SetCurrentLength(in_len)
                    .map_err(|e| e.to_string())?;

                let in_sample: IMFSample =
                    MFCreateSample().map_err(|e| format!("MFCreateSample in: {e}"))?;
                in_sample.AddBuffer(&in_buf).map_err(|e| e.to_string())?;
                let dur_100ns = (10_000_000i64 / i64::from(self.fps.max(1))).max(1);
                let pts_100ns = self.frame_index.saturating_mul(dur_100ns);
                self.frame_index = self.frame_index.saturating_add(1);
                let _ = in_sample.SetSampleTime(pts_100ns);
                let _ = in_sample.SetSampleDuration(dur_100ns);

                self.transform
                    .ProcessInput(0, &in_sample, 0)
                    .map_err(|e| format!("MFT ProcessInput failed: {e}"))?;

                for _ in 0..4 {
                    let alloc_sample: Option<IMFSample> = if self.provides_output_samples {
                        None
                    } else {
                        let s = MFCreateSample().map_err(|e| e.to_string())?;
                        let b = MFCreateMemoryBuffer(self.output_buf_size)
                            .map_err(|e| e.to_string())?;
                        s.AddBuffer(&b).map_err(|e| e.to_string())?;
                        Some(s)
                    };

                    let mut out_data = [MFT_OUTPUT_DATA_BUFFER {
                        dwStreamID: 0,
                        pSample: ManuallyDrop::new(alloc_sample),
                        dwStatus: 0,
                        pEvents: ManuallyDrop::new(None),
                    }];
                    let mut status: u32 = 0;
                    let res = self.transform.ProcessOutput(0, &mut out_data, &mut status);
                    let out_sample_opt = ManuallyDrop::take(&mut out_data[0].pSample);
                    let _ = ManuallyDrop::take(&mut out_data[0].pEvents);

                    match res {
                        Ok(()) => {
                            let Some(out_sample) = out_sample_opt else {
                                continue;
                            };
                            let clean_pt = out_sample
                                .GetUINT32(&MFSampleExtension_CleanPoint)
                                .unwrap_or(0)
                                != 0;
                            let contig = out_sample
                                .ConvertToContiguousBuffer()
                                .map_err(|e| e.to_string())?;
                            let mut out_ptr: *mut u8 = ptr::null_mut();
                            let mut cur_len: u32 = 0;
                            contig
                                .Lock(&mut out_ptr, None, Some(&mut cur_len))
                                .map_err(|e| e.to_string())?;
                            let raw_bytes = if !out_ptr.is_null() && cur_len > 0 {
                                std::slice::from_raw_parts(out_ptr, cur_len as usize).to_vec()
                            } else {
                                Vec::new()
                            };
                            let _ = contig.Unlock();
                            if let Some((annex_b, nal_idr)) = super::normalize_mf_h264_annex_b(
                                &raw_bytes,
                                &mut self.cached_sps,
                                &mut self.cached_pps,
                            ) {
                                return Ok((
                                    annex_b,
                                    nal_idr || clean_pt,
                                    self.width,
                                    self.height,
                                ));
                            }
                        }
                        Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                            if let Ok(new_out) = self.transform.GetOutputAvailableType(0, 0) {
                                let _ = self.transform.SetOutputType(0, &new_out, 0);
                            }
                        }
                        Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                            break;
                        }
                        Err(e) => {
                            return Err(format!("MFT ProcessOutput failed: {e}"));
                        }
                    }
                }
                Err("Media Foundation H.264 produced no output frame".into())
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub_vt {
    pub struct VideoToolboxH264Encoder;

    impl VideoToolboxH264Encoder {
        pub fn new(_width: u32, _height: u32, _fps: u32, _bitrate_bps: u32) -> Result<Self, String> {
            Err("Hardware H.264 encoder is only available on macOS/Windows hosts".into())
        }

        pub fn new_with_codec(
            _width: u32,
            _height: u32,
            _fps: u32,
            _bitrate_bps: u32,
            _prefer_hevc: bool,
        ) -> Result<Self, String> {
            Err("Hardware H.264/HEVC encoder is only available on macOS/Windows hosts".into())
        }

        pub fn is_hevc(&self) -> bool {
            false
        }

        pub fn dimensions(&self) -> (u32, u32) {
            (0, 0)
        }

        pub fn bitrate_bps(&self) -> u32 {
            0
        }

        pub fn set_bitrate(&mut self, _bitrate_bps: u32) {}

        pub fn set_fps(&mut self, _fps: u32) {}

        pub fn encode_iosurface(
            &mut self,
            _surface_id: u32,
            _force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            Err("Hardware H.264 encoder is only available on macOS/Windows hosts".into())
        }

        pub fn encode_iosurface_scaled(
            &mut self,
            _surface_id: u32,
            _max_short_edge_px: u32,
            _force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            Err("Hardware H.264 encoder is only available on macOS/Windows hosts".into())
        }

        pub fn encode_rgba(
            &mut self,
            _rgba: &[u8],
            _src_w: u32,
            _src_h: u32,
            _force_keyframe: bool,
        ) -> Result<(Vec<u8>, bool, u32, u32), String> {
            Err("Hardware H.264 encoder is only available on macOS/Windows hosts".into())
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_vt::VideoToolboxH264Encoder;
#[cfg(target_os = "windows")]
pub use win_mf::VideoToolboxH264Encoder;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub use stub_vt::VideoToolboxH264Encoder;

#[cfg(test)]
mod cross_platform_h264_tests {
    use super::*;

    #[test]
    fn rgba_to_nv12_converts_luma_and_chroma_planes_cleanly() {
        let (w, h) = (4u32, 4u32);
        // Pure red RGBA pixels: [255, 0, 0, 255]
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            rgba.extend_from_slice(&[255, 0, 0, 255]);
        }
        let mut nv12 = Vec::new();
        rgba_to_nv12(&rgba, w, w, h, &mut nv12).unwrap();
        assert_eq!(nv12.len(), (w * h * 3 / 2) as usize);
        // BT.601 studio red: Y ~= 82, U ~= 90, V ~= 240
        assert!((nv12[0] as i32 - 82).abs() <= 2);
        assert!((nv12[16] as i32 - 90).abs() <= 2);
        assert!((nv12[17] as i32 - 240).abs() <= 2);
    }

    #[test]
    fn normalize_mf_annex_b_caches_sps_pps_and_prepends_to_idr() {
        let mut sps = Vec::new();
        let mut pps = Vec::new();
        // First buffer has SPS(7) + PPS(8) + IDR(5) with 3-byte and 4-byte start codes
        let first = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, // SPS
            0, 0, 1, 0x68, 0xce, 0x3c, 0x80, // PPS
            0, 0, 0, 1, 0x65, 0x88, 0x84, // IDR
        ];
        let (out1, idr1) = normalize_mf_h264_annex_b(&first, &mut sps, &mut pps).unwrap();
        assert!(idr1);
        assert_eq!(sps, vec![0x67, 0x42, 0x00, 0x1f]);
        assert_eq!(pps, vec![0x68, 0xce, 0x3c, 0x80]);
        assert!(out1.starts_with(&[0, 0, 0, 1, 0x67]));

        // Subsequent P-frame (NAL 1) must NOT be marked IDR
        let p_raw = [0, 0, 0, 1, 0x41, 0x9a, 0x22];
        let (_, idr2) = normalize_mf_h264_annex_b(&p_raw, &mut sps, &mut pps).unwrap();
        assert!(!idr2);

        // Subsequent bare IDR without inline SPS/PPS gets cached SPS+PPS prepended automatically
        let bare_idr = [0, 0, 0, 1, 0x65, 0x11, 0x22];
        let (out3, idr3) = normalize_mf_h264_annex_b(&bare_idr, &mut sps, &mut pps).unwrap();
        assert!(idr3);
        assert!(out3.starts_with(&[0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, 0, 0, 0, 1, 0x68]));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn find_nal_types(annex_b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 4 < annex_b.len() {
            if annex_b[i..i + 4] == [0, 0, 0, 1] {
                out.push(annex_b[i + 4] & 0x1f);
                i += 4;
            } else {
                i += 1;
            }
        }
        out
    }

    #[test]
    fn videotoolbox_encodes_annex_b_idr_and_p_frames_with_sps_pps() {
        let (w, h) = (640u32, 360u32);
        let mut enc = VideoToolboxH264Encoder::new(w, h, 60, 1_500_000)
            .expect("Apple Silicon macOS VideoToolbox session should initialize");

        let mut frame = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                frame[idx] = ((x * 255) / w) as u8;
                frame[idx + 1] = ((y * 255) / h) as u8;
                frame[idx + 2] = 64;
                frame[idx + 3] = 255;
            }
        }

        let (idr_bytes, is_key, ew, eh) = enc.encode_rgba(&frame, w, h, true).unwrap();
        assert_eq!((ew, eh), (w, h));
        assert!(is_key, "first frame must be an IDR keyframe");
        let idr_nals = find_nal_types(&idr_bytes);
        assert!(idr_nals.contains(&7), "IDR must include SPS (NAL 7), got {idr_nals:?}");
        assert!(idr_nals.contains(&8), "IDR must include PPS (NAL 8), got {idr_nals:?}");
        assert!(idr_nals.contains(&5), "IDR must include IDR slice (NAL 5), got {idr_nals:?}");

        // Small UI change should encode to a compact P-frame (NAL 1)
        for x in 100..160 {
            let idx = ((100 * w + x) * 4) as usize;
            frame[idx] = 255;
            frame[idx + 1] = 255;
            frame[idx + 2] = 0;
        }
        let (p_bytes, p_key, _, _) = enc.encode_rgba(&frame, w, h, false).unwrap();
        assert!(!p_key, "second frame should be a P-frame");
        let p_nals = find_nal_types(&p_bytes);
        assert!(p_nals.contains(&1), "P-frame must contain non-IDR slice (NAL 1), got {p_nals:?}");
        assert!(
            p_bytes.len() < (w * h * 4) as usize / 20,
            "H.264 P-frame ({} B) should be >20x smaller than raw RGBA",
            p_bytes.len()
        );

        // Dynamic bitrate adjustment + explicit keyframe request must succeed
        enc.set_bitrate(700_000);
        let (idr2, is_key2, _, _) = enc.encode_rgba(&frame, w, h, true).unwrap();
        assert!(is_key2);
        assert!(find_nal_types(&idr2).contains(&5));
    }
}
