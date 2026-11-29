//! L5 消费级工具：虚拟定位（`docs/03-DELIVERY-ROADMAP.md` G5-1）。
//!
//! Architectural boundary (`docs/02-RUNTIME-AND-PERFORMANCE.md`, 禁令 3): this module is **pure
//! policy + wire formatting**. It never spawns a process and never touches `adb shell input`; the
//! actual injection goes through the Emulator console (`adb -s <serial> emu geo fix ...`), which is
//! implemented once in `kuku-qemu::location`. Touch input remains 100% QMP.
//!
//! ## Wire order (a classic source of silently-wrong coordinates)
//!
//! The Emulator console takes **longitude first**: `geo fix <longitude> <latitude> [altitude]`.
//! [`GeoPoint`] stores latitude/longitude in an unsurprising order and [`GeoPoint::geo_fix_args`]
//! is the only place that swaps them. Tests pin the order so it cannot drift.

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};

/// Lowest accepted latitude, in degrees.
pub const MIN_LATITUDE: f64 = -90.0;
/// Highest accepted latitude, in degrees.
pub const MAX_LATITUDE: f64 = 90.0;
/// Lowest accepted longitude, in degrees.
pub const MIN_LONGITUDE: f64 = -180.0;
/// Highest accepted longitude, in degrees.
pub const MAX_LONGITUDE: f64 = 180.0;
/// Lowest accepted altitude, in metres (below the Dead Sea shore with headroom).
pub const MIN_ALTITUDE_M: f64 = -1000.0;
/// Highest accepted altitude, in metres.
pub const MAX_ALTITUDE_M: f64 = 10000.0;

/// A WGS-84 position as delivered to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoPoint {
    /// Latitude in degrees, `-90.0..=90.0` (positive = north).
    pub latitude: f64,
    /// Longitude in degrees, `-180.0..=180.0` (positive = east).
    pub longitude: f64,
    /// Optional altitude in metres; `None` lets the guest keep its current value.
    pub altitude_m: Option<f64>,
}

impl GeoPoint {
    /// Builds a point without altitude.
    pub fn new(latitude: f64, longitude: f64) -> Self {
        Self {
            latitude,
            longitude,
            altitude_m: None,
        }
    }

    /// Builds a point with an altitude.
    pub fn with_altitude(latitude: f64, longitude: f64, altitude_m: f64) -> Self {
        Self {
            latitude,
            longitude,
            altitude_m: Some(altitude_m),
        }
    }

    /// Rejects non-finite and out-of-range coordinates before they reach the guest.
    ///
    /// `NaN` is rejected explicitly: every comparison against `NaN` is false, so a naive
    /// `!(min..=max).contains(&v)` guard would let it through.
    pub fn validate(&self) -> Result<()> {
        if !self.latitude.is_finite() || !(MIN_LATITUDE..=MAX_LATITUDE).contains(&self.latitude) {
            return Err(KukuError::Location(format!(
                "latitude must be a finite value within {MIN_LATITUDE}..={MAX_LATITUDE}, got {}",
                self.latitude
            )));
        }
        if !self.longitude.is_finite() || !(MIN_LONGITUDE..=MAX_LONGITUDE).contains(&self.longitude)
        {
            return Err(KukuError::Location(format!(
                "longitude must be a finite value within {MIN_LONGITUDE}..={MAX_LONGITUDE}, got {}",
                self.longitude
            )));
        }
        if let Some(altitude) = self.altitude_m {
            if !altitude.is_finite() || !(MIN_ALTITUDE_M..=MAX_ALTITUDE_M).contains(&altitude) {
                return Err(KukuError::Location(format!(
                    "altitude must be a finite value within {MIN_ALTITUDE_M}..={MAX_ALTITUDE_M} metres, got {altitude}"
                )));
            }
        }
        Ok(())
    }

    /// Formats the arguments **after** `emu` for the Emulator console, in console order
    /// (`geo fix <longitude> <latitude> [altitude]`).
    pub fn geo_fix_args(&self) -> Result<Vec<String>> {
        self.validate()?;
        let mut args = vec![
            "geo".to_owned(),
            "fix".to_owned(),
            format_coordinate(self.longitude),
            format_coordinate(self.latitude),
        ];
        if let Some(altitude) = self.altitude_m {
            args.push(format_coordinate(altitude));
        }
        Ok(args)
    }
}

/// Formats a coordinate with 6 decimals (≈0.1 m at the equator) and no exponent notation.
///
/// `{}` on an `f64` can emit `1e-7`, which the console parser rejects. `{:.6}` never does.
fn format_coordinate(value: f64) -> String {
    let mut text = format!("{value:.6}");
    // Normalise `-0.000000` to `0.000000` so equality assertions and guest logs stay readable.
    if text.starts_with("-0.000000") {
        text = text.trim_start_matches('-').to_owned();
    }
    text
}

/// Persisted per-instance virtual location state.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LocationSource {
    /// No injection: the guest keeps its real (or last) position.
    #[default]
    Off,
    /// Re-apply this fixed point on every instance start.
    Fixed {
        /// The position delivered to the guest.
        point: GeoPoint,
    },
}

impl LocationSource {
    /// The point to inject, or `None` when disabled.
    pub fn point(&self) -> Option<GeoPoint> {
        match self {
            Self::Off => None,
            Self::Fixed { point } => Some(*point),
        }
    }

    /// Validates the stored point (a no-op for [`LocationSource::Off`]).
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Off => Ok(()),
            Self::Fixed { point } => point.validate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geo_fix_args_use_console_order_longitude_first() {
        // Beijing: 39.9042 N, 116.4074 E. Swapping these is the classic bug this test exists for.
        let point = GeoPoint::new(39.9042, 116.4074);
        let args = point.geo_fix_args().unwrap();
        assert_eq!(args, vec!["geo", "fix", "116.407400", "39.904200"]);
    }

    #[test]
    fn altitude_is_appended_only_when_present() {
        let with_alt = GeoPoint::with_altitude(1.5, -2.25, 30.0);
        assert_eq!(
            with_alt.geo_fix_args().unwrap(),
            vec!["geo", "fix", "-2.250000", "1.500000", "30.000000"]
        );
        let without_alt = GeoPoint::new(1.5, -2.25);
        assert_eq!(without_alt.geo_fix_args().unwrap().len(), 4);
    }

    #[test]
    fn coordinates_never_use_exponent_notation() {
        let point = GeoPoint::new(0.0000001, -0.0000001);
        let args = point.geo_fix_args().unwrap();
        assert!(!args[2].contains('e'), "longitude must be plain decimal");
        assert!(!args[3].contains('e'), "latitude must be plain decimal");
        // `-0.000000` is normalised so logs and assertions stay stable.
        assert_eq!(args[2], "0.000000");
        assert_eq!(args[3], "0.000000");
    }

    #[test]
    fn validate_rejects_nan_infinity_and_out_of_range() {
        assert!(GeoPoint::new(f64::NAN, 0.0).validate().is_err());
        assert!(GeoPoint::new(0.0, f64::NAN).validate().is_err());
        assert!(GeoPoint::new(f64::INFINITY, 0.0).validate().is_err());
        assert!(GeoPoint::new(90.0001, 0.0).validate().is_err());
        assert!(GeoPoint::new(-90.0001, 0.0).validate().is_err());
        assert!(GeoPoint::new(0.0, 180.0001).validate().is_err());
        assert!(GeoPoint::new(0.0, -180.0001).validate().is_err());
        assert!(GeoPoint::with_altitude(0.0, 0.0, 10_001.0).validate().is_err());
        assert!(GeoPoint::with_altitude(0.0, 0.0, f64::NAN).validate().is_err());
    }

    #[test]
    fn validate_accepts_the_boundaries() {
        assert!(GeoPoint::new(90.0, 180.0).validate().is_ok());
        assert!(GeoPoint::new(-90.0, -180.0).validate().is_ok());
        assert!(GeoPoint::with_altitude(0.0, 0.0, MAX_ALTITUDE_M).validate().is_ok());
        assert!(GeoPoint::with_altitude(0.0, 0.0, MIN_ALTITUDE_M).validate().is_ok());
    }

    #[test]
    fn location_source_roundtrips_through_serde_and_defaults_to_off() {
        assert_eq!(LocationSource::default(), LocationSource::Off);
        assert_eq!(LocationSource::Off.point(), None);

        let fixed = LocationSource::Fixed {
            point: GeoPoint::with_altitude(31.2304, 121.4737, 4.0),
        };
        let json = serde_json::to_string(&fixed).unwrap();
        assert!(json.contains("\"mode\":\"fixed\""), "got {json}");
        let back: LocationSource = serde_json::from_str(&json).unwrap();
        assert_eq!(back, fixed);
        assert_eq!(back.point().unwrap().longitude, 121.4737);
        assert!(back.validate().is_ok());
    }
}
