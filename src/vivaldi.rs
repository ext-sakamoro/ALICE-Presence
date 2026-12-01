//! Vivaldi network coordinates
//!
//! 2D coordinates with height term for network distance estimation.
//! Distance model: sqrt((x1-x2)^2 + (y1-y2)^2) + h1 + h2
//!
//! The square root of the sum is `alice_det_math::hypot64`, so a distance (which
//! enters the signed payload of a proof) has the same bits on every target.
//!
//! Author: Moroya Sakamoto

use alice_det_math::hypot64;

use crate::hash64;

/// Vivaldi network coordinate (2D + height for error estimation).
///
/// Distance model: sqrt((x1-x2)^2 + (y1-y2)^2) + h1 + h2
/// The height term is always >= 0 and represents estimation error.
#[derive(Debug, Clone, Copy)]
pub struct VivaldiCoord {
    pub x: f64,
    pub y: f64,
    /// Error term (always >= 0).
    pub height: f64,
}

impl VivaldiCoord {
    /// Create a coordinate with height = 0.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y, height: 0.0 }
    }

    /// Create a coordinate with an explicit height (error) term.
    #[must_use]
    pub fn with_height(x: f64, y: f64, height: f64) -> Self {
        Self {
            x,
            y,
            height: if height < 0.0 { 0.0 } else { height },
        }
    }

    /// Vivaldi distance: sqrt((x1-x2)^2 + (y1-y2)^2) + h1 + h2
    #[must_use]
    pub fn distance(&self, other: &Self) -> f64 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        hypot64(dx, dy) + self.height + other.height
    }

    /// 64-bit identifier of the coordinate (BLAKE3 prefix).
    ///
    /// This hides the raw value from a casual reader only: coordinates have
    /// little entropy, so a brute-force preimage search over plausible
    /// coordinates is feasible. Do not treat it as a privacy guarantee.
    #[must_use]
    pub fn hash(&self) -> u64 {
        let mut buf = [0u8; 24];
        buf[..8].copy_from_slice(&self.x.to_le_bytes());
        buf[8..16].copy_from_slice(&self.y.to_le_bytes());
        buf[16..24].copy_from_slice(&self.height.to_le_bytes());
        hash64(&buf)
    }

    /// Update coordinate toward measured RTT using Vivaldi spring model.
    ///
    /// `rtt` is the measured round-trip time (distance), `cc` is the
    /// adaptive timestep (typically 0.01..0.25).
    pub fn update(&mut self, other: &Self, rtt: f64, cc: f64) {
        let predicted = self.distance(other);
        let error = rtt - predicted;
        if predicted < 1e-15 {
            // Avoid division by zero; nudge randomly via hash
            self.x += cc * error * 0.5;
            self.y += cc * error * 0.5;
        } else {
            let dx = self.x - other.x;
            let dy = self.y - other.y;
            let euclidean = hypot64(dx, dy);
            if euclidean < 1e-15 {
                self.x += cc * error * 0.5;
                self.y += cc * error * 0.5;
            } else {
                let scale = cc * error / euclidean;
                self.x += scale * dx;
                self.y += scale * dy;
            }
        }
        // Update height: move toward zero but absorb residual error
        self.height += cc * (error - self.height);
        if self.height < 0.0 {
            self.height = 0.0;
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_has_the_golden_bits() {
        use std::f64::consts::FRAC_1_SQRT_2;

        // oracle: sqrt(x^2 + y^2) in exact rational arithmetic (integer square root
        // with 400 fractional bits), rounded to the nearest f64. On the first six the
        // C library of one platform gives the neighbouring f64, so a return to
        // `f64::hypot` is red there
        let golden: [(f64, f64, u64); 14] = [
            (98.693, -86.482, 0x4060_6721_d7ef_4884),
            (85.76, -54.084, 0x4059_58ef_aa12_908e),
            (84.248, 22.647, 0x4055_cf48_dd3f_c2d6),
            (76.462, 8.723, 0x4053_3d4f_46df_b3b4),
            (-90.879, -37.152, 0x4058_8b81_0f6f_356f),
            (-61.033, -79.437, 0x4059_0b46_4a10_7906),
            (1.0, 2.0, 0x4001_e377_9b97_f4a8),
            (0.1, 0.3, 0x3fd4_3d13_6248_490f),
            (123.456, -789.012, 0x4088_f4e5_9fc8_ba50),
            (0.001, 7.25, 0x401d_0000_04a0_d18d),
            (3.0, 4.0, 0x4014_0000_0000_0000),
            (-5.5, 1_000_000.0, 0x412e_8480_0001_fb83),
            (FRAC_1_SQRT_2, FRAC_1_SQRT_2, 0x3ff0_0000_0000_0000),
            (2.5e-8, 9.9, 0x4023_cccc_cccc_cccd),
        ];
        let origin = VivaldiCoord::new(0.0, 0.0);
        for (x, y, bits) in golden {
            let d = VivaldiCoord::new(x, y).distance(&origin);
            assert_eq!(d.to_bits(), bits, "({x}, {y}): {d}");
        }
    }

    #[test]
    fn same_point_zero_height() {
        let a = VivaldiCoord::new(3.0, 4.0);
        let b = VivaldiCoord::new(3.0, 4.0);
        assert!((a.distance(&b) - 0.0).abs() < 1e-12);
    }

    #[test]
    fn same_point_with_heights() {
        let a = VivaldiCoord::with_height(0.0, 0.0, 1.5);
        let b = VivaldiCoord::with_height(0.0, 0.0, 2.5);
        assert!((a.distance(&b) - 4.0).abs() < 1e-12);
    }

    #[test]
    fn known_distance() {
        let a = VivaldiCoord::new(0.0, 0.0);
        let b = VivaldiCoord::new(3.0, 4.0);
        assert!((a.distance(&b) - 5.0).abs() < 1e-12);
    }

    #[test]
    fn distance_with_height() {
        let a = VivaldiCoord::with_height(0.0, 0.0, 1.0);
        let b = VivaldiCoord::with_height(3.0, 4.0, 2.0);
        assert!((a.distance(&b) - 8.0).abs() < 1e-12);
    }

    #[test]
    fn distance_symmetry() {
        let a = VivaldiCoord::with_height(1.0, 2.0, 0.5);
        let b = VivaldiCoord::with_height(4.0, 6.0, 1.0);
        assert!((a.distance(&b) - b.distance(&a)).abs() < 1e-12);
    }

    #[test]
    fn hash_determinism() {
        let c = VivaldiCoord::with_height(1.23, 4.56, 0.78);
        assert_eq!(c.hash(), c.hash());
    }

    #[test]
    fn hash_differs_for_different_coords() {
        let a = VivaldiCoord::new(1.0, 2.0);
        let b = VivaldiCoord::new(2.0, 1.0);
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn negative_height_clamped() {
        let c = VivaldiCoord::with_height(0.0, 0.0, -5.0);
        assert_eq!(c.height, 0.0);
    }

    #[test]
    fn zero_coord() {
        let a = VivaldiCoord::new(0.0, 0.0);
        let b = VivaldiCoord::new(0.0, 0.0);
        assert!((a.distance(&b)).abs() < 1e-12);
    }

    #[test]
    fn update_moves_toward_rtt() {
        let mut a = VivaldiCoord::new(0.0, 0.0);
        let b = VivaldiCoord::new(10.0, 0.0);
        // True distance = 10.0, RTT measured = 20.0 → a should move away from b
        let dist_before = a.distance(&b);
        a.update(&b, 20.0, 0.1);
        let dist_after = a.distance(&b);
        // After update, predicted distance should be closer to 20.0
        assert!((dist_after - 20.0).abs() < (dist_before - 20.0).abs());
    }

    #[test]
    fn update_converges() {
        let mut a = VivaldiCoord::new(0.0, 0.0);
        let b = VivaldiCoord::new(5.0, 0.0);
        let target_rtt = 8.0;
        for _ in 0..200 {
            a.update(&b, target_rtt, 0.05);
        }
        let final_dist = a.distance(&b);
        assert!((final_dist - target_rtt).abs() < 1.0);
    }

    #[test]
    fn update_same_point() {
        let mut a = VivaldiCoord::new(0.0, 0.0);
        let b = VivaldiCoord::new(0.0, 0.0);
        // Should not panic even when both at origin
        a.update(&b, 5.0, 0.1);
        assert!(a.x.is_finite());
        assert!(a.y.is_finite());
    }

    #[test]
    fn with_height_zero_same_as_new() {
        // with_height(..., 0.0) should produce identical distance behaviour to new()
        let a = VivaldiCoord::with_height(3.0, 7.0, 0.0);
        let b = VivaldiCoord::new(3.0, 7.0);
        assert!((a.distance(&b)).abs() < 1e-12);
        assert_eq!(a.height, b.height);
    }

    #[test]
    fn distance_large_values() {
        // Euclidean distance at scale ~1e6 should remain accurate
        let a = VivaldiCoord::new(1_000_000.0, 0.0);
        let b = VivaldiCoord::new(0.0, 0.0);
        assert!((a.distance(&b) - 1_000_000.0).abs() < 1e-6);
    }

    #[test]
    fn update_height_stays_nonneg_after_negative_error() {
        // When RTT << predicted distance, the error is large and negative.
        // The height must never underflow below 0.
        let mut a = VivaldiCoord::with_height(0.0, 0.0, 10.0);
        let b = VivaldiCoord::new(100.0, 0.0);
        for _ in 0..50 {
            a.update(&b, 5.0, 0.3);
        }
        assert!(
            a.height >= 0.0,
            "height must never go below 0, got {}",
            a.height
        );
        assert!(a.x.is_finite());
        assert!(a.y.is_finite());
    }
}
