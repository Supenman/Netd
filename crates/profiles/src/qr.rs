use std::io::{self, ErrorKind};

use crate::share::encode_base64_std;

/// Minimal pure-Rust ISO/IEC 18004 QR code encoder & decoder (MIT, 0 external crates).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    /// Row-major `size * size` modules; `true` = dark module, `false` = light module.
    pub modules: Vec<bool>,
}

impl QrMatrix {
    #[inline]
    pub fn get(&self, row: usize, col: usize) -> bool {
        self.modules.get(row * self.size + col).copied().unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EccLevel {
    L = 0,
    M = 1,
    Q = 2,
    H = 3,
}

impl EccLevel {
    fn format_bits(self) -> u16 {
        match self {
            EccLevel::L => 0b01,
            EccLevel::M => 0b00,
            EccLevel::Q => 0b11,
            EccLevel::H => 0b10,
        }
    }

    fn from_format_bits(bits: u16) -> Self {
        match bits & 0b11 {
            0b01 => EccLevel::L,
            0b00 => EccLevel::M,
            0b11 => EccLevel::Q,
            _ => EccLevel::H,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EcGroupSpec {
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

impl EcGroupSpec {
    const fn total_data_codewords(self) -> usize {
        self.g1_blocks * self.g1_data + self.g2_blocks * self.g2_data
    }

    const fn total_codewords(self) -> usize {
        self.g1_blocks * (self.g1_data + self.ec_per_block)
            + self.g2_blocks * (self.g2_data + self.ec_per_block)
    }
}

// ISO/IEC 18004 Table 9: [L, M, Q, H] per version 1..=40.
const EC_TABLE: [[EcGroupSpec; 4]; 40] = [
    // V1 (26)
    [
        EcGroupSpec { ec_per_block: 7, g1_blocks: 1, g1_data: 19, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 10, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 13, g1_blocks: 1, g1_data: 13, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 17, g1_blocks: 1, g1_data: 9, g2_blocks: 0, g2_data: 0 },
    ],
    // V2 (44)
    [
        EcGroupSpec { ec_per_block: 10, g1_blocks: 1, g1_data: 34, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 16, g1_blocks: 1, g1_data: 28, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 1, g1_data: 22, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
    ],
    // V3 (70)
    [
        EcGroupSpec { ec_per_block: 15, g1_blocks: 1, g1_data: 55, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 1, g1_data: 44, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 17, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 2, g1_data: 13, g2_blocks: 0, g2_data: 0 },
    ],
    // V4 (100)
    [
        EcGroupSpec { ec_per_block: 20, g1_blocks: 1, g1_data: 80, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 32, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 2, g1_data: 24, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 16, g1_blocks: 4, g1_data: 9, g2_blocks: 0, g2_data: 0 },
    ],
    // V5 (134)
    [
        EcGroupSpec { ec_per_block: 26, g1_blocks: 1, g1_data: 108, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 43, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 15, g2_blocks: 2, g2_data: 16 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 2, g1_data: 11, g2_blocks: 2, g2_data: 12 },
    ],
    // V6 (172)
    [
        EcGroupSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 16, g1_blocks: 4, g1_data: 27, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 4, g1_data: 19, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 4, g1_data: 15, g2_blocks: 0, g2_data: 0 },
    ],
    // V7 (196)
    [
        EcGroupSpec { ec_per_block: 20, g1_blocks: 2, g1_data: 78, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 18, g1_blocks: 4, g1_data: 31, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 14, g2_blocks: 4, g2_data: 15 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 13, g2_blocks: 1, g2_data: 14 },
    ],
    // V8 (242)
    [
        EcGroupSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 97, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 2, g1_data: 38, g2_blocks: 2, g2_data: 39 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 4, g1_data: 18, g2_blocks: 2, g2_data: 19 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 14, g2_blocks: 2, g2_data: 15 },
    ],
    // V9 (292)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 2, g1_data: 116, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 3, g1_data: 36, g2_blocks: 2, g2_data: 37 },
        EcGroupSpec { ec_per_block: 20, g1_blocks: 4, g1_data: 16, g2_blocks: 4, g2_data: 17 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 4, g1_data: 12, g2_blocks: 4, g2_data: 13 },
    ],
    // V10 (346)
    [
        EcGroupSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 2, g2_data: 69 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 43, g2_blocks: 1, g2_data: 44 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 6, g1_data: 19, g2_blocks: 2, g2_data: 20 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 6, g1_data: 15, g2_blocks: 2, g2_data: 16 },
    ],
    // V11 (404)
    [
        EcGroupSpec { ec_per_block: 20, g1_blocks: 4, g1_data: 81, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 1, g1_data: 50, g2_blocks: 4, g2_data: 51 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 4, g1_data: 22, g2_blocks: 4, g2_data: 23 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 3, g1_data: 12, g2_blocks: 8, g2_data: 13 },
    ],
    // V12 (466)
    [
        EcGroupSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 92, g2_blocks: 2, g2_data: 93 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 6, g1_data: 36, g2_blocks: 2, g2_data: 37 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 20, g2_blocks: 6, g2_data: 21 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 7, g1_data: 14, g2_blocks: 4, g2_data: 15 },
    ],
    // V13 (532)
    [
        EcGroupSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 107, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 8, g1_data: 37, g2_blocks: 1, g2_data: 38 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 8, g1_data: 20, g2_blocks: 4, g2_data: 21 },
        EcGroupSpec { ec_per_block: 22, g1_blocks: 12, g1_data: 11, g2_blocks: 4, g2_data: 12 },
    ],
    // V14 (581)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 3, g1_data: 115, g2_blocks: 1, g2_data: 116 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 4, g1_data: 40, g2_blocks: 5, g2_data: 41 },
        EcGroupSpec { ec_per_block: 20, g1_blocks: 11, g1_data: 16, g2_blocks: 5, g2_data: 17 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 11, g1_data: 12, g2_blocks: 5, g2_data: 13 },
    ],
    // V15 (655)
    [
        EcGroupSpec { ec_per_block: 22, g1_blocks: 5, g1_data: 87, g2_blocks: 1, g2_data: 88 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 5, g1_data: 41, g2_blocks: 5, g2_data: 42 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 5, g1_data: 24, g2_blocks: 7, g2_data: 25 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 11, g1_data: 12, g2_blocks: 7, g2_data: 13 },
    ],
    // V16 (733)
    [
        EcGroupSpec { ec_per_block: 24, g1_blocks: 5, g1_data: 98, g2_blocks: 1, g2_data: 99 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 7, g1_data: 45, g2_blocks: 3, g2_data: 46 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 15, g1_data: 19, g2_blocks: 2, g2_data: 20 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 3, g1_data: 15, g2_blocks: 13, g2_data: 16 },
    ],
    // V17 (815)
    [
        EcGroupSpec { ec_per_block: 28, g1_blocks: 1, g1_data: 107, g2_blocks: 5, g2_data: 108 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 10, g1_data: 46, g2_blocks: 1, g2_data: 47 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 1, g1_data: 22, g2_blocks: 15, g2_data: 23 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 2, g1_data: 14, g2_blocks: 17, g2_data: 15 },
    ],
    // V18 (901)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 5, g1_data: 120, g2_blocks: 1, g2_data: 121 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 9, g1_data: 43, g2_blocks: 4, g2_data: 44 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 17, g1_data: 22, g2_blocks: 1, g2_data: 23 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 2, g1_data: 14, g2_blocks: 19, g2_data: 15 },
    ],
    // V19 (991)
    [
        EcGroupSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 113, g2_blocks: 4, g2_data: 114 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 3, g1_data: 44, g2_blocks: 11, g2_data: 45 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 17, g1_data: 21, g2_blocks: 4, g2_data: 22 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 9, g1_data: 13, g2_blocks: 16, g2_data: 14 },
    ],
    // V20 (1085)
    [
        EcGroupSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 107, g2_blocks: 5, g2_data: 108 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 3, g1_data: 41, g2_blocks: 13, g2_data: 42 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 15, g1_data: 24, g2_blocks: 5, g2_data: 25 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 15, g1_data: 15, g2_blocks: 10, g2_data: 16 },
    ],
    // V21 (1156)
    [
        EcGroupSpec { ec_per_block: 28, g1_blocks: 4, g1_data: 116, g2_blocks: 4, g2_data: 117 },
        EcGroupSpec { ec_per_block: 26, g1_blocks: 17, g1_data: 42, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 17, g1_data: 22, g2_blocks: 6, g2_data: 23 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 19, g1_data: 16, g2_blocks: 6, g2_data: 17 },
    ],
    // V22 (1258)
    [
        EcGroupSpec { ec_per_block: 28, g1_blocks: 2, g1_data: 111, g2_blocks: 7, g2_data: 112 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 17, g1_data: 46, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 7, g1_data: 24, g2_blocks: 16, g2_data: 25 },
        EcGroupSpec { ec_per_block: 24, g1_blocks: 34, g1_data: 13, g2_blocks: 0, g2_data: 0 },
    ],
    // V23 (1364)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 4, g1_data: 121, g2_blocks: 5, g2_data: 122 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 4, g1_data: 47, g2_blocks: 14, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 11, g1_data: 24, g2_blocks: 14, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 16, g1_data: 15, g2_blocks: 14, g2_data: 16 },
    ],
    // V24 (1474)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 6, g1_data: 117, g2_blocks: 4, g2_data: 118 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 6, g1_data: 45, g2_blocks: 14, g2_data: 46 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 11, g1_data: 24, g2_blocks: 16, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 30, g1_data: 16, g2_blocks: 2, g2_data: 17 },
    ],
    // V25 (1588)
    [
        EcGroupSpec { ec_per_block: 26, g1_blocks: 8, g1_data: 106, g2_blocks: 4, g2_data: 107 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 8, g1_data: 47, g2_blocks: 13, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 7, g1_data: 24, g2_blocks: 22, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 22, g1_data: 15, g2_blocks: 13, g2_data: 16 },
    ],
    // V26 (1706)
    [
        EcGroupSpec { ec_per_block: 28, g1_blocks: 10, g1_data: 114, g2_blocks: 2, g2_data: 115 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 19, g1_data: 46, g2_blocks: 4, g2_data: 47 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 28, g1_data: 22, g2_blocks: 6, g2_data: 23 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 33, g1_data: 16, g2_blocks: 4, g2_data: 17 },
    ],
    // V27 (1828)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 8, g1_data: 122, g2_blocks: 4, g2_data: 123 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 22, g1_data: 45, g2_blocks: 3, g2_data: 46 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 8, g1_data: 23, g2_blocks: 26, g2_data: 24 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 12, g1_data: 15, g2_blocks: 28, g2_data: 16 },
    ],
    // V28 (1921)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 3, g1_data: 117, g2_blocks: 10, g2_data: 118 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 45, g2_blocks: 23, g2_data: 46 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 4, g1_data: 24, g2_blocks: 31, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 11, g1_data: 15, g2_blocks: 31, g2_data: 16 },
    ],
    // V29 (2051)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 7, g1_data: 116, g2_blocks: 7, g2_data: 117 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 21, g1_data: 45, g2_blocks: 7, g2_data: 46 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 1, g1_data: 23, g2_blocks: 37, g2_data: 24 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 19, g1_data: 15, g2_blocks: 26, g2_data: 16 },
    ],
    // V30 (2185)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 5, g1_data: 115, g2_blocks: 10, g2_data: 116 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 19, g1_data: 47, g2_blocks: 10, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 15, g1_data: 24, g2_blocks: 25, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 23, g1_data: 15, g2_blocks: 25, g2_data: 16 },
    ],
    // V31 (2323)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 13, g1_data: 115, g2_blocks: 3, g2_data: 116 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 2, g1_data: 46, g2_blocks: 29, g2_data: 47 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 42, g1_data: 24, g2_blocks: 1, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 23, g1_data: 15, g2_blocks: 28, g2_data: 16 },
    ],
    // V32 (2465)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 17, g1_data: 115, g2_blocks: 0, g2_data: 0 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 10, g1_data: 46, g2_blocks: 23, g2_data: 47 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 10, g1_data: 24, g2_blocks: 35, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 19, g1_data: 15, g2_blocks: 35, g2_data: 16 },
    ],
    // V33 (2611)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 17, g1_data: 115, g2_blocks: 1, g2_data: 116 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 14, g1_data: 46, g2_blocks: 21, g2_data: 47 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 29, g1_data: 24, g2_blocks: 19, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 11, g1_data: 15, g2_blocks: 46, g2_data: 16 },
    ],
    // V34 (2761)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 13, g1_data: 115, g2_blocks: 6, g2_data: 116 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 14, g1_data: 46, g2_blocks: 23, g2_data: 47 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 44, g1_data: 24, g2_blocks: 7, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 59, g1_data: 16, g2_blocks: 1, g2_data: 17 },
    ],
    // V35 (2876)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 12, g1_data: 121, g2_blocks: 7, g2_data: 122 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 12, g1_data: 47, g2_blocks: 26, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 39, g1_data: 24, g2_blocks: 14, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 22, g1_data: 15, g2_blocks: 41, g2_data: 16 },
    ],
    // V36 (3034)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 6, g1_data: 121, g2_blocks: 14, g2_data: 122 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 6, g1_data: 47, g2_blocks: 34, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 46, g1_data: 24, g2_blocks: 10, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 2, g1_data: 15, g2_blocks: 64, g2_data: 16 },
    ],
    // V37 (3196)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 17, g1_data: 122, g2_blocks: 4, g2_data: 123 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 29, g1_data: 46, g2_blocks: 14, g2_data: 47 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 49, g1_data: 24, g2_blocks: 10, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 24, g1_data: 15, g2_blocks: 46, g2_data: 16 },
    ],
    // V38 (3362)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 4, g1_data: 122, g2_blocks: 18, g2_data: 123 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 13, g1_data: 46, g2_blocks: 32, g2_data: 47 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 48, g1_data: 24, g2_blocks: 14, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 42, g1_data: 15, g2_blocks: 32, g2_data: 16 },
    ],
    // V39 (3532)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 20, g1_data: 117, g2_blocks: 4, g2_data: 118 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 40, g1_data: 47, g2_blocks: 7, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 43, g1_data: 24, g2_blocks: 22, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 10, g1_data: 15, g2_blocks: 67, g2_data: 16 },
    ],
    // V40 (3706)
    [
        EcGroupSpec { ec_per_block: 30, g1_blocks: 19, g1_data: 118, g2_blocks: 6, g2_data: 119 },
        EcGroupSpec { ec_per_block: 28, g1_blocks: 18, g1_data: 47, g2_blocks: 31, g2_data: 48 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 34, g1_data: 24, g2_blocks: 34, g2_data: 25 },
        EcGroupSpec { ec_per_block: 30, g1_blocks: 20, g1_data: 15, g2_blocks: 61, g2_data: 16 },
    ],
];

const ALIGN_POS: [&[usize]; 40] = [
    &[],
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
    &[6, 28, 50],
    &[6, 30, 54],
    &[6, 32, 58],
    &[6, 34, 62],
    &[6, 26, 46, 66],
    &[6, 26, 48, 70],
    &[6, 26, 50, 74],
    &[6, 30, 54, 78],
    &[6, 30, 56, 82],
    &[6, 30, 58, 86],
    &[6, 34, 62, 90],
    &[6, 28, 50, 72, 94],
    &[6, 26, 50, 74, 98],
    &[6, 30, 54, 78, 102],
    &[6, 28, 54, 80, 106],
    &[6, 32, 58, 84, 110],
    &[6, 30, 58, 86, 114],
    &[6, 34, 62, 90, 118],
    &[6, 26, 50, 74, 98, 122],
    &[6, 30, 54, 78, 102, 126],
    &[6, 26, 52, 78, 104, 130],
    &[6, 30, 56, 82, 108, 134],
    &[6, 34, 60, 86, 112, 138],
    &[6, 30, 58, 86, 114, 142],
    &[6, 34, 62, 90, 118, 146],
    &[6, 30, 54, 78, 102, 126, 150],
    &[6, 24, 50, 76, 102, 128, 154],
    &[6, 28, 54, 80, 106, 132, 158],
    &[6, 32, 58, 84, 110, 136, 162],
    &[6, 26, 54, 82, 110, 138, 166],
    &[6, 30, 58, 86, 114, 142, 170],
];

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

const GF: GfTables = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x = 1u16;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x >= 256 {
            x ^= 0x11d;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    GfTables { exp, log }
};

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.exp[usize::from(GF.log[usize::from(a)]) + usize::from(GF.log[usize::from(b)])]
    }
}

#[inline]
fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 {
        0
    } else {
        let la = usize::from(GF.log[usize::from(a)]);
        let lb = usize::from(GF.log[usize::from(b)]);
        GF.exp[(la + 255 - lb) % 255]
    }
}

fn rs_generator_poly(ec_len: usize) -> Vec<u8> {
    let mut g = vec![1u8];
    for i in 0..ec_len {
        let root = GF.exp[i];
        let mut next = vec![0u8; g.len() + 1];
        for (idx, &coef) in g.iter().enumerate() {
            next[idx] ^= coef;
            next[idx + 1] ^= gf_mul(coef, root);
        }
        g = next;
    }
    g
}

fn rs_encode(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gen_poly = rs_generator_poly(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.copy_within(1.., 0);
        rem[ec_len - 1] = 0;
        for (j, r) in rem.iter_mut().enumerate() {
            *r ^= gf_mul(gen_poly[j + 1], factor);
        }
    }
    rem
}

fn rs_decode(codewords: &mut [u8], ec_len: usize) -> bool {
    let n = codewords.len();
    if ec_len == 0 || n <= ec_len || n > 255 {
        return false;
    }
    let mut syndromes = vec![0u8; ec_len];
    let mut has_err = false;
    for (j, syn) in syndromes.iter_mut().enumerate() {
        let alpha = GF.exp[j];
        let mut val = 0u8;
        for &c in codewords.iter() {
            val = gf_mul(val, alpha) ^ c;
        }
        if val != 0 {
            has_err = true;
        }
        *syn = val;
    }
    if !has_err {
        return true;
    }

    // Berlekamp-Massey
    let mut c_poly = vec![1u8];
    let mut b_poly = vec![1u8];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut b = 1u8;
    for step in 0..ec_len {
        let mut d = syndromes[step];
        for i in 1..=l {
            if i < c_poly.len() {
                d ^= gf_mul(c_poly[i], syndromes[step - i]);
            }
        }
        if d == 0 {
            m += 1;
        } else {
            let t_poly = c_poly.clone();
            let coef = gf_div(d, b);
            if c_poly.len() < b_poly.len() + m {
                c_poly.resize(b_poly.len() + m, 0);
            }
            for (i, &bv) in b_poly.iter().enumerate() {
                c_poly[i + m] ^= gf_mul(coef, bv);
            }
            if 2 * l <= step {
                l = step + 1 - l;
                b_poly = t_poly;
                b = d;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    while c_poly.len() > 1 && *c_poly.last().unwrap_or(&0) == 0 {
        c_poly.pop();
    }
    let err_count = c_poly.len().saturating_sub(1);
    if err_count == 0 || err_count != l || err_count * 2 > ec_len {
        return false;
    }

    // Chien search across positions 0..n
    let mut err_positions = Vec::with_capacity(err_count);
    for pos in 0..n {
        let inv_x = GF.exp[(255 - (pos % 255)) % 255];
        let mut eval = 0u8;
        let mut pow = 1u8;
        for &coef in &c_poly {
            eval ^= gf_mul(coef, pow);
            pow = gf_mul(pow, inv_x);
        }
        if eval == 0 {
            err_positions.push(pos);
        }
    }
    if err_positions.len() != err_count {
        return false;
    }

    // Omega(x) = (S(x) * C(x)) mod x^ec_len
    let mut omega = vec![0u8; ec_len];
    for (k, ok) in omega.iter_mut().enumerate() {
        let mut acc = 0u8;
        let limit = k.min(err_count);
        for i in 0..=limit {
            acc ^= gf_mul(c_poly[i], syndromes[k - i]);
        }
        *ok = acc;
    }

    // Forney magnitudes
    for pos in err_positions {
        let inv_x = GF.exp[(255 - (pos % 255)) % 255];
        let mut num = 0u8;
        let mut pow = 1u8;
        for &ov in &omega {
            num ^= gf_mul(ov, pow);
            pow = gf_mul(pow, inv_x);
        }
        let mut deriv = 0u8;
        let mut p2 = 1u8;
        let inv_x2 = gf_mul(inv_x, inv_x);
        for i in (1..c_poly.len()).step_by(2) {
            deriv ^= gf_mul(c_poly[i], p2);
            p2 = gf_mul(p2, inv_x2);
        }
        let denom = gf_mul(inv_x, deriv);
        if denom == 0 {
            return false;
        }
        let mag = gf_div(num, denom);
        let idx = n - 1 - pos;
        codewords[idx] ^= mag;
    }

    // Re-verify syndromes are zero after correction.
    for j in 0..ec_len {
        let alpha = GF.exp[j];
        let mut val = 0u8;
        for &c in codewords.iter() {
            val = gf_mul(val, alpha) ^ c;
        }
        if val != 0 {
            return false;
        }
    }
    true
}

fn draw_finder(modules: &mut [bool], fixed: &mut [bool], size: usize, top: isize, left: isize) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let r = top + dr;
            let c = left + dc;
            if r < 0 || c < 0 || r >= size as isize || c >= size as isize {
                continue;
            }
            let dark = if (0..=6).contains(&dr) && (0..=6).contains(&dc) {
                dr == 0 || dr == 6 || dc == 0 || dc == 6 || ((2..=4).contains(&dr) && (2..=4).contains(&dc))
            } else {
                false
            };
            let idx = (r as usize) * size + (c as usize);
            modules[idx] = dark;
            fixed[idx] = true;
        }
    }
}

fn build_function_mask(version: u8) -> (usize, Vec<bool>, Vec<bool>) {
    let size = usize::from(version) * 4 + 17;
    let mut modules = vec![false; size * size];
    let mut fixed = vec![false; size * size];

    draw_finder(&mut modules, &mut fixed, size, 0, 0);
    draw_finder(&mut modules, &mut fixed, size, 0, size as isize - 7);
    draw_finder(&mut modules, &mut fixed, size, size as isize - 7, 0);

    // Alignment patterns
    let coords = ALIGN_POS[usize::from(version - 1)];
    for &r in coords {
        for &c in coords {
            let overlaps_finder = (r <= 8 && c <= 8)
                || (r <= 8 && c + 8 >= size)
                || (r + 8 >= size && c <= 8);
            if overlaps_finder {
                continue;
            }
            for dr in -2isize..=2 {
                for dc in -2isize..=2 {
                    let rr = (r as isize + dr) as usize;
                    let cc = (c as isize + dc) as usize;
                    let dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
                    let idx = rr * size + cc;
                    modules[idx] = dark;
                    fixed[idx] = true;
                }
            }
        }
    }

    // Timing patterns
    for i in 8..size.saturating_sub(8) {
        let dark = i % 2 == 0;
        let idx_h = 6 * size + i;
        if !fixed[idx_h] {
            modules[idx_h] = dark;
            fixed[idx_h] = true;
        }
        let idx_v = i * size + 6;
        if !fixed[idx_v] {
            modules[idx_v] = dark;
            fixed[idx_v] = true;
        }
    }

    // Reserve format info + dark module
    for i in 0..=8 {
        if i != 6 {
            fixed[8 * size + i] = true;
            fixed[i * size + 8] = true;
        }
    }
    for i in 0..8 {
        fixed[8 * size + (size - 1 - i)] = true;
    }
    for i in 0..7 {
        fixed[(size - 1 - i) * size + 8] = true;
    }
    let dark_idx = (4 * usize::from(version) + 9) * size + 8;
    modules[dark_idx] = true;
    fixed[dark_idx] = true;

    // Reserve + write version info for V >= 7
    if version >= 7 {
        let bits = encode_version_bits(version);
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            modules[b * size + a] = dark;
            fixed[b * size + a] = true;
            modules[a * size + b] = dark;
            fixed[a * size + b] = true;
        }
    }

    (size, modules, fixed)
}

fn encode_format_bits(ecc: EccLevel, mask: u8) -> u16 {
    let data = (ecc.format_bits() << 3) | u16::from(mask & 0b111);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem >> (shift + 10)) & 1 != 0 {
            rem ^= 0b101_0011_0111 << shift;
        }
    }
    ((data << 10) | rem) ^ 0b101_0100_0001_0010
}

fn write_format_bits(modules: &mut [bool], size: usize, ecc: EccLevel, mask: u8) {
    let bits = encode_format_bits(ecc, mask);
    let tl_cols = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
    let tl_rows = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
    for i in 0..15 {
        let dark = ((bits >> (14 - i)) & 1) != 0;
        modules[tl_rows[i] * size + tl_cols[i]] = dark;
        if i < 7 {
            modules[(size - 1 - i) * size + 8] = dark;
        } else {
            modules[8 * size + (size - 15 + i)] = dark;
        }
    }
}

fn encode_version_bits(version: u8) -> u32 {
    let v = u32::from(version);
    let mut rem = v << 12;
    for shift in (0..=5).rev() {
        if (rem >> (shift + 12)) & 1 != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    (v << 12) | rem
}

#[inline]
fn mask_predicate(mask: u8, r: usize, c: usize) -> bool {
    match mask & 7 {
        0 => (r + c) % 2 == 0,
        1 => r % 2 == 0,
        2 => c % 3 == 0,
        3 => (r + c) % 3 == 0,
        4 => ((r / 2) + (c / 3)) % 2 == 0,
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
        _ => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
    }
}

fn zig_zag_positions(size: usize, fixed: &[bool]) -> Vec<(usize, usize)> {
    let mut order = Vec::with_capacity(size * size);
    let mut right = (size as isize) - 1;
    let mut upward = true;
    while right > 0 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            for dx in 0..=1isize {
                let c = (right - dx) as usize;
                if !fixed[r * size + c] {
                    order.push((r, c));
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
    order
}

fn evaluate_mask_penalty(modules: &[bool], size: usize) -> u32 {
    let mut penalty = 0u32;
    // Rule 1: horizontal and vertical runs >= 5
    for r in 0..size {
        let mut run = 0u32;
        let mut prev = false;
        for c in 0..size {
            let val = modules[r * size + c];
            if c == 0 || val != prev {
                if run >= 5 {
                    penalty += 3 + (run - 5);
                }
                prev = val;
                run = 1;
            } else {
                run += 1;
            }
        }
        if run >= 5 {
            penalty += 3 + (run - 5);
        }
    }
    for c in 0..size {
        let mut run = 0u32;
        let mut prev = false;
        for r in 0..size {
            let val = modules[r * size + c];
            if r == 0 || val != prev {
                if run >= 5 {
                    penalty += 3 + (run - 5);
                }
                prev = val;
                run = 1;
            } else {
                run += 1;
            }
        }
        if run >= 5 {
            penalty += 3 + (run - 5);
        }
    }
    // Rule 2: 2x2 same-color blocks
    for r in 0..size.saturating_sub(1) {
        for c in 0..size.saturating_sub(1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                penalty += 3;
            }
        }
    }
    // Rule 3: 1:1:3:1:1 with 4 light modules on either side
    const P1: [bool; 11] = [true, false, true, true, true, false, true, false, false, false, false];
    const P2: [bool; 11] = [false, false, false, false, true, false, true, true, true, false, true];
    for r in 0..size {
        for c in 0..=size.saturating_sub(11) {
            let h_match = (0..11).all(|k| modules[r * size + c + k] == P1[k])
                || (0..11).all(|k| modules[r * size + c + k] == P2[k]);
            if h_match {
                penalty += 40;
            }
        }
    }
    for c in 0..size {
        for r in 0..=size.saturating_sub(11) {
            let v_match = (0..11).all(|k| modules[(r + k) * size + c] == P1[k])
                || (0..11).all(|k| modules[(r + k) * size + c] == P2[k]);
            if v_match {
                penalty += 40;
            }
        }
    }
    // Rule 4: dark module balance around 50%
    let dark_count = modules.iter().filter(|&&b| b).count() as u32;
    let total = (size * size) as u32;
    let pct = (dark_count * 100) / total;
    let dev = (pct.abs_diff(50)) / 5;
    penalty += dev * 10;
    penalty
}

struct BitWriter {
    bytes: Vec<u8>,
    bit_buf: u8,
    bit_len: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_buf: 0,
            bit_len: 0,
        }
    }

    fn push_bits(&mut self, val: u32, count: u8) {
        for shift in (0..count).rev() {
            self.bit_buf = (self.bit_buf << 1) | (((val >> shift) & 1) as u8);
            self.bit_len += 1;
            if self.bit_len == 8 {
                self.bytes.push(self.bit_buf);
                self.bit_buf = 0;
                self.bit_len = 0;
            }
        }
    }

    fn finish_padded(mut self, target_data_codewords: usize) -> Vec<u8> {
        let cap_bits = target_data_codewords * 8;
        let used_bits = self.bytes.len() * 8 + usize::from(self.bit_len);
        let term = (cap_bits.saturating_sub(used_bits)).min(4) as u8;
        if term > 0 {
            self.push_bits(0, term);
        }
        if self.bit_len > 0 {
            self.push_bits(0, 8 - self.bit_len);
        }
        let pad_bytes = [0xECu8, 0x11u8];
        let mut idx = 0usize;
        while self.bytes.len() < target_data_codewords {
            self.bytes.push(pad_bytes[idx & 1]);
            idx += 1;
        }
        self.bytes
    }
}

fn select_version_and_ecc(byte_len: usize) -> io::Result<(u8, EccLevel, EcGroupSpec)> {
    for ecc in [EccLevel::M, EccLevel::L] {
        for v in 1u8..=40 {
            let spec = EC_TABLE[usize::from(v - 1)][ecc as usize];
            let cc_bits = if v <= 9 { 8usize } else { 16usize };
            let needed_bits = 4 + cc_bits + byte_len * 8;
            if needed_bits <= spec.total_data_codewords() * 8 {
                return Ok((v, ecc, spec));
            }
        }
    }
    Err(io::Error::new(
        ErrorKind::InvalidInput,
        "payload exceeds QR version 40 byte capacity (2953 bytes)",
    ))
}

fn interleave_blocks(data: &[u8], spec: EcGroupSpec) -> Vec<u8> {
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut data_blocks = Vec::with_capacity(total_blocks);
    let mut ec_blocks = Vec::with_capacity(total_blocks);
    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let blk = &data[offset..offset + spec.g1_data];
        ec_blocks.push(rs_encode(blk, spec.ec_per_block));
        data_blocks.push(blk);
        offset += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        let blk = &data[offset..offset + spec.g2_data];
        ec_blocks.push(rs_encode(blk, spec.ec_per_block));
        data_blocks.push(blk);
        offset += spec.g2_data;
    }

    let max_data = spec.g1_data.max(spec.g2_data);
    let mut out = Vec::with_capacity(spec.total_codewords());
    for i in 0..max_data {
        for blk in &data_blocks {
            if let Some(&b) = blk.get(i) {
                out.push(b);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for blk in &ec_blocks {
            if let Some(&b) = blk.get(i) {
                out.push(b);
            }
        }
    }
    out
}

/// Encodes a UTF-8 string payload into a dark/light [`QrMatrix`] (ISO/IEC 18004 Byte mode).
pub fn encode_qr_matrix(payload: &str) -> io::Result<QrMatrix> {
    let bytes = payload.as_bytes();
    if bytes.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "QR payload cannot be empty",
        ));
    }
    let (version, ecc, spec) = select_version_and_ecc(bytes.len())?;

    let mut bw = BitWriter::new();
    bw.push_bits(0b0100, 4); // Byte mode
    let cc_bits = if version <= 9 { 8 } else { 16 };
    bw.push_bits(bytes.len() as u32, cc_bits);
    for &b in bytes {
        bw.push_bits(u32::from(b), 8);
    }
    let data = bw.finish_padded(spec.total_data_codewords());
    let codewords = interleave_blocks(&data, spec);

    let (size, base_modules, fixed) = build_function_mask(version);
    let positions = zig_zag_positions(size, &fixed);

    let mut placed_unmasked = base_modules.clone();
    let total_bits = codewords.len() * 8;
    for (bit_idx, &(r, c)) in positions.iter().enumerate() {
        let dark = if bit_idx < total_bits {
            let cw = codewords[bit_idx / 8];
            ((cw >> (7 - (bit_idx % 8))) & 1) != 0
        } else {
            false
        };
        placed_unmasked[r * size + c] = dark;
    }

    let mut best_mask = 0u8;
    let mut best_score = u32::MAX;
    let mut best_modules = Vec::new();
    for mask in 0..8u8 {
        let mut candidate = placed_unmasked.clone();
        for &(r, c) in &positions {
            if mask_predicate(mask, r, c) {
                candidate[r * size + c] = !candidate[r * size + c];
            }
        }
        write_format_bits(&mut candidate, size, ecc, mask);
        let penalty = evaluate_mask_penalty(&candidate, size);
        if penalty < best_score {
            best_score = penalty;
            best_mask = mask;
            best_modules = candidate;
        }
    }
    let _ = best_mask;

    Ok(QrMatrix {
        version,
        size,
        modules: best_modules,
    })
}

/// Renders `payload` as a crisp white-quiet-zone SVG QR code (`<svg ...><path .../></svg>`).
pub fn encode_qr_svg(payload: &str) -> io::Result<String> {
    use std::fmt::Write;
    let qr = encode_qr_matrix(payload)?;
    let quiet = 4usize;
    let full = qr.size + quiet * 2;
    let mut path = String::new();
    for r in 0..qr.size {
        let mut c = 0usize;
        while c < qr.size {
            if !qr.get(r, c) {
                c += 1;
                continue;
            }
            let start = c;
            while c < qr.size && qr.get(r, c) {
                c += 1;
            }
            let w = c - start;
            let _ = write!(path, "M{},{}h{}v1h-{}z", start + quiet, r + quiet, w, w);
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {full} {full}\" shape-rendering=\"crispEdges\"><rect width=\"{full}\" height=\"{full}\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#111317\"/></svg>"
    ))
}

/// Renders `payload` as an RGBA bitmap `(width, height, rgba_bytes)` with 4-module white border.
pub fn encode_qr_rgba(payload: &str, scale: usize) -> io::Result<(u32, u32, Vec<u8>)> {
    if scale == 0 || scale > 64 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "QR scale must be between 1 and 64",
        ));
    }
    let qr = encode_qr_matrix(payload)?;
    let quiet = 4usize;
    let full_mods = qr.size + quiet * 2;
    let dim = full_mods * scale;
    let dim_u32 = u32::try_from(dim)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "QR bitmap too large"))?;
    let mut rgba = vec![255u8; dim * dim * 4];
    for mr in 0..qr.size {
        for mc in 0..qr.size {
            if !qr.get(mr, mc) {
                continue;
            }
            let py0 = (mr + quiet) * scale;
            let px0 = (mc + quiet) * scale;
            for dy in 0..scale {
                let row_off = ((py0 + dy) * dim + px0) * 4;
                for dx in 0..scale {
                    let off = row_off + dx * 4;
                    rgba[off] = 0;
                    rgba[off + 1] = 0;
                    rgba[off + 2] = 0;
                    rgba[off + 3] = 255;
                }
            }
        }
    }
    Ok((dim_u32, dim_u32, rgba))
}

/// Renders `payload` using compact UTF-8 half-blocks for CLI terminals.
pub fn encode_qr_ascii(payload: &str) -> io::Result<String> {
    let qr = encode_qr_matrix(payload)?;
    let quiet = 2isize;
    let size = qr.size as isize;
    let sample = |r: isize, c: isize| -> bool {
        r >= 0 && c >= 0 && r < size && c < size && qr.get(r as usize, c as usize)
    };
    let mut lines = Vec::new();
    let mut r = -quiet;
    while r < size + quiet {
        let mut line = String::with_capacity((size + quiet * 2) as usize * 3);
        for c in -quiet..(size + quiet) {
            let top = sample(r, c);
            let bot = r + 1 < size + quiet && sample(r + 1, c);
            line.push(match (top, bot) {
                (false, false) => ' ',
                (true, false) => '▀',
                (false, true) => '▄',
                (true, true) => '█',
            });
        }
        lines.push(line);
        r += 2;
    }
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// QR Code Decoder
// ---------------------------------------------------------------------------

pub fn decode_qr_rgba(width: u32, height: u32, rgba: &[u8]) -> io::Result<String> {
    let (w, h) = validate_dimensions(width, height)?;
    let expected = w
        .checked_mul(h)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "image dimensions overflow"))?;
    if rgba.len() != expected {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "RGBA buffer length mismatch",
        ));
    }
    let mut luma = Vec::with_capacity(w * h);
    for px in rgba.chunks_exact(4) {
        let r = u32::from(px[0]);
        let g = u32::from(px[1]);
        let b = u32::from(px[2]);
        let a = u32::from(px[3]);
        // Alpha composite over pure white background.
        let r_w = (r * a + 255 * (255 - a)) / 255;
        let g_w = (g * a + 255 * (255 - a)) / 255;
        let b_w = (b * a + 255 * (255 - a)) / 255;
        let y = (77 * r_w + 150 * g_w + 29 * b_w) >> 8;
        luma.push(y as u8);
    }
    decode_qr_luma(width, height, &luma)
}

pub fn decode_qr_luma(width: u32, height: u32, luma: &[u8]) -> io::Result<String> {
    let (w, h) = validate_dimensions(width, height)?;
    let expected = w
        .checked_mul(h)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "image dimensions overflow"))?;
    if luma.len() != expected {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "grayscale luma buffer length mismatch",
        ));
    }

    let otsu = otsu_binarize(luma);
    if let Ok(text) = try_decode_binary(w, h, &otsu) {
        return Ok(text);
    }

    let adaptive = adaptive_binarize(w, h, luma);
    if let Ok(text) = try_decode_binary(w, h, &adaptive) {
        return Ok(text);
    }

    // Try inverted polarity (white QR modules on dark background).
    let inv_otsu: Vec<bool> = otsu.iter().map(|&b| !b).collect();
    if let Ok(text) = try_decode_binary(w, h, &inv_otsu) {
        return Ok(text);
    }
    let inv_adaptive: Vec<bool> = adaptive.iter().map(|&b| !b).collect();
    if let Ok(text) = try_decode_binary(w, h, &inv_adaptive) {
        return Ok(text);
    }

    Err(io::Error::new(
        ErrorKind::InvalidData,
        "no valid QR code detected in image",
    ))
}

fn validate_dimensions(width: u32, height: u32) -> io::Result<(usize, usize)> {
    let w = usize::try_from(width)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid width"))?;
    let h = usize::try_from(height)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid height"))?;
    if w < 21 || h < 21 || w > 8192 || h > 8192 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "QR image width/height must be within 21..=8192 pixels",
        ));
    }
    Ok((w, h))
}

fn otsu_binarize(luma: &[u8]) -> Vec<bool> {
    let mut hist = [0u64; 256];
    for &y in luma {
        hist[usize::from(y)] += 1;
    }
    let total = luma.len() as f64;
    let sum_all: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, &c)| (i as f64) * (c as f64))
        .sum();
    let mut sum_bg = 0.0f64;
    let mut w_bg = 0.0f64;
    let mut best_var = -1.0f64;
    let mut thresh = 128u8;
    for (t, &count) in hist.iter().enumerate() {
        w_bg += count as f64;
        if w_bg <= 0.0 {
            continue;
        }
        let w_fg = total - w_bg;
        if w_fg <= 0.0 {
            break;
        }
        sum_bg += (t as f64) * (count as f64);
        let mean_bg = sum_bg / w_bg;
        let mean_fg = (sum_all - sum_bg) / w_fg;
        let diff = mean_bg - mean_fg;
        let var = w_bg * w_fg * diff * diff;
        if var > best_var {
            best_var = var;
            thresh = t as u8;
        }
    }
    luma.iter().map(|&y| y <= thresh).collect()
}

fn adaptive_binarize(w: usize, h: usize, luma: &[u8]) -> Vec<bool> {
    let sw = w + 1;
    let mut integral = vec![0u64; (w + 1) * (h + 1)];
    for r in 0..h {
        let mut row_sum = 0u64;
        for c in 0..w {
            row_sum += u64::from(luma[r * w + c]);
            integral[(r + 1) * sw + (c + 1)] = integral[r * sw + (c + 1)] + row_sum;
        }
    }
    let radius = ((w.min(h) / 10).max(8)).min(48);
    let mut out = vec![false; w * h];
    for r in 0..h {
        let y0 = r.saturating_sub(radius);
        let y1 = (r + radius + 1).min(h);
        for c in 0..w {
            let x0 = c.saturating_sub(radius);
            let x1 = (c + radius + 1).min(w);
            let area = ((y1 - y0) * (x1 - x0)) as u64;
            let sum = integral[y1 * sw + x1] + integral[y0 * sw + x0]
                - integral[y0 * sw + x1]
                - integral[y1 * sw + x0];
            let pix = u64::from(luma[r * w + c]);
            out[r * w + c] = pix * area * 100 <= sum * 93;
        }
    }
    out
}

#[derive(Debug, Clone)]
struct FinderCluster {
    cx: f64,
    cy: f64,
    mod_size: f64,
    hits: usize,
}

fn ratio_matches_11311(runs: &[usize; 5]) -> Option<f64> {
    let total: usize = runs.iter().sum();
    if total < 7 {
        return None;
    }
    let unit = (total as f64) / 7.0;
    let max_var = (unit * 0.55).max(0.75);
    if ((runs[0] as f64) - unit).abs() < max_var
        && ((runs[1] as f64) - unit).abs() < max_var
        && ((runs[2] as f64) - 3.0 * unit).abs() < 3.0 * max_var
        && ((runs[3] as f64) - unit).abs() < max_var
        && ((runs[4] as f64) - unit).abs() < max_var
    {
        Some(unit)
    } else {
        None
    }
}

fn check_vertical_cross(bin: &[bool], w: usize, h: usize, cx: usize, start_y: usize, h_mod: f64) -> Option<(f64, f64)> {
    let max_half = ((h_mod * 6.0).ceil() as usize).max(8);
    let mut runs = [0usize; 5];
    let mut y = start_y as isize;
    // Walk up through center dark (run 2), light (run 1), outer dark (run 0)
    while y >= 0 && start_y.abs_diff(y as usize) <= max_half && bin[(y as usize) * w + cx] {
        runs[2] += 1;
        y -= 1;
    }
    if y < 0 || runs[2] == 0 {
        return None;
    }
    while y >= 0 && start_y.abs_diff(y as usize) <= max_half && !bin[(y as usize) * w + cx] {
        runs[1] += 1;
        y -= 1;
    }
    if y < 0 || runs[1] == 0 {
        return None;
    }
    while y >= 0 && start_y.abs_diff(y as usize) <= max_half && bin[(y as usize) * w + cx] {
        runs[0] += 1;
        y -= 1;
    }
    if runs[0] == 0 {
        return None;
    }

    let mut y_dn = start_y + 1;
    while y_dn < h && y_dn.abs_diff(start_y) <= max_half && bin[y_dn * w + cx] {
        runs[2] += 1;
        y_dn += 1;
    }
    while y_dn < h && y_dn.abs_diff(start_y) <= max_half && !bin[y_dn * w + cx] {
        runs[3] += 1;
        y_dn += 1;
    }
    if y_dn >= h || runs[3] == 0 {
        return None;
    }
    while y_dn < h && y_dn.abs_diff(start_y) <= max_half && bin[y_dn * w + cx] {
        runs[4] += 1;
        y_dn += 1;
    }
    if runs[4] == 0 {
        return None;
    }

    let v_mod = ratio_matches_11311(&runs)?;
    if (v_mod - h_mod).abs() > h_mod.max(v_mod) * 0.45 {
        return None;
    }
    let cy = (y_dn as f64) - (runs[4] as f64) - (runs[3] as f64) - (runs[2] as f64) * 0.5;
    Some((cy, (h_mod + v_mod) * 0.5))
}

fn check_horizontal_center(bin: &[bool], w: usize, cy: usize, cx: usize, est_mod: f64) -> Option<(f64, f64)> {
    let max_half = ((est_mod * 6.0).ceil() as usize).max(8);
    let row = &bin[cy * w..(cy + 1) * w];
    let mut runs = [0usize; 5];
    let mut x = cx as isize;
    while x >= 0 && cx.abs_diff(x as usize) <= max_half && row[x as usize] {
        runs[2] += 1;
        x -= 1;
    }
    if x < 0 || runs[2] == 0 {
        return None;
    }
    while x >= 0 && cx.abs_diff(x as usize) <= max_half && !row[x as usize] {
        runs[1] += 1;
        x -= 1;
    }
    if x < 0 || runs[1] == 0 {
        return None;
    }
    while x >= 0 && cx.abs_diff(x as usize) <= max_half && row[x as usize] {
        runs[0] += 1;
        x -= 1;
    }
    if runs[0] == 0 {
        return None;
    }
    let mut xr = cx + 1;
    while xr < w && xr.abs_diff(cx) <= max_half && row[xr] {
        runs[2] += 1;
        xr += 1;
    }
    while xr < w && xr.abs_diff(cx) <= max_half && !row[xr] {
        runs[3] += 1;
        xr += 1;
    }
    if xr >= w || runs[3] == 0 {
        return None;
    }
    while xr < w && xr.abs_diff(cx) <= max_half && row[xr] {
        runs[4] += 1;
        xr += 1;
    }
    if runs[4] == 0 {
        return None;
    }
    let h_mod = ratio_matches_11311(&runs)?;
    let exact_cx = (xr as f64) - (runs[4] as f64) - (runs[3] as f64) - (runs[2] as f64) * 0.5;
    Some((exact_cx, h_mod))
}

fn find_finder_patterns(bin: &[bool], w: usize, h: usize) -> Vec<FinderCluster> {
    let mut clusters: Vec<FinderCluster> = Vec::new();
    let row_step = if h > 1400 { 2 } else { 1 };
    for y in (0..h).step_by(row_step) {
        let row = &bin[y * w..(y + 1) * w];
        let mut runs = [0usize; 5];
        let mut state = 0usize; // 0:D, 1:L, 2:D(3), 3:L, 4:D
        for x in 0..w {
            let dark = row[x];
            let expect_dark = state.is_multiple_of(2);
            if dark == expect_dark {
                runs[state] += 1;
            } else if state == 0 && runs[0] == 0 {
                continue;
            } else if state < 4 {
                state += 1;
                runs[state] = 1;
            } else {
                if let Some(h_mod) = ratio_matches_11311(&runs) {
                    let approx_cx = ((x as f64) - (runs[4] as f64) - (runs[3] as f64) - (runs[2] as f64) * 0.5)
                        .floor()
                        .clamp(0.0, (w - 1) as f64) as usize;
                    if let Some((cy, mod_size)) = check_vertical_cross(bin, w, h, approx_cx, y, h_mod)
                        && let Some((cx, fine_mod)) = check_horizontal_center(
                            bin,
                            w,
                            cy.floor().clamp(0.0, (h - 1) as f64) as usize,
                            approx_cx,
                            mod_size,
                        )
                    {
                        merge_finder_cluster(&mut clusters, cx, cy, (mod_size + fine_mod) * 0.5);
                    }
                }
                runs = [runs[2], runs[3], runs[4], 1, 0];
                state = 3;
            }
        }
        if state == 4
            && let Some(h_mod) = ratio_matches_11311(&runs)
        {
            let approx_cx = ((w as f64) - (runs[4] as f64) - (runs[3] as f64) - (runs[2] as f64) * 0.5)
                .floor()
                .clamp(0.0, (w - 1) as f64) as usize;
            if let Some((cy, mod_size)) = check_vertical_cross(bin, w, h, approx_cx, y, h_mod)
                && let Some((cx, fine_mod)) = check_horizontal_center(
                    bin,
                    w,
                    cy.floor().clamp(0.0, (h - 1) as f64) as usize,
                    approx_cx,
                    mod_size,
                )
            {
                merge_finder_cluster(&mut clusters, cx, cy, (mod_size + fine_mod) * 0.5);
            }
        }
    }
    clusters.sort_by(|a, b| b.hits.cmp(&a.hits));
    clusters.truncate(16);
    clusters
}

fn merge_finder_cluster(clusters: &mut Vec<FinderCluster>, cx: f64, cy: f64, mod_size: f64) {
    let thresh = (mod_size * 2.5).max(5.0);
    for cl in clusters.iter_mut() {
        if (cl.cx - cx).abs() <= thresh
            && (cl.cy - cy).abs() <= thresh
            && (cl.mod_size - mod_size).abs() <= cl.mod_size.max(mod_size) * 0.5
        {
            let n = cl.hits as f64;
            cl.cx = (cl.cx * n + cx) / (n + 1.0);
            cl.cy = (cl.cy * n + cy) / (n + 1.0);
            cl.mod_size = (cl.mod_size * n + mod_size) / (n + 1.0);
            cl.hits += 1;
            return;
        }
    }
    clusters.push(FinderCluster {
        cx,
        cy,
        mod_size,
        hits: 1,
    });
}

fn check_alignment_11111(runs: &[usize; 5], est_mod: f64) -> Option<f64> {
    if runs[0] == 0
        || runs[4] == 0
        || (runs[0] as f64) < est_mod * 0.45
        || (runs[4] as f64) < est_mod * 0.45
    {
        return None;
    }
    let unit = ((runs[1] + runs[2] + runs[3]) as f64) / 3.0;
    if (unit - est_mod).abs() > est_mod * 0.55 {
        return None;
    }
    let max_var = (est_mod * 0.65).max(0.9);
    if runs[1..=3]
        .iter()
        .all(|&r| ((r as f64) - est_mod).abs() <= max_var)
    {
        Some(unit)
    } else {
        None
    }
}

fn find_alignment_center(
    bin: &[bool],
    w: usize,
    h: usize,
    pred_x: f64,
    pred_y: f64,
    est_mod: f64,
) -> Option<(f64, f64)> {
    let r_search = ((est_mod * 4.5).ceil() as isize).max(8);
    let px = pred_x.round() as isize;
    let py = pred_y.round() as isize;
    let x0 = (px - r_search).max(0) as usize;
    let x1 = (px + r_search + 1).min(w as isize) as usize;
    let y0 = (py - r_search).max(0) as usize;
    let y1 = (py + r_search + 1).min(h as isize) as usize;

    let mut best: Option<(f64, f64, f64)> = None;
    for y in y0..y1 {
        let row = &bin[y * w..(y + 1) * w];
        let mut runs = [0usize; 5];
        let mut state = 0usize;
        for (idx, &dark) in row[x0..x1].iter().enumerate() {
            let expect_dark = state.is_multiple_of(2);
            if dark == expect_dark {
                runs[state] += 1;
            } else if state == 0 && runs[0] == 0 {
                continue;
            } else if state < 4 {
                state += 1;
                runs[state] = 1;
            } else {
                if check_alignment_11111(&runs, est_mod).is_some() {
                    let cx_f = ((x0 + idx) as f64) - (runs[4] as f64) - (runs[3] as f64) - (runs[2] as f64) * 0.5;
                    let cx = cx_f.floor().clamp(0.0, (w - 1) as f64) as usize;
                    if let Some(cy) = check_alignment_vertical(bin, w, h, cx, y, est_mod) {
                        let d2 = (cx_f - pred_x).powi(2) + (cy - pred_y).powi(2);
                        if best.is_none_or(|(_, _, bd2)| d2 < bd2) {
                            best = Some((cx_f, cy, d2));
                        }
                    }
                }
                runs = [runs[2], runs[3], runs[4], 1, 0];
                state = 3;
            }
        }
    }
    best.map(|(x, y, _)| (x, y))
}

fn check_alignment_vertical(
    bin: &[bool],
    w: usize,
    h: usize,
    cx: usize,
    start_y: usize,
    est_mod: f64,
) -> Option<f64> {
    let max_half = ((est_mod * 4.0).ceil() as usize).max(6);
    let mut runs = [0usize; 5];
    let mut y = start_y as isize;
    while y >= 0 && start_y.abs_diff(y as usize) <= max_half && bin[(y as usize) * w + cx] {
        runs[2] += 1;
        y -= 1;
    }
    if y < 0 || runs[2] == 0 {
        return None;
    }
    while y >= 0 && start_y.abs_diff(y as usize) <= max_half && !bin[(y as usize) * w + cx] {
        runs[1] += 1;
        y -= 1;
    }
    if y < 0 || runs[1] == 0 {
        return None;
    }
    while y >= 0 && start_y.abs_diff(y as usize) <= max_half && bin[(y as usize) * w + cx] {
        runs[0] += 1;
        y -= 1;
    }
    if runs[0] == 0 {
        return None;
    }
    let mut y_dn = start_y + 1;
    while y_dn < h && y_dn.abs_diff(start_y) <= max_half && bin[y_dn * w + cx] {
        runs[2] += 1;
        y_dn += 1;
    }
    while y_dn < h && y_dn.abs_diff(start_y) <= max_half && !bin[y_dn * w + cx] {
        runs[3] += 1;
        y_dn += 1;
    }
    if y_dn >= h || runs[3] == 0 {
        return None;
    }
    while y_dn < h && y_dn.abs_diff(start_y) <= max_half && bin[y_dn * w + cx] {
        runs[4] += 1;
        y_dn += 1;
    }
    if runs[4] == 0 {
        return None;
    }
    check_alignment_11111(&runs, est_mod)?;
    Some((y_dn as f64) - (runs[4] as f64) - (runs[3] as f64) - (runs[2] as f64) * 0.5)
}

#[derive(Clone, Copy)]
struct PerspectiveTransform {
    a11: f64,
    a12: f64,
    a13: f64,
    a21: f64,
    a22: f64,
    a23: f64,
    a31: f64,
    a32: f64,
    a33: f64,
}

impl PerspectiveTransform {
    fn from_unit_square(p0: (f64, f64), p1: (f64, f64), p2: (f64, f64), p3: (f64, f64)) -> Self {
        let dx3 = p0.0 - p1.0 + p2.0 - p3.0;
        let dy3 = p0.1 - p1.1 + p2.1 - p3.1;
        if dx3.abs() < 1e-6 && dy3.abs() < 1e-6 {
            return Self {
                a11: p1.0 - p0.0,
                a21: p2.0 - p1.0,
                a31: p0.0,
                a12: p1.1 - p0.1,
                a22: p2.1 - p1.1,
                a32: p0.1,
                a13: 0.0,
                a23: 0.0,
                a33: 1.0,
            };
        }
        let dx1 = p1.0 - p2.0;
        let dx2 = p3.0 - p2.0;
        let dy1 = p1.1 - p2.1;
        let dy2 = p3.1 - p2.1;
        let denom = dx1 * dy2 - dx2 * dy1;
        if denom.abs() < 1e-9 {
            return Self {
                a11: p1.0 - p0.0,
                a21: p3.0 - p0.0,
                a31: p0.0,
                a12: p1.1 - p0.1,
                a22: p3.1 - p0.1,
                a32: p0.1,
                a13: 0.0,
                a23: 0.0,
                a33: 1.0,
            };
        }
        let a13 = (dx3 * dy2 - dx2 * dy3) / denom;
        let a23 = (dx1 * dy3 - dx3 * dy1) / denom;
        Self {
            a11: p1.0 - p0.0 + a13 * p1.0,
            a21: p3.0 - p0.0 + a23 * p3.0,
            a31: p0.0,
            a12: p1.1 - p0.1 + a13 * p1.1,
            a22: p3.1 - p0.1 + a23 * p3.1,
            a32: p0.1,
            a13,
            a23,
            a33: 1.0,
        }
    }

    fn invert(self) -> Option<Self> {
        let m = Self {
            a11: self.a22 * self.a33 - self.a23 * self.a32,
            a12: self.a13 * self.a32 - self.a12 * self.a33,
            a13: self.a12 * self.a23 - self.a13 * self.a22,
            a21: self.a23 * self.a31 - self.a21 * self.a33,
            a22: self.a11 * self.a33 - self.a13 * self.a31,
            a23: self.a13 * self.a21 - self.a11 * self.a23,
            a31: self.a21 * self.a32 - self.a22 * self.a31,
            a32: self.a12 * self.a31 - self.a11 * self.a32,
            a33: self.a11 * self.a22 - self.a12 * self.a21,
        };
        if m.a33.abs() < 1e-12 && (self.a11 * self.a22 - self.a12 * self.a21).abs() < 1e-12 {
            return None;
        }
        Some(m)
    }

    fn mul(self, other: Self) -> Self {
        Self {
            a11: self.a11 * other.a11 + self.a21 * other.a12 + self.a31 * other.a13,
            a21: self.a11 * other.a21 + self.a21 * other.a22 + self.a31 * other.a23,
            a31: self.a11 * other.a31 + self.a21 * other.a32 + self.a31 * other.a33,
            a12: self.a12 * other.a11 + self.a22 * other.a12 + self.a32 * other.a13,
            a22: self.a12 * other.a21 + self.a22 * other.a22 + self.a32 * other.a23,
            a32: self.a12 * other.a31 + self.a22 * other.a32 + self.a32 * other.a33,
            a13: self.a13 * other.a11 + self.a23 * other.a12 + self.a33 * other.a13,
            a23: self.a13 * other.a21 + self.a23 * other.a22 + self.a33 * other.a23,
            a33: self.a13 * other.a31 + self.a23 * other.a32 + self.a33 * other.a33,
        }
    }

    fn quad_to_quad(
        src: [(f64, f64); 4],
        dst: [(f64, f64); 4],
    ) -> Option<Self> {
        let s_to_q = Self::from_unit_square(src[0], src[1], src[2], src[3]).invert()?;
        let q_to_d = Self::from_unit_square(dst[0], dst[1], dst[2], dst[3]);
        Some(q_to_d.mul(s_to_q))
    }

    #[inline]
    fn transform(&self, u: f64, v: f64) -> (f64, f64) {
        let den = self.a13 * u + self.a23 * v + self.a33;
        if den.abs() < 1e-12 {
            return (0.0, 0.0);
        }
        (
            (self.a11 * u + self.a21 * v + self.a31) / den,
            (self.a12 * u + self.a22 * v + self.a32) / den,
        )
    }
}

fn try_decode_binary(w: usize, h: usize, bin: &[bool]) -> io::Result<String> {
    let clusters = find_finder_patterns(bin, w, h);
    if clusters.len() < 3 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "fewer than 3 finder patterns found",
        ));
    }

    for i in 0..clusters.len() {
        for j in (i + 1)..clusters.len() {
            for k in (j + 1)..clusters.len() {
                let pts = [&clusters[i], &clusters[j], &clusters[k]];
                for tl_idx in 0..3 {
                    let tl = pts[tl_idx];
                    let a = pts[(tl_idx + 1) % 3];
                    let b = pts[(tl_idx + 2) % 3];
                    let da = ((a.cx - tl.cx).powi(2) + (a.cy - tl.cy).powi(2)).sqrt();
                    let db = ((b.cx - tl.cx).powi(2) + (b.cy - tl.cy).powi(2)).sqrt();
                    if da < 10.0 || db < 10.0 || da / db > 1.4 || db / da > 1.4 {
                        continue;
                    }
                    let dot = (a.cx - tl.cx) * (b.cx - tl.cx) + (a.cy - tl.cy) * (b.cy - tl.cy);
                    let cos_t = dot / (da * db);
                    if cos_t.abs() > 0.30 {
                        continue;
                    }
                    let cross = (a.cx - tl.cx) * (b.cy - tl.cy) - (a.cy - tl.cy) * (b.cx - tl.cx);
                    let (tr, bl) = if cross > 0.0 { (a, b) } else { (b, a) };
                    let avg_mod = (tl.mod_size + tr.mod_size + bl.mod_size) / 3.0;
                    if avg_mod < 0.7 {
                        continue;
                    }
                    let d_tr = ((tr.cx - tl.cx).powi(2) + (tr.cy - tl.cy).powi(2)).sqrt();
                    let d_bl = ((bl.cx - tl.cx).powi(2) + (bl.cy - tl.cy).powi(2)).sqrt();
                    let raw_dim = ((d_tr + d_bl) / (2.0 * avg_mod)) + 7.0;
                    let est_v = ((raw_dim - 17.0) / 4.0).round().clamp(1.0, 40.0) as i32;
                    let candidates = [est_v, est_v - 1, est_v + 1];
                    for &vc in &candidates {
                        if !(1..=40).contains(&vc) {
                            continue;
                        }
                        let ver = vc as u8;
                        if let Ok(decoded) = sample_and_decode_grid(bin, w, h, ver, tl, tr, bl, avg_mod) {
                            return Ok(decoded);
                        }
                    }
                }
            }
        }
    }
    Err(io::Error::new(
        ErrorKind::InvalidData,
        "unable to decode QR matrix from detected finders",
    ))
}

fn sample_quad_and_decode(
    bin: &[bool],
    w: usize,
    h: usize,
    ver_hint: u8,
    tl: &FinderCluster,
    tr: &FinderCluster,
    bl: &FinderCluster,
    src_br: (f64, f64),
    dst_br: (f64, f64),
    avg_mod: f64,
) -> io::Result<String> {
    let size = usize::from(ver_hint) * 4 + 17;
    let xform = PerspectiveTransform::quad_to_quad(
        [
            (3.5, 3.5),
            ((size as f64) - 3.5, 3.5),
            src_br,
            (3.5, (size as f64) - 3.5),
        ],
        [(tl.cx, tl.cy), (tr.cx, tr.cy), dst_br, (bl.cx, bl.cy)],
    )
    .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "degenerate perspective transform"))?;

    let mut modules = vec![false; size * size];
    for r in 0..size {
        for c in 0..size {
            let u = (c as f64) + 0.5;
            let v = (r as f64) + 0.5;
            let (px, py) = xform.transform(u, v);
            let ix = px.floor() as isize;
            let iy = py.floor() as isize;
            if ix < 0 || iy < 0 || ix >= w as isize || iy >= h as isize {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "QR matrix extends outside image bounds",
                ));
            }
            let dark = if avg_mod >= 3.5 {
                let off = avg_mod * 0.16;
                let mut votes = 0u8;
                for (dx, dy) in [(0.0, 0.0), (-off, 0.0), (off, 0.0), (0.0, -off), (0.0, off)] {
                    let sx = (px + dx).floor().clamp(0.0, (w - 1) as f64) as usize;
                    let sy = (py + dy).floor().clamp(0.0, (h - 1) as f64) as usize;
                    if bin[sy * w + sx] {
                        votes += 1;
                    }
                }
                votes >= 3
            } else {
                bin[(iy as usize) * w + (ix as usize)]
            };
            modules[r * size + c] = dark;
        }
    }

    decode_matrix(ver_hint, size, &modules)
}

fn sample_and_decode_grid(
    bin: &[bool],
    w: usize,
    h: usize,
    ver_hint: u8,
    tl: &FinderCluster,
    tr: &FinderCluster,
    bl: &FinderCluster,
    avg_mod: f64,
) -> io::Result<String> {
    let size = usize::from(ver_hint) * 4 + 17;
    let dim_span = (size as f64) - 7.0;
    let br_pos = (
        tl.cx + (tr.cx - tl.cx) + (bl.cx - tl.cx),
        tl.cy + (tr.cy - tl.cy) + (bl.cy - tl.cy),
    );
    let fallback_src_br = (dim_span + 3.5, dim_span + 3.5);

    if ver_hint >= 2 {
        let align_span = (size as f64) - 10.0;
        let ratio = align_span / dim_span;
        let pred_ax = tl.cx + ((tr.cx - tl.cx) + (bl.cx - tl.cx)) * ratio;
        let pred_ay = tl.cy + ((tr.cy - tl.cy) + (bl.cy - tl.cy)) * ratio;
        if let Some((ax, ay)) = find_alignment_center(bin, w, h, pred_ax, pred_ay, avg_mod)
            && let Ok(text) = sample_quad_and_decode(
                bin,
                w,
                h,
                ver_hint,
                tl,
                tr,
                bl,
                ((size as f64) - 6.5, (size as f64) - 6.5),
                (ax, ay),
                avg_mod,
            )
        {
            return Ok(text);
        }
    }

    sample_quad_and_decode(bin, w, h, ver_hint, tl, tr, bl, fallback_src_br, br_pos, avg_mod)
}

fn decode_format_word(raw_bits: u16) -> Option<(EccLevel, u8)> {
    let mut best_dist = u32::MAX;
    let mut best = None;
    for ecc in [EccLevel::L, EccLevel::M, EccLevel::Q, EccLevel::H] {
        for mask in 0..8u8 {
            let expected = encode_format_bits(ecc, mask);
            let dist = (raw_bits ^ expected).count_ones();
            if dist <= 3 && dist < best_dist {
                best_dist = dist;
                best = Some((EccLevel::from_format_bits(ecc.format_bits()), mask));
            }
        }
    }
    best
}

fn read_format_info(modules: &[bool], size: usize) -> Option<(EccLevel, u8)> {
    let tl_cols = [0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8];
    let tl_rows = [8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0];
    let mut fmt1 = 0u16;
    let mut fmt2 = 0u16;
    for i in 0..15 {
        let b1 = u16::from(modules[tl_rows[i] * size + tl_cols[i]]);
        fmt1 = (fmt1 << 1) | b1;
        let b2 = if i < 7 {
            u16::from(modules[(size - 1 - i) * size + 8])
        } else {
            u16::from(modules[8 * size + (size - 15 + i)])
        };
        fmt2 = (fmt2 << 1) | b2;
    }
    decode_format_word(fmt1).or_else(|| decode_format_word(fmt2))
}

fn read_version_info(modules: &[bool], size: usize) -> Option<u8> {
    let mut v1 = 0u32;
    let mut v2 = 0u32;
    for i in (0..18).rev() {
        let a = size - 11 + (i % 3);
        let b = i / 3;
        v1 = (v1 << 1) | u32::from(modules[b * size + a]);
        v2 = (v2 << 1) | u32::from(modules[a * size + b]);
    }
    for cand in [v1, v2] {
        let mut best_v = None;
        let mut best_dist = u32::MAX;
        for v in 7u8..=40 {
            let dist = (cand ^ encode_version_bits(v)).count_ones();
            if dist <= 3 && dist < best_dist {
                best_dist = dist;
                best_v = Some(v);
            }
        }
        if best_v.is_some() {
            return best_v;
        }
    }
    None
}

fn decode_matrix(ver_hint: u8, size: usize, modules: &[bool]) -> io::Result<String> {
    let version = if ver_hint >= 7 {
        read_version_info(modules, size).unwrap_or(ver_hint)
    } else {
        ver_hint
    };
    if usize::from(version) * 4 + 17 != size {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "decoded version does not match sampled grid dimension",
        ));
    }
    let (ecc, mask) = read_format_info(modules, size)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "corrupt QR format information"))?;

    let spec = EC_TABLE[usize::from(version - 1)][ecc as usize];
    let (_, _, fixed) = build_function_mask(version);
    let positions = zig_zag_positions(size, &fixed);

    let total_cw = spec.total_codewords();
    if positions.len() < total_cw * 8 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "insufficient module positions for QR codewords",
        ));
    }

    let mut raw_cw = vec![0u8; total_cw];
    for (bit_idx, &(r, c)) in positions.iter().take(total_cw * 8).enumerate() {
        let unmasked = modules[r * size + c] ^ mask_predicate(mask, r, c);
        if unmasked {
            raw_cw[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
        }
    }

    // De-interleave blocks
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
    for _ in 0..spec.g1_blocks {
        blocks.push(Vec::with_capacity(spec.g1_data + spec.ec_per_block));
    }
    for _ in 0..spec.g2_blocks {
        blocks.push(Vec::with_capacity(spec.g2_data + spec.ec_per_block));
    }

    let mut pos = 0usize;
    let min_data = spec.g1_data;
    for _ in 0..min_data {
        for blk in &mut blocks {
            blk.push(raw_cw[pos]);
            pos += 1;
        }
    }
    if spec.g2_data > min_data {
        for blk in &mut blocks[spec.g1_blocks..] {
            blk.push(raw_cw[pos]);
            pos += 1;
        }
    }
    for _ in 0..spec.ec_per_block {
        for blk in &mut blocks {
            blk.push(raw_cw[pos]);
            pos += 1;
        }
    }

    let mut data_bytes = Vec::with_capacity(spec.total_data_codewords());
    for (idx, mut blk) in blocks.into_iter().enumerate() {
        if !rs_decode(&mut blk, spec.ec_per_block) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "QR Reed-Solomon error correction failed",
            ));
        }
        let dlen = if idx < spec.g1_blocks {
            spec.g1_data
        } else {
            spec.g2_data
        };
        data_bytes.extend_from_slice(&blk[..dlen]);
    }

    parse_qr_bitstream(version, &data_bytes)
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn remaining(&self) -> usize {
        (self.bytes.len() * 8).saturating_sub(self.bit_pos)
    }

    fn read(&mut self, count: usize) -> Option<u32> {
        if self.remaining() < count || count > 32 {
            return None;
        }
        let mut out = 0u32;
        for _ in 0..count {
            let b = self.bytes[self.bit_pos / 8];
            let bit = (b >> (7 - (self.bit_pos % 8))) & 1;
            out = (out << 1) | u32::from(bit);
            self.bit_pos += 1;
        }
        Some(out)
    }
}

fn char_count_bits(version: u8, mode: u8) -> usize {
    match mode {
        0b0001 => match version {
            1..=9 => 10,
            10..=26 => 12,
            _ => 14,
        },
        0b0010 => match version {
            1..=9 => 9,
            10..=26 => 11,
            _ => 13,
        },
        0b0100 => match version {
            1..=9 => 8,
            _ => 16,
        },
        _ => 8,
    }
}

fn parse_qr_bitstream(version: u8, data: &[u8]) -> io::Result<String> {
    const ALNUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    let mut br = BitReader::new(data);
    let mut out = Vec::new();
    while br.remaining() >= 4 {
        let mode = br.read(4).unwrap_or(0) as u8;
        match mode {
            0b0000 => break, // Terminator
            0b0001 => {
                // Numeric
                let cc = char_count_bits(version, mode);
                let mut count = br.read(cc).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR numeric count"))? as usize;
                while count >= 3 {
                    let v = br.read(10).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR numeric group"))?;
                    if v >= 1000 {
                        return Err(io::Error::new(ErrorKind::InvalidData, "invalid QR numeric group"));
                    }
                    out.push(b'0' + (v / 100) as u8);
                    out.push(b'0' + ((v / 10) % 10) as u8);
                    out.push(b'0' + (v % 10) as u8);
                    count -= 3;
                }
                if count == 2 {
                    let v = br.read(7).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR numeric group"))?;
                    if v >= 100 {
                        return Err(io::Error::new(ErrorKind::InvalidData, "invalid QR numeric group"));
                    }
                    out.push(b'0' + (v / 10) as u8);
                    out.push(b'0' + (v % 10) as u8);
                } else if count == 1 {
                    let v = br.read(4).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR numeric group"))?;
                    if v >= 10 {
                        return Err(io::Error::new(ErrorKind::InvalidData, "invalid QR numeric group"));
                    }
                    out.push(b'0' + v as u8);
                }
            }
            0b0010 => {
                // Alphanumeric
                let cc = char_count_bits(version, mode);
                let mut count = br.read(cc).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR alnum count"))? as usize;
                while count >= 2 {
                    let v = br.read(11).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR alnum group"))? as usize;
                    if v >= 45 * 45 {
                        return Err(io::Error::new(ErrorKind::InvalidData, "invalid QR alnum group"));
                    }
                    out.push(ALNUM[v / 45]);
                    out.push(ALNUM[v % 45]);
                    count -= 2;
                }
                if count == 1 {
                    let v = br.read(6).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR alnum group"))? as usize;
                    if v >= 45 {
                        return Err(io::Error::new(ErrorKind::InvalidData, "invalid QR alnum group"));
                    }
                    out.push(ALNUM[v]);
                }
            }
            0b0100 => {
                // Byte
                let cc = char_count_bits(version, mode);
                let count = br.read(cc).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR byte count"))? as usize;
                for _ in 0..count {
                    let b = br.read(8).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated QR byte payload"))? as u8;
                    out.push(b);
                }
            }
            0b0111 => {
                // ECI header
                let first = br.read(8).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "truncated ECI"))?;
                if (first & 0x80) == 0 {
                    // 1-byte ECI assignment
                } else if (first & 0xC0) == 0x80 {
                    let _ = br.read(8);
                } else if (first & 0xE0) == 0xC0 {
                    let _ = br.read(16);
                }
            }
            _ => {
                return Err(io::Error::new(
                    ErrorKind::Unsupported,
                    format!("unsupported QR data mode: 0b{mode:04b}"),
                ));
            }
        }
    }
    if out.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "decoded QR payload is empty",
        ));
    }
    String::from_utf8(out)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("QR payload is not valid UTF-8: {e}")))
}

pub fn decode_qr_luma_base64(width: u32, height: u32, luma_base64: &str) -> io::Result<String> {
    let trimmed = luma_base64.trim();
    if trimmed.len() > 24 * 1024 * 1024 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "QR image base64 payload exceeds 16 MiB decoded limit",
        ));
    }
    let bytes = crate::secrets::base64_decode(trimmed)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "QR image exceeds 16 MiB decoded limit",
        ));
    }
    decode_qr_luma(width, height, &bytes)
}

#[allow(dead_code)]
pub(crate) fn encode_qr_svg_data_url(payload: &str) -> io::Result<String> {
    let svg = encode_qr_svg(payload)?;
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        encode_base64_std(svg.as_bytes())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_table_and_capacity_match_module_layout_for_all_40_versions() {
        for v in 1u8..=40 {
            let (_size, _, fixed) = build_function_mask(v);
            let free = fixed.iter().filter(|&&f| !f).count();
            let cw = free / 8;
            for ecc_idx in 0..4 {
                let spec = EC_TABLE[usize::from(v - 1)][ecc_idx];
                assert_eq!(
                    spec.total_codewords(),
                    cw,
                    "version {v} ecc {ecc_idx} mismatch: table={} vs layout={cw}",
                    spec.total_codewords()
                );
                assert!(
                    spec.g2_data == 0 || spec.g2_data == spec.g1_data + 1,
                    "version {v} ecc {ecc_idx} invalid group split"
                );
            }
        }
    }

    #[test]
    fn reed_solomon_recovers_corrupted_bytes() {
        let mut msg = b"Netd-QR-RS-SelfCheck-0123456789".to_vec();
        let ec = rs_encode(&msg, 16);
        let original = [msg.as_slice(), ec.as_slice()].concat();
        let mut corrupted = original.clone();
        // 8 byte errors = t = ec_len / 2
        corrupted[0] ^= 0x55;
        corrupted[5] ^= 0xA3;
        corrupted[12] ^= 0xFF;
        corrupted[19] ^= 0x0F;
        corrupted[24] ^= 0x81;
        corrupted[30] ^= 0x3C;
        corrupted[35] ^= 0x77;
        corrupted[40] ^= 0x19;
        assert!(rs_decode(&mut corrupted, 16));
        assert_eq!(corrupted, original);
        msg.clear();
    }

    #[test]
    fn qr_encode_and_decode_roundtrip_across_scales_padding_dark_mode_and_noise() {
        let payloads = [
            "ss://aes-256-gcm:pass@1.2.3.4:8388#HK-1",
            "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?encryption=none&type=tcp&security=reality&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG&sid=a1b2c3d4&fp=chrome#%E6%97%A5%E6%9C%AC%20IEPL",
            "vmess://eyJ2IjoiMiIsInBzIjoi5paw5Yqg5Z2hIiwiaG9zdCI6InNnMS5leGFtcGxlLmNvbSIsInBvcnQiOjQ0MywiaWQiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCJhaWQiOjAsIm5ldCI6IndzIn0=",
        ];
        for payload in payloads {
            // Direct matrix decode + SVG + ASCII
            let mat = encode_qr_matrix(payload).unwrap();
            assert_eq!(decode_matrix(mat.version, mat.size, &mat.modules).unwrap(), payload);
            let svg = encode_qr_svg(payload).unwrap();
            assert!(svg.starts_with("<svg ") && svg.contains("<path "));
            let ascii = encode_qr_ascii(payload).unwrap();
            assert!(ascii.contains('█') || ascii.contains('▀'));

            // Scales 1x, 4x, 7x RGBA
            for scale in [1usize, 4, 7] {
                let (w, h, rgba) = encode_qr_rgba(payload, scale).unwrap();
                assert_eq!(decode_qr_rgba(w, h, &rgba).unwrap(), payload);
            }

            // Padded desktop screenshot + inverted dark-mode screenshot
            let (qw, qh, qrgba) = encode_qr_rgba(payload, 5).unwrap();
            let pw = qw + 80;
            let ph = qh + 60;
            let mut padded = vec![240u8; (pw * ph * 4) as usize];
            for y in 0..qh as usize {
                for x in 0..qw as usize {
                    let src = (y * (qw as usize) + x) * 4;
                    let dst = ((y + 30) * (pw as usize) + (x + 40)) * 4;
                    padded[dst..dst + 4].copy_from_slice(&qrgba[src..src + 4]);
                }
            }
            assert_eq!(decode_qr_rgba(pw, ph, &padded).unwrap(), payload);

            // Invert colors (dark mode)
            let mut inv = padded;
            for px in inv.chunks_exact_mut(4) {
                px[0] = 255 - px[0];
                px[1] = 255 - px[1];
                px[2] = 255 - px[2];
            }
            assert_eq!(decode_qr_rgba(pw, ph, &inv).unwrap(), payload);
        }
    }
}
