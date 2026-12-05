//! The checksums S3 clients can ask for with `x-amz-checksum-*`.

use crate::util::{base64_decode, base64_encode};
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Crc32,
    Crc32c,
    Crc64Nvme,
    Sha1,
    Sha256,
}

use Algorithm::*;

impl Algorithm {
    pub const ALL: [Algorithm; 5] = [Crc32, Crc32c, Crc64Nvme, Sha1, Sha256];

    pub fn name(self) -> &'static str {
        match self {
            Crc32 => "CRC32",
            Crc32c => "CRC32C",
            Crc64Nvme => "CRC64NVME",
            Sha1 => "SHA1",
            Sha256 => "SHA256",
        }
    }

    pub fn header(self) -> &'static str {
        match self {
            Crc32 => "x-amz-checksum-crc32",
            Crc32c => "x-amz-checksum-crc32c",
            Crc64Nvme => "x-amz-checksum-crc64nvme",
            Sha1 => "x-amz-checksum-sha1",
            Sha256 => "x-amz-checksum-sha256",
        }
    }

    /// The element naming it in XML documents.
    pub fn element(self) -> &'static str {
        match self {
            Crc32 => "ChecksumCRC32",
            Crc32c => "ChecksumCRC32C",
            Crc64Nvme => "ChecksumCRC64NVME",
            Sha1 => "ChecksumSHA1",
            Sha256 => "ChecksumSHA256",
        }
    }

    pub fn from_name(name: &str) -> Option<Algorithm> {
        Self::ALL
            .into_iter()
            .find(|a| a.name().eq_ignore_ascii_case(name))
    }

    pub fn from_header(name: &str) -> Option<Algorithm> {
        Self::ALL
            .into_iter()
            .find(|a| a.header().eq_ignore_ascii_case(name))
    }

    pub fn from_element(name: &str) -> Option<Algorithm> {
        Self::ALL.into_iter().find(|a| a.element() == name)
    }

    /// Whether the checksum of a multipart object can cover its whole data.
    pub fn can_cover_whole(self) -> bool {
        matches!(self, Crc32 | Crc32c | Crc64Nvme)
    }
}

/// A checksum as clients see it.
#[derive(Debug, Clone, PartialEq)]
pub struct Checksum {
    pub algorithm: Algorithm,
    /// Base64. A composite checksum, made from the checksums of the parts of a
    /// multipart object, ends in `-` and the number of parts.
    pub value: String,
}

impl Checksum {
    pub fn kind(&self) -> &'static str {
        if self.value.contains('-') {
            "COMPOSITE"
        } else {
            "FULL_OBJECT"
        }
    }

    /// The form kept in stored metadata.
    pub fn encode(&self) -> String {
        format!("{}:{}", self.algorithm.name(), self.value)
    }

    pub fn decode(s: &str) -> Option<Checksum> {
        let (name, value) = s.split_once(':')?;
        Some(Checksum {
            algorithm: Algorithm::from_name(name)?,
            value: value.to_string(),
        })
    }

    /// The digest itself; `None` for a composite or malformed value.
    pub fn raw(&self) -> Option<Vec<u8>> {
        base64_decode(&self.value)
    }
}

pub enum Hasher {
    Crc32(crc32fast::Hasher),
    Crc32c(u32),
    Crc64Nvme(Box<crc64fast_nvme::Digest>),
    Sha1(Box<Sha1>),
    Sha256(Box<Sha256>),
}

impl Hasher {
    pub fn new(algorithm: Algorithm) -> Hasher {
        match algorithm {
            Crc32 => Hasher::Crc32(crc32fast::Hasher::new()),
            Crc32c => Hasher::Crc32c(0),
            Crc64Nvme => Hasher::Crc64Nvme(Box::new(crc64fast_nvme::Digest::new())),
            Sha1 => Hasher::Sha1(Box::default()),
            Sha256 => Hasher::Sha256(Box::default()),
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        match self {
            Hasher::Crc32(_) => Crc32,
            Hasher::Crc32c(_) => Crc32c,
            Hasher::Crc64Nvme(_) => Crc64Nvme,
            Hasher::Sha1(_) => Sha1,
            Hasher::Sha256(_) => Sha256,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Crc32(h) => h.update(data),
            Hasher::Crc32c(v) => *v = crc32c::crc32c_append(*v, data),
            Hasher::Crc64Nvme(h) => h.write(data),
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
        }
    }

    /// The checksum of everything fed in so far.
    pub fn checksum(&self) -> Checksum {
        let raw = match self {
            Hasher::Crc32(h) => h.clone().finalize().to_be_bytes().to_vec(),
            Hasher::Crc32c(v) => v.to_be_bytes().to_vec(),
            Hasher::Crc64Nvme(h) => h.sum64().to_be_bytes().to_vec(),
            Hasher::Sha1(h) => (**h).clone().finalize().to_vec(),
            Hasher::Sha256(h) => (**h).clone().finalize().to_vec(),
        };
        Checksum {
            algorithm: self.algorithm(),
            value: base64_encode(&raw),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The standard check value of each algorithm: the digest of "123456789"
    /// from the CRC catalogue, and of "abc" from FIPS 180.
    #[test]
    fn published_values() {
        let run = |a, data: &[u8]| {
            let mut h = Hasher::new(a);
            // In two pieces, as data arrives.
            h.update(&data[..1]);
            h.update(&data[1..]);
            crate::util::hex(&h.checksum().raw().unwrap())
        };
        assert_eq!(run(Crc32, b"123456789"), "cbf43926");
        assert_eq!(run(Crc32c, b"123456789"), "e3069283");
        assert_eq!(run(Crc64Nvme, b"123456789"), "ae8b14860a799888");
        assert_eq!(
            run(Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            run(Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
