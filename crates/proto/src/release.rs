//! The signed release file: which version is out, and the
//! size and SHA-256 of each of its files.
//!
//! Signed with Ed25519 by the release key, which is not the PoP-list key: who
//! has it can run code on every host's computer. Hosts take a release only if
//! the signature verifies under a key built into them and the version is
//! newer than theirs.
//!
//! # Format
//!
//! Text, so that a person can read it. The signature is over
//! [`SIGNING_CONTEXT`] ‖ everything before the last line:
//!
//! ```text
//! overlobby-release 1
//! version 0.2.0
//! file overlobby-linux-x86_64 5234234 <SHA-256, hex>
//! signature <base64>
//! ```
//!
//! Lines that start with another word are ignored, so they can be added.

use crate::keys::{decode_fixed, Fingerprint, KeyError};
use crate::rand::{RandomError, SecureRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core::fmt;
use core::str::FromStr;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// Signed in front of the text, so no other signature of ours fits here.
pub const SIGNING_CONTEXT: &[u8] = b"overlobby release file v1\0";
/// Longest release file accepted.
pub const MAX_LEN: usize = 64 << 10;

const HEAD: &str = "overlobby-release 1";
const SIGNATURE: &str = "signature ";

/// `X.Y.Z`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u32, pub u32, pub u32);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl FromStr for Version {
    type Err = ReleaseError;
    /// Only plain numbers without leading zeros: one way to write a version.
    fn from_str(s: &str) -> Result<Self, ReleaseError> {
        let mut n = s.split('.').map(|p| p.parse::<u32>().ok().filter(|v| v.to_string() == p));
        match (n.next().flatten(), n.next().flatten(), n.next().flatten(), n.next()) {
            (Some(a), Some(b), Some(c), None) => Ok(Self(a, b, c)),
            _ => Err(ReleaseError::Format("version")),
        }
    }
}

/// One file of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// A plain file name, next to the release file.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// Of the whole file.
    pub sha256: [u8; 32],
}

/// What a release file says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// Which version this is.
    pub version: Version,
    /// What it consists of.
    pub files: Vec<File>,
}

/// Why a release file is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    /// It does not read as one.
    Format(&'static str),
    /// No trusted key signed it.
    BadSignature,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(what) => write!(f, "not a release file: bad {what}"),
            Self::BadSignature => f.write_str("the release file is not signed by a trusted key"),
        }
    }
}

impl std::error::Error for ReleaseError {}

/// The name becomes part of a path and of a URL.
fn good_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 100 && !n.starts_with('.') && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Release {
    /// The file by this name.
    pub fn file(&self, name: &str) -> Option<&File> {
        self.files.iter().find(|f| f.name == name)
    }

    fn body(&self) -> Result<String, ReleaseError> {
        let mut s = format!("{HEAD}\nversion {}\n", self.version);
        for (i, f) in self.files.iter().enumerate() {
            if !good_name(&f.name) || self.files[..i].iter().any(|o| o.name == f.name) {
                return Err(ReleaseError::Format("file name"));
            }
            let hex: String = f.sha256.iter().map(|b| format!("{b:02x}")).collect();
            s.push_str(&format!("file {} {} {hex}\n", f.name, f.size));
        }
        Ok(s)
    }

    /// The release file, signed.
    pub fn sign(&self, key: &ReleaseSigningKey) -> Result<String, ReleaseError> {
        let body = self.body()?;
        let sig = key.0.sign(&message(&body));
        Ok(format!("{body}{SIGNATURE}{}\n", STANDARD.encode(sig.to_bytes())))
    }

    /// Verifies the signature under any of `trusted`, and only then reads the rest.
    pub fn verify(bytes: &[u8], trusted: &[ReleaseKey]) -> Result<Self, ReleaseError> {
        if bytes.len() > MAX_LEN {
            return Err(ReleaseError::Format("length"));
        }
        let text = core::str::from_utf8(bytes).map_err(|_| ReleaseError::Format("text"))?;
        let at = text.rfind(&format!("\n{SIGNATURE}")).ok_or(ReleaseError::Format("signature"))? + 1;
        let (body, last) = text.split_at(at);
        let sig = last[SIGNATURE.len()..].strip_suffix('\n').ok_or(ReleaseError::Format("signature"))?;
        let sig: [u8; 64] = STANDARD
            .decode(sig)
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or(ReleaseError::Format("signature"))?;
        let sig = Signature::from_bytes(&sig);
        let msg = message(body);
        if !trusted.iter().any(|k| k.0.verify_strict(&msg, &sig).is_ok()) {
            return Err(ReleaseError::BadSignature);
        }
        Self::parse(body)
    }

    fn parse(body: &str) -> Result<Self, ReleaseError> {
        let mut lines = body.lines();
        if lines.next() != Some(HEAD) {
            return Err(ReleaseError::Format("first line"));
        }
        let mut version = None;
        let mut files: Vec<File> = Vec::new();
        for line in lines {
            let mut w = line.split(' ');
            match w.next() {
                Some("version") if version.is_none() => version = Some(w.next().unwrap_or("").parse()?),
                Some("version") => return Err(ReleaseError::Format("version")),
                Some("file") => {
                    let name = w.next().filter(|n| good_name(n) && !files.iter().any(|f| f.name == *n));
                    let size = w.next().and_then(|s| s.parse().ok());
                    let sha256 = w.next().and_then(unhex);
                    let (Some(name), Some(size), Some(sha256)) = (name, size, sha256) else {
                        return Err(ReleaseError::Format("file line"));
                    };
                    files.push(File { name: name.to_owned(), size, sha256 });
                }
                _ => {}
            }
        }
        Ok(Self { version: version.ok_or(ReleaseError::Format("version"))?, files })
    }
}

fn message(body: &str) -> Vec<u8> {
    [SIGNING_CONTEXT, body.as_bytes()].concat()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The release signing key. Zeroized on drop; `Debug` shows only the public half.
pub struct ReleaseSigningKey(SigningKey);

impl ReleaseSigningKey {
    /// Generates a key from the random source.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<Self, RandomError> {
        let seed = Zeroizing::new(crate::rand::array::<32>(rng)?);
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// The seed as base64, in a string zeroized on drop.
    pub fn to_base64(&self) -> Zeroizing<String> {
        let seed = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(STANDARD.encode(&seed[..]))
    }

    /// Parses the base64 seed.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        Ok(Self(SigningKey::from_bytes(&*decode_fixed::<32>(s)?)))
    }

    /// The public half, to build into our programs.
    pub fn public(&self) -> ReleaseKey {
        ReleaseKey(self.0.verifying_key())
    }
}

impl fmt::Debug for ReleaseSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReleaseSigningKey(public {})", self.public().to_base64())
    }
}

/// A key that may sign releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseKey(VerifyingKey);

impl ReleaseKey {
    /// Parses standard base64.
    pub fn from_base64(s: &str) -> Result<Self, KeyError> {
        VerifyingKey::from_bytes(&*decode_fixed::<32>(s)?).map(Self).map_err(|_| KeyError::Invalid)
    }

    /// Standard base64.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0.to_bytes())
    }

    /// Short display fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.0.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::OsRandom;

    fn release() -> Release {
        Release {
            version: Version(0, 2, 0),
            files: vec![
                File { name: "overlobby-linux-x86_64".into(), size: 3, sha256: [0xab; 32] },
                File { name: "overlobby-windows-x86_64.msi".into(), size: 4, sha256: [1; 32] },
            ],
        }
    }

    #[test]
    fn round_trip_and_only_trusted_keys() {
        let (a, b) = (ReleaseSigningKey::generate(&mut OsRandom).unwrap(), ReleaseSigningKey::generate(&mut OsRandom).unwrap());
        let text = release().sign(&a).unwrap();
        assert_eq!(Release::verify(text.as_bytes(), &[b.public(), a.public()]).unwrap(), release());
        assert_eq!(Release::verify(text.as_bytes(), &[b.public()]), Err(ReleaseError::BadSignature));
        assert_eq!(Release::verify(text.as_bytes(), &[]), Err(ReleaseError::BadSignature));
        let same = ReleaseSigningKey::from_base64(&a.to_base64()).unwrap();
        assert_eq!(same.public(), ReleaseKey::from_base64(&a.public().to_base64()).unwrap());
    }

    #[test]
    fn any_changed_byte_is_refused() {
        let k = ReleaseSigningKey::generate(&mut OsRandom).unwrap();
        let good = release().sign(&k).unwrap().into_bytes();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(Release::verify(&bad, &[k.public()]).is_err(), "byte {i}");
            assert!(Release::verify(&good[..i], &[k.public()]).is_err(), "cut at {i}");
        }
        // Text added before or after does not count as signed.
        let more = [&good[..], b"version 9.0.0\n"].concat();
        assert!(Release::verify(&more, &[k.public()]).is_err());
    }

    #[test]
    fn later_lines_are_ignored_and_bad_ones_are_not() {
        let k = ReleaseSigningKey::generate(&mut OsRandom).unwrap();
        let sign = |body: &str| format!("{body}signature {}\n", STANDARD.encode(k.0.sign(&message(body)).to_bytes()));
        let read = |body: &str| Release::verify(sign(body).as_bytes(), &[k.public()]);
        assert_eq!(read("overlobby-release 1\nversion 1.2.3\npercent 5\n").unwrap().version, Version(1, 2, 3));
        let hash = "0".repeat(64);
        for bad in [
            "overlobby-release 2\nversion 1.2.3\n".to_owned(),
            "overlobby-release 1\n".to_owned(),
            "overlobby-release 1\nversion 1.2.3\nversion 1.2.4\n".to_owned(),
            format!("overlobby-release 1\nversion 1.2.3\nfile ../x 1 {hash}\n"),
            format!("overlobby-release 1\nversion 1.2.3\nfile x 1 {hash}\nfile x 2 {hash}\n"),
            "overlobby-release 1\nversion 1.2.3\nfile x 1 00\n".to_owned(),
        ] {
            assert!(read(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn versions_are_numbers() {
        let v = |s: &str| s.parse::<Version>();
        assert!(v("0.10.0").unwrap() > v("0.9.9").unwrap());
        for bad in ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.x", "+1.2.3", "1.2.-3", " 1.2.3"] {
            assert!(v(bad).is_err(), "{bad}");
        }
    }
}
