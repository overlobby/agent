//! Cross-checks the MAC against an independent SipHash-2-4 implementation
//! (the `siphasher` crate, dev-dependency only), on random keys and inputs.

mod common;

use common::TestRng;
use overlobby_proto::envelope::Header;
use overlobby_proto::mac::{self, SipHash24};
use overlobby_proto::MAX_DATAGRAM_LEN;
use siphasher::sip::SipHasher24 as Reference;

/// Matches an independent crate on 10,000 random inputs of
/// 0 to 1500 bytes.
#[test]
fn siphash24_matches_siphasher_on_random_inputs() {
    let mut rng = TestRng(0x5157);
    for _ in 0..10_000 {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let len = rng.below(1501) as usize;
        let data = rng.bytes(len);
        assert_eq!(
            mac::siphash24(&key, &data),
            Reference::new_with_key(&key).hash(&data),
            "len {len}"
        );
    }
}

/// The word API used by XDP, fed by hand, matches too.
#[test]
fn word_api_matches_siphasher() {
    let mut rng = TestRng(77);
    for len in 0..300 {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let data = rng.bytes(len);
        let mut st = SipHash24::new(&key);
        let words = len / 8;
        for i in 0..words {
            st.compress_bytes(data[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let tail = if len >= 8 {
            let last8 = u64::from_le_bytes(data[len - 8..].try_into().unwrap());
            mac::tail_from_last8(last8, len % 8)
        } else {
            let mut t = [0u8; 8];
            t[..len].copy_from_slice(&data);
            u64::from_le_bytes(t)
        };
        assert_eq!(
            st.finish(tail, len),
            Reference::new_with_key(&key).hash(&data)
        );
    }
}

/// The envelope MAC equals the reference SipHash over "packet with the MAC
/// field zeroed", for random packets of every length.
#[test]
fn envelope_mac_matches_reference_definition() {
    let mut rng = TestRng(1234);
    for _ in 0..5_000 {
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let plen = rng.below((MAX_DATAGRAM_LEN - Header::LEN + 1) as u64) as usize;
        let pkt = rng.bytes(Header::LEN + plen);
        let clen = mac::covered_len(plen);
        let mut input = pkt[..clen].to_vec();
        input[20..28].fill(0);
        if mac::MIXES_PAYLOAD_LEN {
            input[20..24].copy_from_slice(&(plen as u32).to_be_bytes());
        }
        assert_eq!(
            mac::compute(&key, &pkt).unwrap(),
            Reference::new_with_key(&key).hash(&input).to_le_bytes()
        );
    }
}
