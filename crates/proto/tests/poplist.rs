//! Signed PoP list: signing, verification, rotation, rollback, tampering.
#![cfg(feature = "std")]

mod common;

use common::TestRng;
use overlobby_proto::control::PoolAddress;
use overlobby_proto::keys::{KeyError, StaticKeypair};
use overlobby_proto::poplist::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn sample(rng: &mut TestRng, serial: u64) -> PopList {
    let k1 = StaticKeypair::generate(rng).unwrap().public();
    let k2 = StaticKeypair::generate(rng).unwrap().public();
    PopList {
        serial,
        issued_at: 1_765_000_000,
        pops: vec![
            PopEntry {
                id: 1,
                state: PopState::Active,
                static_key: k1,
                name: "fra1".into(),
                region: "eu-central".into(),
                https_host: "fra1.pops.example.net".into(),
                agent_addrs_v4: vec![Ipv4Addr::new(192, 0, 2, 1)],
                agent_addrs_v6: vec![Ipv6Addr::LOCALHOST],
                pool_addrs: vec![PoolAddress {
                    pool_id: 1,
                    addr: Ipv4Addr::new(203, 0, 113, 1),
                }],
                site: String::new(),
            },
            PopEntry {
                id: 2,
                state: PopState::Draining,
                static_key: k2,
                name: "ams1".into(),
                region: "eu-west".into(),
                https_host: "ams1.pops.example.net".into(),
                agent_addrs_v4: vec![Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 3)],
                agent_addrs_v6: vec![],
                pool_addrs: vec![],
                site: String::new(),
            },
        ],
    }
}

#[test]
fn sign_and_verify() {
    let mut rng = TestRng(1);
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    let list = sample(&mut rng, 7);
    let signed = list.sign(&key).unwrap();
    let bytes = signed.to_bytes();
    let back = SignedPopList::from_bytes(&bytes).unwrap();
    assert_eq!(back.verify(&[key.verifying_key()]).unwrap(), list);
    let b64 = SignedPopList::from_base64(&signed.to_base64()).unwrap();
    assert_eq!(b64, signed);
    assert_eq!(list.pop(2).unwrap().name, "ams1");
    assert!(list.pop(9).is_none());
    assert!(PopState::Active.accepts_new_links());
    assert!(!PopState::Draining.accepts_new_links());
    assert!(PopState::Draining.in_mesh());
    assert!(!PopState::Retired.in_mesh());
}

#[test]
fn rotation_accepts_either_trusted_key() {
    let mut rng = TestRng(2);
    let old = PopListSigningKey::generate(&mut rng).unwrap();
    let new = PopListSigningKey::generate(&mut rng).unwrap();
    let trusted = [old.verifying_key(), new.verifying_key()];
    let list = sample(&mut rng, 1);
    assert!(list.sign(&old).unwrap().verify(&trusted).is_ok());
    assert!(list.sign(&new).unwrap().verify(&trusted).is_ok());
    let rogue = PopListSigningKey::generate(&mut rng).unwrap();
    assert_eq!(
        list.sign(&rogue).unwrap().verify(&trusted),
        Err(PopListError::BadSignature)
    );
    assert_eq!(
        list.sign(&old).unwrap().verify(&[]),
        Err(PopListError::BadSignature)
    );
}

#[test]
fn rollback_is_refused() {
    let mut rng = TestRng(3);
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    let vk = [key.verifying_key()];
    let s5 = sample(&mut rng, 5).sign(&key).unwrap();
    assert!(s5.verify_newer(&vk, None).is_ok());
    assert!(s5.verify_newer(&vk, Some(4)).is_ok());
    assert_eq!(
        s5.verify_newer(&vk, Some(5)),
        Err(PopListError::NotNewer {
            offered: 5,
            cached: 5
        })
    );
    assert!(s5.verify_newer(&vk, Some(6)).is_err());
}

#[test]
fn any_tampering_is_detected() {
    let mut rng = TestRng(4);
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    let vk = [key.verifying_key()];
    let bytes = sample(&mut rng, 9).sign(&key).unwrap().to_bytes();
    for i in 0..bytes.len() {
        let mut t = bytes.clone();
        t[i] ^= 0x10;
        let r = SignedPopList::from_bytes(&t).unwrap().verify(&vk);
        assert_eq!(r, Err(PopListError::BadSignature), "byte {i}");
    }
    assert!(SignedPopList::from_bytes(&bytes[..63]).is_err());
}

#[test]
fn invalid_lists_are_not_signed_or_accepted() {
    let mut rng = TestRng(5);
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    let mut l = sample(&mut rng, 1);
    l.pops[1].id = 1;
    assert!(l.sign(&key).is_err());
    let mut l = sample(&mut rng, 1);
    l.pops[0].id = 0;
    assert!(l.sign(&key).is_err());
    let mut l = sample(&mut rng, 1);
    l.pops[1].static_key = l.pops[0].static_key;
    assert!(l.sign(&key).is_err());
    let mut l = sample(&mut rng, 1);
    l.pops[0].name = "x".repeat(300);
    assert!(l.sign(&key).is_err());
}

#[test]
fn forward_compatible_record_extension() {
    // A future signer appends fields to a PoP record, after the site;
    // this version ignores them.
    let mut rng = TestRng(6);
    let mut list = sample(&mut rng, 3);
    list.pops[0].site = "lon".into();
    let body = list.to_body().unwrap();
    // Rebuild the body with 5 extra bytes on the first record.
    let header_len = 4 + 1 + 8 + 8 + 2 + 2;
    let rec_len = u16::from_be_bytes([body[header_len], body[header_len + 1]]) as usize;
    let mut ext = body[..header_len].to_vec();
    ext.extend_from_slice(&((rec_len + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&body[header_len + 2..header_len + 2 + rec_len]);
    ext.extend_from_slice(&[0xee; 5]);
    ext.extend_from_slice(&body[header_len + 2 + rec_len..]);
    assert_eq!(PopList::from_body(&ext).unwrap(), list);
    // A newer format is refused.
    let mut f = body.clone();
    f[4] = 2;
    assert!(PopList::from_body(&f).is_err());
}

#[test]
fn signing_key_text_and_redaction() {
    let mut rng = TestRng(7);
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    let text = key.to_base64();
    let again = PopListSigningKey::from_base64(&text).unwrap();
    assert_eq!(again.verifying_key(), key.verifying_key());
    let dbg = format!("{key:?}");
    assert!(dbg.contains("redacted"));
    assert!(!dbg.contains(text.as_str()));
    let vk = key.verifying_key();
    assert_eq!(PopListVerifyingKey::from_base64(&vk.to_base64()), Ok(vk));
    assert_eq!(vk.fingerprint().to_string().len(), 19);
    assert_eq!(
        PopListVerifyingKey::from_base64("AAAA"),
        Err(KeyError::Length)
    );
}

#[test]
fn sites_are_optional_and_old_readers_can_skip_them() {
    let mut rng = TestRng(9);
    let mut list = sample(&mut rng, 1);
    let without = list.to_body().unwrap();
    assert_eq!(PopList::from_body(&without).unwrap(), list);
    assert!(!list.pops[0].same_site(&list.pops[1]));

    list.pops[0].site = "lon".into();
    let one = list.to_body().unwrap();
    assert!(!list.pops[0].same_site(&list.pops[1]));
    list.pops[1].site = "lon".into();
    let both = list.to_body().unwrap();
    assert_eq!(PopList::from_body(&both).unwrap(), list);
    assert!(list.pops[0].same_site(&list.pops[1]));
    // Only appended inside each record (length byte and 3 letters), where
    // readers from before the field ignore it.
    assert_eq!((one.len(), both.len()), (without.len() + 4, without.len() + 8));
    assert!(both.ends_with(b"\x03lon"));
    assert_eq!(both[..25], without[..25]);

    // Cut off inside the site.
    let mut bad = both.clone();
    let n = bad.len();
    bad[n - 4] = 200;
    assert!(PopList::from_body(&bad).is_err());
}
