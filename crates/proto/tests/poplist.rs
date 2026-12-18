//! Signed PoP list: signing, verification, rotation, rollback, tampering.
#![cfg(feature = "std")]

mod common;

use common::TestRng;
use overlobby_proto::control::PoolAddress;
use overlobby_proto::keys::{KeyError, PublicKey, StaticKeypair};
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
        extensions: Extensions::default(),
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

fn worlds() -> Worlds {
    Worlds {
        gate_host: "gate.example.net".into(),
        storage_host: "store.example.net:8443".into(),
        gate_keys: vec![PublicKey::from_bytes([0x51; 32]), PublicKey::from_bytes([0x52; 32])],
    }
}

/// Offset of `ext_len` in a body.
const EXT_AT: usize = 4 + 1 + 8 + 8;

/// `body` with its extension bytes replaced by `ext`.
fn with_ext(body: &[u8], ext: &[u8]) -> Vec<u8> {
    let old = u16::from_be_bytes([body[EXT_AT], body[EXT_AT + 1]]) as usize;
    let mut out = body[..EXT_AT].to_vec();
    out.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    out.extend_from_slice(ext);
    out.extend_from_slice(&body[EXT_AT + 2 + old..]);
    out
}

fn worlds_value(gate: &[u8], storage: &[u8], keys: &[[u8; 32]]) -> Vec<u8> {
    let mut v = vec![gate.len() as u8];
    v.extend_from_slice(gate);
    v.push(storage.len() as u8);
    v.extend_from_slice(storage);
    v.push(keys.len() as u8);
    for k in keys {
        v.extend_from_slice(k);
    }
    v
}

fn item(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
    v
}

#[test]
fn worlds_round_trip_and_sign() {
    let mut rng = TestRng(10);
    let plain = sample(&mut rng, 4);
    assert_eq!(plain.worlds(), None);
    let mut list = plain.clone();
    list.extensions.worlds = Some(worlds());
    let body = list.to_body().unwrap();
    let back = PopList::from_body(&body).unwrap();
    assert_eq!(back, list);
    assert_eq!(back.worlds(), Some(&worlds()));
    // The item is exactly where the format says, and nothing else moved.
    let value = worlds_value(
        b"gate.example.net",
        b"store.example.net:8443",
        &[[0x51; 32], [0x52; 32]],
    );
    assert_eq!(body, with_ext(&plain.to_body().unwrap(), &item(1, &value)));
    // One key is enough.
    list.extensions.worlds.as_mut().unwrap().gate_keys.truncate(1);
    assert_eq!(PopList::from_body(&list.to_body().unwrap()).unwrap(), list);
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    let signed = list.sign(&key).unwrap();
    assert_eq!(signed.verify(&[key.verifying_key()]).unwrap(), list);
}

#[test]
fn unknown_extension_items_are_kept_and_written_back() {
    let mut rng = TestRng(11);
    let plain = sample(&mut rng, 4);
    let value = worlds_value(b"g", b"s", &[[1; 32]]);
    // Out of order on the wire, with an empty one.
    let mut ext = item(9, b"later");
    ext.extend(item(1, &value));
    ext.extend(item(0, b""));
    let body = with_ext(&plain.to_body().unwrap(), &ext);
    let list = PopList::from_body(&body).unwrap();
    assert_eq!(
        list.extensions.unknown,
        vec![
            ExtItem { tag: 0, value: vec![] },
            ExtItem { tag: 9, value: b"later".to_vec() }
        ]
    );
    assert_eq!(list.worlds().unwrap().gate_host, "g");
    // Written back in tag order.
    let mut sorted = item(0, b"");
    sorted.extend(item(1, &value));
    sorted.extend(item(9, b"later"));
    assert_eq!(list.to_body().unwrap(), with_ext(&body, &sorted));
    // An unknown item may not use a known tag or repeat one.
    let mut bad = list.clone();
    bad.extensions.unknown.push(ExtItem { tag: 1, value: vec![] });
    assert!(bad.to_body().is_err());
    let mut bad = list.clone();
    bad.extensions.unknown.push(ExtItem { tag: 9, value: vec![] });
    assert!(bad.to_body().is_err());
    // Too long for ext_len.
    let mut bad = list;
    bad.extensions.unknown = vec![ExtItem { tag: 7, value: vec![0; 65_533] }];
    assert!(bad.to_body().is_err());
}

#[test]
fn appended_world_fields_are_ignored() {
    let mut rng = TestRng(12);
    let plain = sample(&mut rng, 4);
    let mut value = worlds_value(b"g", b"s:444", &[[1; 32]]);
    value.extend_from_slice(&[0xee; 7]);
    let list = PopList::from_body(&with_ext(&plain.to_body().unwrap(), &item(1, &value))).unwrap();
    assert_eq!(
        list.worlds(),
        Some(&Worlds {
            gate_host: "g".into(),
            storage_host: "s:444".into(),
            gate_keys: vec![PublicKey::from_bytes([1; 32])],
        })
    );
}

#[test]
fn malformed_extensions_leave_the_pops_and_no_worlds() {
    let mut rng = TestRng(13);
    let plain = sample(&mut rng, 4);
    let base = plain.to_body().unwrap();
    let good = worlds_value(b"g", b"s", &[[1; 32]]);
    assert!(PopList::from_body(&with_ext(&base, &item(1, &good))).is_ok());
    let three = worlds_value(b"g", b"s", &[[1; 32], [2; 32], [3; 32]]);
    let mut bad_utf8 = good.clone();
    bad_utf8[1] = 0xff;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("no keys", item(1, &worlds_value(b"g", b"s", &[]))),
        ("three keys", item(1, &three)),
        ("empty gate", item(1, &worlds_value(b"", b"s", &[[1; 32]]))),
        ("empty storage", item(1, &worlds_value(b"g", b"", &[[1; 32]]))),
        ("not UTF-8", item(1, &bad_utf8)),
        ("key cut short", item(1, &good[..good.len() - 1])),
        ("count missing", item(1, &good[..4])),
        ("empty value", item(1, b"")),
        ("repeated", [item(1, &good), item(1, &good)].concat()),
        ("repeated unknown", [item(5, b""), item(5, b"")].concat()),
        // The item says it is longer than the extension bytes.
        ("item past ext_len", item(1, &good)[..good.len() + 2].to_vec()),
        ("half a header", vec![1, 0]),
        ("string length past the item", {
            let mut v = good.clone();
            v[0] = 200;
            item(1, &v)
        }),
    ];
    let key = PopListSigningKey::generate(&mut rng).unwrap();
    for (what, ext) in cases {
        let body = with_ext(&base, &ext);
        let list = PopList::from_body(&body).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(list.pops, plain.pops, "{what}");
        assert_eq!(list.worlds(), None, "{what}");
        assert!(list.extensions.malformed, "{what}");
        assert!(list.extensions.unknown.is_empty(), "{what}");
        // Correctly signed, it verifies all the same.
        let mut signed = body.clone();
        signed.extend_from_slice(&sign_body(&key, &body));
        let verified = SignedPopList::from_bytes(&signed).unwrap().verify(&[key.verifying_key()]);
        assert_eq!(verified.unwrap(), list, "{what}");
        // It can't be written again: the bytes it had are lost.
        assert!(list.to_body().is_err(), "{what}");
    }
    assert!(!PopList::from_body(&base).unwrap().extensions.malformed);
    // ext_len past the end of the body: the PoPs can't be found either.
    let mut body = base.clone();
    body[EXT_AT] = 0xff;
    assert!(PopList::from_body(&body).is_err());
    // And a signer does not write them.
    let mut list = sample(&mut rng, 4);
    for w in [
        Worlds { gate_keys: vec![], ..worlds() },
        Worlds { gate_keys: vec![PublicKey::from_bytes([1; 32]); 3], ..worlds() },
        Worlds { gate_host: String::new(), ..worlds() },
        Worlds { storage_host: "x".repeat(256), ..worlds() },
    ] {
        list.extensions.worlds = Some(w);
        assert!(list.to_body().is_err());
    }
}

/// A signature over `body` as [`PopList::sign`] makes it, for bodies that
/// signer would not write.
fn sign_body(key: &PopListSigningKey, body: &[u8]) -> [u8; 64] {
    use base64::Engine;
    use ed25519_dalek::Signer;
    let seed = base64::engine::general_purpose::STANDARD.decode(key.to_base64().as_str()).unwrap();
    let k = ed25519_dalek::SigningKey::from_bytes(&seed.try_into().unwrap());
    k.sign(&[SIGNING_CONTEXT, body].concat()).to_bytes()
}
