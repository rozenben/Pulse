use super::*;
use crate::encoding::b64url_encode;
use crate::enrollment::{tagged_key, DeviceMetadata, E2eeKeys, Platform, SignedPrekey};
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde_json::json;

use crate::ids::{IdKind, PulseId};
use std::ops::Deref;
use std::sync::LazyLock;

fn id(kind: IdKind, n: u8) -> String {
    PulseId::from_parts(kind, 1_767_225_600_000, [n; 10]).to_wire()
}
static USER: LazyLock<String> = LazyLock::new(|| id(IdKind::User, 0));
static OTHER_USER: LazyLock<String> = LazyLock::new(|| id(IdKind::User, 1));
fn cred_id(n: u8) -> String {
    id(IdKind::Credential, n)
}
fn dev_id(n: u8) -> String {
    id(IdKind::Device, n)
}

struct Key {
    sk: SigningKey,
    id: String,
    spki: String,
}

fn key(n: u8) -> Key {
    let sk = SigningKey::random(&mut OsRng);
    let spki = b64url_encode(&sig::public_key_to_spki(sk.verifying_key()));
    Key {
        sk,
        id: cred_id(n),
        spki,
    }
}

fn identity(n: u8) -> String {
    tagged_key("ed25519", &[n; 32])
}

fn binding(k: &Key, n: u8) -> EnrollmentBinding {
    EnrollmentBinding {
        v: 1,
        enrollment_challenge: b64url_encode(&[7u8; 32]),
        platform: Platform::IosSe,
        credential_public_key: k.spki.clone(),
        e2ee: E2eeKeys {
            identity_key: identity(n),
            signed_prekey: SignedPrekey {
                key_id: 1,
                public: tagged_key("x25519", &[n; 32]),
                signature: b64url_encode(&[0u8; 64]),
            },
            mls_signature_key: identity(n),
        },
        device: DeviceMetadata {
            model: "sim".into(),
            os_version: "1".into(),
            app_version: "1".into(),
            name: "phone".into(),
        },
        dpop_jkt: b64url_encode(&[9u8; 32]),
    }
}

struct Builder {
    items: Vec<LedgerItem>,
    prev: Sha256Hash,
}

impl Builder {
    fn new() -> Self {
        Builder {
            items: vec![],
            prev: GENESIS_PREV_HASH,
        }
    }
    fn base(&self, event: LedgerEvent, cred: &str) -> LedgerEntry {
        LedgerEntry {
            v: 1,
            user_id: USER.to_string(),
            seq: self.items.len() as u64 + 1,
            event,
            credential_id: cred.into(),
            device_id: None,
            role: None,
            public_key: None,
            identity_key: None,
            prev_hash: self.prev.to_wire(),
            signer_credential_id: None,
            auth: None,
            ts: 1_767_225_600_000 + self.items.len() as i64,
        }
    }
    fn push(&mut self, e: LedgerEntry, signature: Option<Vec<u8>>, auth_doc: Option<Value>) {
        let h = e.entry_hash();
        self.items.push(LedgerItem {
            entry: serde_json::to_value(&e).unwrap(),
            entry_hash: h.to_wire(),
            signature: signature.map(|s| b64url_encode(&s)),
            auth_doc,
        });
        self.prev = h;
    }
    fn introduce(&mut self, event: LedgerEvent, k: &Key, n: u8, role: Role) -> LedgerEntry {
        let mut e = self.base(event, &k.id);
        e.device_id = Some(dev_id(n));
        e.role = Some(role);
        e.public_key = Some(k.spki.clone());
        e.identity_key = Some(identity(n));
        e
    }
    fn self_signed(&mut self, event: LedgerEvent, k: &Key, n: u8) {
        let mut e = self.introduce(event, k, n, Role::Primary);
        let b = binding(k, n);
        let d = b.digest();
        e.signer_credential_id = Some(k.id.clone());
        e.auth = Some(EntryAuth {
            kind: AuthKind::EnrollBinding,
            digest: d.to_wire(),
        });
        let s = sig::sign_prehash(&k.sk, d.as_bytes());
        self.push(e, Some(s), Some(serde_json::to_value(&b).unwrap()));
    }
    fn mgmt_signed(&mut self, e: LedgerEntry, signer: &Key, mgmt: &str) {
        let doc = self.approval_doc(&e, signer, mgmt, "lnk_test");
        self.mgmt_signed_doc(e, signer, doc);
    }
    fn approval_doc(&self, e: &LedgerEntry, signer: &Key, mgmt: &str, link: &str) -> Value {
        let h = |v: Value| Sha256Hash::of(&jcs::canonicalize(&v).unwrap()).to_wire();
        let (target, ch) = match e.event {
            LedgerEvent::Add | LedgerEvent::Promote => {
                let pk = e.public_key.clone().unwrap_or_else(|| {
                    let it = self.items.iter().find(|i| {
                        i.entry["credential_id"] == json!(e.credential_id)
                            && i.entry.get("public_key").is_some()
                    });
                    it.unwrap().entry["public_key"]
                        .as_str()
                        .unwrap()
                        .to_string()
                });
                let spki = b64url_decode(&pk).unwrap();
                (
                    json!({"type":"link_session","id":link}),
                    h(
                        json!({"link_session_id":link,"kind":"SIGNING","role":serde_json::to_value(e.role.unwrap()).unwrap(),
                          "key_hash":Sha256Hash::of(&spki).to_wire()}),
                    ),
                )
            }
            _ => {
                let d = e.device_id.clone().unwrap_or_default();
                (json!({"type":"device","id":d}), h(json!({"device_id":d})))
            }
        };
        json!({"v":1,"mgmt_type":mgmt,"actor_id":USER.deref(),"credential_id":signer.id,
               "target":target,"content_hash":ch})
    }
    fn mgmt_signed_doc(&mut self, mut e: LedgerEntry, signer: &Key, doc: Value) {
        let d = domain_digest(DOMAIN_ACTION_ASSERTION, &jcs::canonicalize(&doc).unwrap());
        e.signer_credential_id = Some(signer.id.clone());
        e.auth = Some(EntryAuth {
            kind: AuthKind::MgmtAssertion,
            digest: d.to_wire(),
        });
        let s = sig::sign_prehash(&signer.sk, d.as_bytes());
        self.push(e, Some(s), Some(doc));
    }
}

fn genesis() -> (Builder, Key) {
    let mut b = Builder::new();
    let k = key(1);
    b.self_signed(LedgerEvent::Add, &k, 1);
    (b, k)
}

#[test]
fn genesis_verifies() {
    let (b, k) = genesis();
    let v = verify_ledger(&USER, &b.items).unwrap();
    assert_eq!(v.length, 1);
    assert_eq!(v.head, b.prev.to_wire());
    let c = v.credential(&k.id).unwrap();
    assert!(c.is_live());
    assert_eq!(c.role, Role::Primary);
    assert_eq!(
        v.segments,
        vec![Segment {
            index: 0,
            start_seq: 1,
            end_seq: 1
        }]
    );
}

#[test]
fn full_lifecycle_with_reset() {
    let (mut b, p) = genesis();
    let l = key(2);
    let e = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    b.mgmt_signed(e, &p, "DEVICE_LINK");
    let e = b.base(LedgerEvent::Promote, &l.id);
    let mut e = e;
    e.role = Some(Role::Primary);
    b.mgmt_signed(e, &p, "PRIMARY_TRANSFER");
    let e = b.base(LedgerEvent::Revoke, &p.id);
    b.push(e, None, None); // server-initiated revoke
    let r = key(3);
    b.self_signed(LedgerEvent::RecoveryReset, &r, 3);
    let v = verify_ledger(&USER, &b.items).unwrap();
    assert_eq!(v.length, 5);
    assert_eq!(v.segments.len(), 2);
    assert_eq!(v.segments[1].start_seq, 5);
    assert!(!v.credential(&p.id).unwrap().is_live());
    assert_eq!(
        v.credential(&l.id).unwrap().ended_by,
        Some(LedgerEvent::RecoveryReset)
    );
    assert!(v.credential(&r.id).unwrap().is_live());
    assert_eq!(v.credential(&r.id).unwrap().segment, 1);
}

#[test]
fn tampered_entry_breaks_verification() {
    let (mut b, p) = genesis();
    let l = key(2);
    let e = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    b.mgmt_signed(e, &p, "DEVICE_LINK");
    // Change the role of the linked credential without rehashing.
    let mut t = b.items.clone();
    t[1].entry["role"] = json!("PRIMARY");
    assert!(matches!(
        verify_ledger(&USER, &t),
        Err(CoreError::LedgerInvalid(_))
    ));
    // Rehash the tampered entry: now the next link / signature breaks.
    let mut t = b.items.clone();
    t[0].entry["device_id"] = json!(dev_id(9));
    let e0: LedgerEntry = serde_json::from_value(t[0].entry.clone()).unwrap();
    t[0].entry_hash = e0.entry_hash().to_wire();
    assert!(verify_ledger(&USER, &t).is_err());
    // Truncate from the front, reorder, wrong user.
    assert!(verify_ledger(&USER, &b.items[1..]).is_err());
    let rev: Vec<_> = b.items.iter().rev().cloned().collect();
    assert!(verify_ledger(&USER, &rev).is_err());
    assert!(verify_ledger(&OTHER_USER, &b.items).is_err());
    // Extra unknown field.
    let mut t = b.items.clone();
    t[0].entry["extra"] = json!(1);
    assert!(verify_ledger(&USER, &t).is_err());
}

#[test]
fn unsigned_add_and_foreign_signer_rejected() {
    let (mut b, _p) = genesis();
    let l = key(2);
    let e = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    let mut ok = Builder {
        items: b.items.clone(),
        prev: b.prev,
    };
    ok.push(e.clone(), None, None);
    assert!(verify_ledger(&USER, &ok.items).is_err());
    // Signed by a key that is not in the ledger.
    let stranger = key(5);
    b.mgmt_signed(e, &stranger, "DEVICE_LINK");
    assert!(verify_ledger(&USER, &b.items).is_err());
}

#[test]
fn wrong_mgmt_type_and_revoked_signer_rejected() {
    let (b0, p) = genesis();
    let l = key(2);
    let mut b = Builder {
        items: b0.items.clone(),
        prev: b0.prev,
    };
    let e = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    b.mgmt_signed(e, &p, "UNFREEZE");
    assert!(verify_ledger(&USER, &b.items).is_err());

    let mut b = Builder {
        items: b0.items.clone(),
        prev: b0.prev,
    };
    let e = b.base(LedgerEvent::Revoke, &p.id);
    b.push(e, None, None);
    let e = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    b.mgmt_signed(e, &p, "DEVICE_LINK");
    assert!(verify_ledger(&USER, &b.items).is_err());
}

#[test]
fn genesis_must_be_bound_primary() {
    let mut b = Builder::new();
    let k = key(1);
    let mut e = b.introduce(LedgerEvent::Add, &k, 1, Role::Primary);
    let bd = binding(&k, 1);
    let d = bd.digest();
    e.signer_credential_id = Some(k.id.clone());
    e.auth = Some(EntryAuth {
        kind: AuthKind::EnrollBinding,
        digest: d.to_wire(),
    });
    // Signature by another key.
    let other = key(2);
    b.push(
        e.clone(),
        Some(sig::sign_prehash(&other.sk, d.as_bytes())),
        Some(serde_json::to_value(&bd).unwrap()),
    );
    assert!(verify_ledger(&USER, &b.items).is_err());
    // Binding of a different identity key.
    let mut b = Builder::new();
    let mut e2 = e.clone();
    e2.identity_key = Some(identity(4));
    b.push(
        e2,
        Some(sig::sign_prehash(&k.sk, d.as_bytes())),
        Some(serde_json::to_value(&bd).unwrap()),
    );
    assert!(verify_ledger(&USER, &b.items).is_err());
    // High-S signature.
    let mut b = Builder::new();
    let s = sig::flip_s(&sig::sign_prehash(&k.sk, d.as_bytes())).unwrap();
    b.push(e, Some(s), Some(serde_json::to_value(&bd).unwrap()));
    assert!(verify_ledger(&USER, &b.items).is_err());
}

#[test]
fn credentials_response_cross_check() {
    let (b, k) = genesis();
    let ok = json!({"user_id": USER.deref(), "ledger": b.items,
        "credentials": [{"credential_id": k.id, "public_key": k.spki, "role": "PRIMARY", "status": "PROBATION"}]});
    verify_credentials_response(&ok).unwrap();
    let other = key(2);
    let bad = json!({"user_id": USER.deref(), "ledger": b.items,
        "credentials": [{"credential_id": k.id, "public_key": other.spki, "role": "PRIMARY", "status": "ACTIVE"}]});
    assert!(verify_credentials_response(&bad).is_err());
    let unknown = json!({"user_id": USER.deref(), "ledger": b.items,
        "credentials": [{"credential_id": other.id, "public_key": other.spki, "role": "LINKED", "status": "ACTIVE"}]});
    assert!(verify_credentials_response(&unknown).is_err());
}

#[test]
fn approval_bound_to_key_and_single_use() {
    let (b0, p) = genesis();
    let l = key(2);
    let m = key(3);
    // Swap the public key: the approval covered l's key, entry carries m's.
    let mut b = Builder {
        items: b0.items.clone(),
        prev: b0.prev,
    };
    let good = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    let doc = b.approval_doc(&good, &p, "DEVICE_LINK", "lnk_a");
    let mut swapped = good.clone();
    swapped.public_key = Some(m.spki.clone());
    b.mgmt_signed_doc(swapped, &p, doc.clone());
    assert!(verify_ledger(&USER, &b.items).is_err());
    // Role tampering is caught the same way.
    let mut b = Builder {
        items: b0.items.clone(),
        prev: b0.prev,
    };
    let mut prim = good.clone();
    prim.role = Some(Role::Primary);
    b.mgmt_signed_doc(prim, &p, doc.clone());
    assert!(verify_ledger(&USER, &b.items).is_err());
    // Reusing one link approval for a second ADD fails.
    let mut b = Builder {
        items: b0.items.clone(),
        prev: b0.prev,
    };
    b.mgmt_signed_doc(good.clone(), &p, doc.clone());
    assert!(verify_ledger(&USER, &b.items).is_ok());
    let mut again = b.introduce(LedgerEvent::Add, &l, 4, Role::Linked);
    again.credential_id = id(IdKind::Credential, 44);
    b.mgmt_signed_doc(again, &p, doc);
    assert!(verify_ledger(&USER, &b.items).is_err());
}

#[test]
fn revoke_bound_to_device() {
    let (mut b, p) = genesis();
    let l = key(2);
    let e = b.introduce(LedgerEvent::Add, &l, 2, Role::Linked);
    b.mgmt_signed(e, &p, "DEVICE_LINK");
    let mut r = b.base(LedgerEvent::Revoke, &l.id);
    r.device_id = Some(dev_id(2));
    let mut wrong = r.clone();
    wrong.device_id = Some(dev_id(7));
    let doc = b.approval_doc(&wrong, &p, "DEVICE_REVOKE", "");
    let mut bad = Builder {
        items: b.items.clone(),
        prev: b.prev,
    };
    bad.mgmt_signed_doc(r.clone(), &p, doc);
    assert!(verify_ledger(&USER, &bad.items).is_err());
    b.mgmt_signed(r, &p, "DEVICE_REVOKE");
    assert!(verify_ledger(&USER, &b.items).is_ok());
}
