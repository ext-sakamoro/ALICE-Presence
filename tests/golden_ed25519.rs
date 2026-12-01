//! Golden Ed25519 values for the presence proof
//!
//! The expected bytes come from an implementation of RFC 8032 written from the
//! RFC (integers modulo p, no curve library), itself checked against RFC 8032
//! section 7.1 TEST 1 and TEST 2. They pin the key derivation, the signed
//! message layout and which error each kind of bad input gives, so a change of
//! the signature library shows here when it changes any of them.
//!
//! Author: Moroya Sakamoto

use alice_presence::{Challenge, ChallengeProof, Identity, ProofError};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N, "golden of another length");
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

struct Golden {
    seed: u8,
    challenge: u8,
    transcript: Vec<u8>,
    public_key: &'static str,
    signature: &'static str,
    /// the same signature with the group order added to S
    unreduced: &'static str,
}

fn goldens() -> Vec<Golden> {
    vec![
        Golden {
            seed: 0xA1,
            challenge: 9,
            transcript: b"transcript".to_vec(),
            public_key: "bc7cbcb5636375fa1d82434d466724d92377f53b980695dd49d26d0ce12205a5",
            signature: concat!(
                "1b04c7ce93fc0d0300f047f7634a9e4bf9aa2a46609906554f66f857fb691880",
                "04ea51e036e4f51a7df7ec1f9a887b2286e3514cd720a2cd25ce0f11d104ea0e"
            ),
            unreduced: concat!(
                "1b04c7ce93fc0d0300f047f7634a9e4bf9aa2a46609906554f66f857fb691880",
                "f1bd473d514708735394e4c278825a3786e3514cd720a2cd25ce0f11d104ea1e"
            ),
        },
        Golden {
            seed: 0xB0,
            challenge: 4,
            transcript: Vec::new(),
            public_key: "705fbac01f5519899f437bc42e40255ae9ab54bff00de3433af7d687d9e71ad5",
            signature: concat!(
                "2bc14859eb730abf8643138f709ca036964ef97d6415791deed23e8f8b2ec514",
                "4214e68a3d938a281c683ae31b3265fa30459b74104c48a144e821155223380f"
            ),
            unreduced: concat!(
                "2bc14859eb730abf8643138f709ca036964ef97d6415791deed23e8f8b2ec514",
                "2fe8dbe757f69c80f2043286fa2b440f31459b74104c48a144e821155223381f"
            ),
        },
        Golden {
            seed: 0x4A,
            challenge: 255,
            transcript: (0..=255).collect(),
            public_key: "353c8a7feeca38b2c4536e0bd2586fdb18d070e50e059f1d43f8bfefb97a7ce1",
            signature: concat!(
                "9008ea086b98b33fa6c8f40842f3567a4d9b38cc550ae99f4495cf17fe587140",
                "fba50538558ca839044fd8fe9314b6b50d0f54f1274a9ddc745dc5812678980f"
            ),
            unreduced: concat!(
                "9008ea086b98b33fa6c8f40842f3567a4d9b38cc550ae99f4495cf17fe587140",
                "e879fb946fefba91daebcfa1720e95ca0d0f54f1274a9ddc745dc5812678981f"
            ),
        },
    ]
}

/// `true` when `proof.verify` gives exactly `want`.
fn verifies_as(proof: &ChallengeProof, transcript: &[u8], want: Result<(), ProofError>) -> bool {
    proof.verify(&proof.challenge, transcript) == want
}

#[test]
fn rfc8032_public_keys() {
    // RFC 8032 section 7.1, TEST 1 and TEST 2
    for (seed, key) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
    ] {
        assert_eq!(Identity::from_seed(bytes(seed)).public_key(), bytes(key));
    }
}

#[test]
fn proofs_have_the_golden_bytes() {
    for g in goldens() {
        let me = Identity::from_seed([g.seed; 32]);
        let challenge = Challenge::from_seed([g.challenge; 32]);
        let proof = ChallengeProof::prove(&me, challenge, &g.transcript);
        assert_eq!(proof.public_key, bytes(g.public_key));
        assert_eq!(proof.signature, bytes(g.signature));
        assert!(verifies_as(&proof, &g.transcript, Ok(())));
    }
}

#[test]
fn golden_bytes_verify_without_the_private_key() {
    for g in goldens() {
        let proof = ChallengeProof {
            public_key: bytes(g.public_key),
            challenge: Challenge::from_seed([g.challenge; 32]),
            signature: bytes(g.signature),
        };
        assert!(verifies_as(&proof, &g.transcript, Ok(())));
    }
}

#[test]
fn an_unreduced_s_is_an_invalid_signature() {
    for g in goldens() {
        let proof = ChallengeProof {
            public_key: bytes(g.public_key),
            challenge: Challenge::from_seed([g.challenge; 32]),
            signature: bytes(g.unreduced),
        };
        assert!(verifies_as(
            &proof,
            &g.transcript,
            Err(ProofError::InvalidSignature)
        ));
    }
}

#[test]
fn every_flipped_signature_bit_is_an_invalid_signature() {
    let g = &goldens()[0];
    let mut compared = 0;
    for bit in 0..512 {
        let mut signature: [u8; 64] = bytes(g.signature);
        signature[bit / 8] ^= 1 << (bit % 8);
        let proof = ChallengeProof {
            public_key: bytes(g.public_key),
            challenge: Challenge::from_seed([g.challenge; 32]),
            signature,
        };
        assert!(
            verifies_as(&proof, &g.transcript, Err(ProofError::InvalidSignature)),
            "bit {bit}"
        );
        compared += 1;
    }
    assert_eq!(compared, 512);
}

#[test]
fn a_small_order_key_is_an_invalid_key() {
    // the identity point as the key with R = B, S = 1: S*B = R + k*A holds for
    // every message, so a check without the small-order rule accepts it
    let mut public_key = [0u8; 32];
    public_key[0] = 1;
    let mut signature = [0u8; 64];
    signature[0] = 0x58;
    signature[1..32].fill(0x66);
    signature[32] = 1;
    let proof = ChallengeProof {
        public_key,
        challenge: Challenge::from_seed([9; 32]),
        signature,
    };
    for transcript in [&b""[..], b"one", b"another"] {
        assert!(verifies_as(
            &proof,
            transcript,
            Err(ProofError::InvalidPublicKey)
        ));
    }
}

#[test]
fn bytes_that_are_no_point_are_an_invalid_key() {
    // y = 2 has no x on the curve
    let mut public_key = [0u8; 32];
    public_key[0] = 2;
    let g = &goldens()[0];
    let proof = ChallengeProof {
        public_key,
        challenge: Challenge::from_seed([g.challenge; 32]),
        signature: bytes(g.signature),
    };
    assert!(verifies_as(
        &proof,
        &g.transcript,
        Err(ProofError::InvalidPublicKey)
    ));
}

#[test]
fn a_non_canonical_key_is_an_invalid_key() {
    // y = p + 3: the point y = 3 (on the curve, not of small order) written with
    // an unreduced y
    let mut public_key = [0xffu8; 32];
    public_key[0] = 0xf0;
    public_key[31] = 0x7f;
    let g = &goldens()[0];
    let proof = ChallengeProof {
        public_key,
        challenge: Challenge::from_seed([g.challenge; 32]),
        signature: bytes(g.signature),
    };
    assert!(verifies_as(
        &proof,
        &g.transcript,
        Err(ProofError::InvalidPublicKey)
    ));
}

#[test]
fn a_small_order_r_under_an_ordinary_key_is_an_invalid_signature() {
    // R is the identity point and S = k * a over the signed message of the first
    // golden: S*B = R + k*A holds, so a check that is not the strict one accepts it
    let g = &goldens()[0];
    let challenge = Challenge::from_seed([g.challenge; 32]);
    let signature: [u8; 64] = bytes(concat!(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "b6b2ef364e0fbb0715ee7f96be0b17066cda590058887a46b1d78e9cc4657c04"
    ));

    let mut message = alice_presence::identity::SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(&[g.challenge; 32]);
    message.extend_from_slice(&g.transcript);
    let key = alice_sign::PublicKey::from_bytes(&bytes(g.public_key)).expect("an ordinary key");
    assert!(
        key.verify(&message, &alice_sign::Signature(signature)),
        "the check that is not strict accepts this signature"
    );

    let proof = ChallengeProof {
        public_key: bytes(g.public_key),
        challenge,
        signature,
    };
    assert!(verifies_as(
        &proof,
        &g.transcript,
        Err(ProofError::InvalidSignature)
    ));
}
