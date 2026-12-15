//! surge-pqnet: bk511 signatures made by a cb-mpc threshold key (4-party and
//! 3-of-4 quorums, variant BK511Schnorr, surgecredit/cb-mpc
//! `surge/schnorr-bk511`) verify under libbkcurves, and fail when altered.
//! Each line of the data file is `pubkey message signature` in hex.

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn cbmpc_threshold_bk511_signatures_verify() {
    let data = include_str!("data/cbmpc_bk511_threshold.txt");
    let mut n = 0;
    for line in data.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (pk, msg, sig) = (hex(f[0]), hex(f[1]), hex(f[2]));
        assert_eq!((pk.len(), msg.len(), sig.len()), (64, 32, 128));
        assert!(rbitcoin_bkcurves::verify(&sig, &pk, &msg), "line {n}");
        let mut bad = sig.clone();
        bad[127] ^= 1;
        assert!(
            !rbitcoin_bkcurves::verify(&bad, &pk, &msg),
            "altered line {n}"
        );
        let mut other = msg.clone();
        other[0] ^= 1;
        assert!(
            !rbitcoin_bkcurves::verify(&sig, &pk, &other),
            "other message line {n}"
        );
        n += 1;
    }
    assert_eq!(n, 7);
}
