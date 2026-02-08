use sha2::{Digest, Sha256};

#[allow(dead_code)]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut sha256 = Sha256::new();
    sha256.update(data);
    sha256.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash256() {

        let data = b"hello world";
        let result = sha256(data);
        // 256bit -> 32byte -> hex 64 chars
        let expected_hex = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        let hex = result.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        assert_eq!(hex, expected_hex);
    }

    #[test]
    fn hash_is_not_authenticate() {
        let message = b"hello world";
        let digest = sha256(message);

        assert_eq!(digest, sha256(message));

        // SHA-256 は公開されたアルゴリズムで「鍵」を持たないため、攻撃者も正しいハッシュ値を計算できる
        // したがって、ハッシュ値だけではメッセージの真正性を保証できない -> HMAC, AEAD を使う必要がある
        let attacker_message = b"see you!";
        let attacker_digest = sha256(attacker_message);

        assert_eq!(attacker_digest, sha256(attacker_message));
    }

    // 今回使ったSHA-256の実装は内部状態を取得することができないため伸長攻撃のデモはできない


}
