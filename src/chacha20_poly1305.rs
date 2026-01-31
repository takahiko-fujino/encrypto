use std::io::{Error, ErrorKind};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce, Key
};

#[allow(dead_code)]
pub fn chacha20poly1305_encrypt(plaintext: &[u8], nonce: &Nonce, key: &Key) -> Result<Vec<u8>, Error> {
    let cipher = ChaCha20Poly1305::new(key);
    cipher.encrypt(nonce, plaintext)
        .map_err(|e| Error::new(ErrorKind::Other, format!("encrypto failure{:?}", e)))
}

#[allow(dead_code)]
pub fn chacha20poly1305_decrypt(ciphertext: &[u8], nonce: &Nonce, key: &Key) -> Result<Vec<u8>, Error> {
    let cipher = ChaCha20Poly1305::new(key);
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| Error::new(ErrorKind::Other, format!("decrypt failure{:?}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::xor_truncate;

    #[test]
    fn chacha20poly1305_encryption_decryption() {
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).expect("getrandom failed");
        let key = Key::try_from(&key_bytes[..]).expect("invalid key length");

        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("getrandom failed");
        let nonce = Nonce::try_from(&nonce_bytes[..]).expect("invalid nonce length");

        let data = b"plaintext message";
        let ciphertext = chacha20poly1305_encrypt(data, &nonce, &key).expect("encryption failed");
        let plaintext = chacha20poly1305_decrypt(&ciphertext, &nonce, &key).expect("decryption failed");
        assert_eq!(plaintext, data);
    }

    #[test]
    fn invalid_key() {
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).expect("getrandom failed");
        let key = Key::try_from(&key_bytes[..]).expect("invalid key length");

        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("getrandom failed");
        let nonce = Nonce::try_from(&nonce_bytes[..]).expect("invalid nonce length");

        let data = b"plaintext message";
        let ciphertext = chacha20poly1305_encrypt(data, &nonce, &key).expect("encryption failed");

        let mut invalid_key_bytes = [0u8; 32];
        getrandom::fill(&mut invalid_key_bytes).expect("getrandom failed");
        let invalid_key = Key::try_from(&invalid_key_bytes[..]).expect("invalid key length");

        let res_d = chacha20poly1305_decrypt(&ciphertext, &nonce, &invalid_key);
        assert!(res_d.is_err());
    }

    #[test]
    fn invalid_nonce() {
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).expect("getrandom failed");
        let key = Key::try_from(&key_bytes[..]).expect("invalid key length");

        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("getrandom failed");
        let nonce = Nonce::try_from(&nonce_bytes[..]).expect("invalid nonce length");

        let data = b"plaintext message";
        let ciphertext = chacha20poly1305_encrypt(data, &nonce, &key).expect("encryption failed");

        let mut invalid_nonce_bytes = [0u8; 12];
        getrandom::fill(&mut invalid_nonce_bytes).expect("getrandom failed");
        let invalid_nonce = Nonce::try_from(&invalid_nonce_bytes[..]).expect("invalid nonce length");

        let res_d = chacha20poly1305_decrypt(&ciphertext, &invalid_nonce, &key);
        assert!(res_d.is_err());
    }

    #[test]
    fn same_nonce_same_key() {
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).expect("getrandom failed");
        let key = Key::try_from(&key_bytes[..]).expect("invalid key length");

        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("getrandom failed");
        let nonce = Nonce::try_from(&nonce_bytes[..]).expect("invalid nonce length");

        let data1 = b"first plaintext message";
        let data2 = b"second plaintext message";

        let ciphertext1 = chacha20poly1305_encrypt(data1, &nonce, &key).expect("encryption failed");
        let ciphertext2 = chacha20poly1305_encrypt(data2, &nonce, &key).expect("encryption failed");

        let xor_plain = xor_truncate(data1, data2);
        let xor_cipher = xor_truncate(&ciphertext1, &ciphertext2);
        let xor_cipher_except_tag = xor_cipher[..xor_cipher.len().saturating_sub(16)].to_vec(); // タグ部分を除外

        // 平文の XOR と、タグ部分を除外した暗号文の XOR が一致することを確認
        assert_eq!(xor_plain, xor_cipher_except_tag);

        // 平文2が既知であったとする
        let xor_plain2_cipher2 = xor_truncate(data2, &ciphertext2[..ciphertext2.len().saturating_sub(16)]);
        // 鍵ストリームと暗号文の XOR で平文1を復元できることを確認
        let xor_cipher1_stream = xor_truncate(&xor_plain2_cipher2, &ciphertext1[..ciphertext1.len().saturating_sub(16)]);

        assert_eq!(xor_cipher1_stream, data1);
    }
}
