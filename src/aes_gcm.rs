use std::io::Error;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm,  Key, KeyInit, Nonce};
use aes_gcm::aead::consts::U12;

#[allow(dead_code)]
pub fn aes_gcm_encrypt(plaintext: &[u8], aad: &[u8], nonce: &Nonce<U12>, key: Key<Aes256Gcm>) -> Result<Vec<u8>, Error> {
    let cipher = Aes256Gcm::new(&key);
    cipher.encrypt(&nonce, Payload { msg: &*plaintext, aad: &*aad} )
        .map_err(|e| Error::new(std::io::ErrorKind::Other, format!("encrypto failure{:?}", e)))
}

#[allow(dead_code)]
pub fn aes_gcm_decrypt(ciphertext: &[u8], aad: &[u8], nonce: &Nonce<U12>, key: Key<Aes256Gcm>) -> Result<Vec<u8>, Error> {
    let cipher = Aes256Gcm::new(&key);
    cipher.decrypt(&nonce, Payload { msg: &*ciphertext, aad: &*aad} )
        .map_err(|e| Error::new(std::io::ErrorKind::Other, format!("decrypt failure{:?}", e)))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;
    use aes_gcm::aead::OsRng;
    use aes_gcm::{AeadCore};
    use crate::utils::xor_truncate;
    use super::*;

    #[test]
    fn aes_encryption_decryption() {
        let key = Aes256Gcm::generate_key(OsRng);
        let data = b"plaintext message";
        let aad = b"associated data";
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

        // 暗号化・復号の結果は Result を返すのでまず Result をチェックしてから unwrap で成功を取り出す
        let res_e = aes_gcm_encrypt(data.as_ref(), aad.as_ref(), &nonce, key);
        assert!(res_e.is_ok());
        let e = res_e.unwrap();

        let mut hex = String::new();
        for b in &e {
            write!(&mut hex, "{:02x}", b).unwrap();
        }
        println!("{}", hex);

        let res_d = aes_gcm_decrypt(e.as_ref(), aad.as_ref(), &nonce, key);
        assert!(res_d.is_ok());
        let d = res_d.unwrap();
        assert_eq!(d, data);
    }

    #[test]
    fn invalid_key() {
        let key = Aes256Gcm::generate_key(OsRng);
        let invalid_key = Aes256Gcm::generate_key(OsRng);
        let data = b"plaintext message";
        let aad = b"associated data";
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

        let res_e = aes_gcm_encrypt(data.as_ref(), aad.as_ref(), &nonce, key.clone());
        assert!(res_e.is_ok());
        let e = res_e.unwrap();

        // 別のキーで復号を試みると Err を返す
        // nonceは公開されているのが前提で、同じものを使いまわさないことが重要
        // ノンスがわかっていても正しい鍵がなければ複合できない
        let result = aes_gcm_decrypt(e.as_ref(), aad.as_ref(), &nonce, invalid_key);
        assert!(result.is_err());
    }

    #[test]
    fn invalid_aad() {
        let key = Aes256Gcm::generate_key(OsRng);
        let data = b"plaintext message";
        let aad = b"associated data";
        let invalid_aad = b"invalid associated data";
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

        let res_e = aes_gcm_encrypt(data.as_ref(), aad.as_ref(), &nonce, key.clone());
        assert!(res_e.is_ok());
        let e = res_e.unwrap();

        // AAD が異なると復号は Err を返す
        let result = aes_gcm_decrypt(e.as_ref(), invalid_aad.as_ref(), &nonce, key);
        assert!(result.is_err());
    }

    #[test]
    fn invalid_nonce() {
        let key = Aes256Gcm::generate_key(OsRng);
        let data = b"plaintext message";
        let aad = b"associated data";
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let invalid_nonce = Aes256Gcm::generate_nonce(&mut OsRng);

        let res_e = aes_gcm_encrypt(data.as_ref(), aad.as_ref(), &nonce, key.clone());
        assert!(res_e.is_ok());
        let e = res_e.unwrap();

        // nonce が異なると復号は Err を返す
        // nonceが異なると鍵で生成される内部状態(keystream)が変わるため
        let result = aes_gcm_decrypt(e.as_ref(), aad.as_ref(), &invalid_nonce, key);
        assert!(result.is_err());
    }

    #[test]
    fn same_nonce_same_key() {
        let key = Aes256Gcm::generate_key(OsRng);
        let data1 = b"plaintext message 1";
        let data2 = b"another";
        let aad = b"associated data";
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

        // 同じ nonce と key で異なる平文を暗号化
        // 実運用時には絶対に行ってはいけない
        let res_e1 = aes_gcm_encrypt(data1.as_ref(), aad.as_ref(), &nonce, key.clone());
        assert!(res_e1.is_ok());
        let e1 = res_e1.unwrap();
        let res_e2 = aes_gcm_encrypt(data2.as_ref(), aad.as_ref(), &nonce, key.clone());
        assert!(res_e2.is_ok());
        let e2 = res_e2.unwrap();

        let xored = xor_truncate(&e1, &e2);
        let xored_except_tag = xored[..xored.len().saturating_sub(16)].to_vec(); // タグ部分を除外
        let expected_xored = xor_truncate(data1.as_ref(), data2.as_ref());

        // 平文のXORと暗号文のXOR（タグ部分を除外）が等しいことを確認
        assert_eq!(xored_except_tag, expected_xored);

        // 平文1が既知だったとする。
        let e1_except_tag = &e1[..e1.len().saturating_sub(16)];
        let key_stream = xor_truncate(&e1_except_tag, data1.as_ref());
        let e2_except_tag = &e2[..e2.len().saturating_sub(16)];
        let expected_data2 = xor_truncate(&e2_except_tag, &key_stream);

        // 平文2を復元できることを確認
        println!("plain2: {}", String::from_utf8_lossy(&expected_data2));
        assert_eq!(expected_data2, data2.as_ref());
    }
}
