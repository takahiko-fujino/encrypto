use sha2::Sha256;
use hkdf::Hkdf;
use argon2::{Argon2};
use bcrypt_pbkdf::bcrypt_pbkdf;
use argon2::password_hash::{SaltString, rand_core::OsRng, PasswordHasher, PasswordVerifier, PasswordHash};

#[allow(dead_code)]
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm_len: usize) -> Vec<u8> {
    // hash 関数として SHA-256 を使う HKDF を生成
    // 主に鍵導出に使われる
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = vec![0u8; okm_len];
    hk.expand(info, &mut okm).expect("HKDF expand failed");
    okm
}

/// Argon2id を使ってパスワード用PHCエンコード文字列を生成します。
/// - 返り値: PHC形式の文字列（例: `$argon2id$v=19$m=4096,t=3,p=1$...$...`）
/// - ソルトとパラメータ情報はPHC文字列に含まれます。
#[allow(dead_code)]
pub fn argon2id_hash(password: &[u8]) -> String {
    // argon2はメモリと計算量に対して耐性がある
    // Salt を安全な乱数で生成
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    // password_hash を生成し文字列化（PHC形式）
    argon2
        .hash_password(password, &salt)
        .expect("Password hashing failed")
        .to_string()
}

/// PHC形式の Argon2 ハッシュ文字列を検証します。
/// - 戻り値: パスワードがハッシュと一致する場合 true
#[allow(dead_code)]
pub fn argon2id_verify(password: &[u8], phc_hash: &str) -> bool {
    let parsed = match PasswordHash::new(phc_hash) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default().verify_password(password, &parsed).is_ok()
}

#[allow(dead_code)]
pub fn bcrypt_hash(password: &[u8], cost: u32) -> String {
    bcrypt::hash(password, cost).expect("BCrypt hashing failed")
}

#[allow(dead_code)]
pub fn bcrypt_key(password: &[u8], salt: &[u8], rounds: u32) -> Vec<u8> {
    // bcrypt_pbkdf は bcrypt というPBKDF(パスワード保存用鍵導出関数)を使った鍵導出関数
    // OpenSSHがマスターパスワードから鍵を導出するのに使っている
    // https://github.com/openssh/openssh-portable/blob/master/openbsd-compat/bcrypt_pbkdf.c
    let mut hash = vec![0u8; 32];
    bcrypt_pbkdf(password, salt, rounds, &mut hash).expect("BCrypt hashing failed");
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hkdf_sha256() {
        let salt = b"some_salt";
        let ikm = b"input_key_material";
        let info = b"info";
        let okm_len = 32;
        let expected_hex = "f23b5eebe7756caf5e3e361e0ab157b48037e4fe035034f884e87317d81e92b9";
        let okm = hkdf_sha256(salt, ikm, info, okm_len);
        let okm_hex = okm.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        assert_eq!(okm_hex, expected_hex);
    }

    #[test]
    fn hkdf_same_inputs_same_output() {
        let salt = b"salt";
        let ikm = b"shared secret";
        let a = hkdf_sha256(salt, ikm, b"enc", 32);
        let b = hkdf_sha256(salt, ikm, b"enc", 32);
        assert_eq!(a, b);
    }

    #[test]
    fn argon2id_hashing() {
        let password = b"my_secure_password";
        let hash1 = argon2id_hash(password);
        let hash2 = argon2id_hash(password);
        // Saltが毎回変わるため異なるPHC文字列になるはず
        assert_ne!(hash1, hash2);
        println!("Argon2id hash1: {}", hash1);
        println!("Argon2id hash2: {}", hash2);
        // 生成されたハッシュ文字列で検証できる
        assert!(argon2id_verify(password, &hash1));
        assert!(argon2id_verify(password, &hash2));
    }

    #[test]
    fn bcrypt_hashing() {
        let password = b"my_secure_password";
        let cost = 12;
        let hash1 = bcrypt_hash(password, cost);
        let hash2 = bcrypt_hash(password, cost);
        // bcrypt はソルトをランダムに生成するため、同じパスワードでも異なるハッシュになる
        assert_ne!(hash1, hash2);
        // コストは一緒なので$2b$12$の部分は同じでそのあとのソルト部分とハッシュ部分が異なる
        println!("bcrypt hash1: {}", hash1);
        println!("bcrypt hash2: {}", hash2);
    }

    #[test]
    fn bcrypt_key_derivation() {
        let password = b"another_secure_password";
        let salt = b"another_unique_salt";
        let rounds = 12;
        let key1 = bcrypt_key(password, salt, rounds);
        let key2 = bcrypt_key(password, salt, rounds);
        assert_eq!(key1, key2);
        let hash1_hex = key1.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        println!("bcrypt_pbkdf key1: {}", hash1_hex);
    }
}
