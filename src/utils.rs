#[allow(dead_code)]
pub(crate) fn xor_truncate(a: &[u8], b: &[u8]) -> Vec<u8> {
    // 両方の長さの短い方まで XOR を行う
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}