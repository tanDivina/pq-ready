use rsa::{RsaPrivateKey, Oaep};
use p256::ecdsa::SigningKey;
use x25519_dalek::EphemeralSecret;

pub fn keys() {
    let mut rng = rand::thread_rng();
    let k = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let padding = Oaep::new::<sha2::Sha256>();
}
