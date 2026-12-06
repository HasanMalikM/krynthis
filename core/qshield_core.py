import os
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem.ml_kem_768 import keygen, encaps, decaps


@dataclass
class HybridCiphertext:
    version: str
    x25519_pubkey: bytes
    mlkem_ciphertext: bytes
    aes_nonce: bytes
    encrypted_payload: bytes

class QShieldCore:
    def __init__(self):
        self.version = "hybrid-v1"

    def encrypt(self, plaintext: bytes, recipient_x25519_pub: bytes, recipient_mlkem_pub: bytes) -> HybridCiphertext:
        ephemeral_x25519 = X25519PrivateKey.generate()
        ephemeral_x25519_pub = ephemeral_x25519.public_key().public_bytes_raw()
        recipient_x25519 = X25519PublicKey.from_public_bytes(recipient_x25519_pub)
        shared_secret_x25519 = ephemeral_x25519.exchange(recipient_x25519)
        
        # Changed to encaps()
        mlkem_ciphertext, shared_secret_mlkem = encaps(recipient_mlkem_pub)
        
        combined_secret = shared_secret_x25519 + shared_secret_mlkem
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"QShield-Hybrid-v1-Data-Encryption")
        derived_key = hkdf.derive(combined_secret)
        
        aesgcm = AESGCM(derived_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        
        return HybridCiphertext(
            version=self.version,
            x25519_pubkey=ephemeral_x25519_pub,
            mlkem_ciphertext=mlkem_ciphertext,
            aes_nonce=nonce,
            encrypted_payload=ciphertext
        )

    def decrypt(self, envelope: HybridCiphertext, recipient_x25519_priv: bytes, recipient_mlkem_priv: bytes) -> bytes:
        if envelope.version != self.version:
            raise ValueError(f"Unknown version: {envelope.version}")
            
        ephemeral_x25519_pub = X25519PublicKey.from_public_bytes(envelope.x25519_pubkey)
        recipient_x25519 = X25519PrivateKey.from_private_bytes(recipient_x25519_priv)
        shared_secret_x25519 = recipient_x25519.exchange(ephemeral_x25519_pub)
        
        # Changed to decaps()
        shared_secret_mlkem = decaps(recipient_mlkem_priv, envelope.mlkem_ciphertext)
        
        combined_secret = shared_secret_x25519 + shared_secret_mlkem
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"QShield-Hybrid-v1-Data-Encryption")
        derived_key = hkdf.derive(combined_secret)
        
        aesgcm = AESGCM(derived_key)
        return aesgcm.decrypt(envelope.aes_nonce, envelope.encrypted_payload, None)

def generate_recipient_keys():
    x25519_priv = X25519PrivateKey.generate()
    x25519_pub = x25519_priv.public_key().public_bytes_raw()
    
    # Changed to keygen()
    mlkem_pub, mlkem_priv = keygen()
    
    return {
        "x25519_pub": x25519_pub,
        "x25519_priv": x25519_priv.private_bytes_raw(),
        "mlkem_pub": mlkem_pub,
        "mlkem_priv": mlkem_priv
    }
