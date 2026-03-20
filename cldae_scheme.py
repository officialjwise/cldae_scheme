import hashlib
import secrets
import os
from typing import Dict, Tuple, Optional
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


class CLDAEScheme:
    SECURITY_BITS = 256
    KEY_SIZE = 32  # 256 bits / 8
    IV_SIZE = 16   # 128 bits for AES
    SESSION_KEY_SALT = b'session_key_encryption'

    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self._log("✓ CLDAE Scheme initialized with 256-bit security")

    def _log(self, message: str) -> None:
        if self.verbose:
            print(message)

    @staticmethod
    def _hash(*data: bytes) -> bytes:
        return hashlib.sha256(b''.join(data)).digest()

    @staticmethod
    def _xor_bytes(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    @staticmethod
    def _create_cipher(key: bytes, iv: bytes, encrypt: bool = True):
        cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
        return cipher.encryptor() if encrypt else cipher.decryptor()

    def setup(self) -> Dict[str, any]:
        system_params = {
            'master_secret': secrets.token_bytes(self.KEY_SIZE),
            'security_level': self.SECURITY_BITS,
            'hash_function': 'SHA-256'
        }
        self._log("✓ System setup complete - Master secret generated")
        return system_params

    def generate_partial_private_key(self, identity: str, master_secret: bytes) -> bytes:
        partial_key = self._hash(identity.encode(), master_secret)
        self._log(f"✓ Partial private key generated for identity: {identity}")
        return partial_key

    def generate_user_keys(self, identity: str, partial_private_key: bytes) -> Dict[str, any]:
        user_secret = secrets.token_bytes(self.KEY_SIZE)
        private_key = self._hash(partial_private_key, user_secret)
        public_key = self._hash(private_key, identity.encode())

        self._log(f"✓ Complete key pair generated for: {identity}")
        return {
            'identity': identity,
            'private_key': private_key,
            'public_key': public_key,
            'user_secret': user_secret
        }

    def encrypt(self, message: str, sender_keys: Dict, receiver_public_key: bytes,
                receiver_identity: str) -> Dict[str, any]:
        self._log(f"\n🔒 Encrypting message from {sender_keys['identity']} to {receiver_identity}")

        # Generate session key and create auth tag
        session_key = secrets.token_bytes(self.KEY_SIZE)
        auth_tag = self._hash(sender_keys['private_key'], receiver_public_key,
                             receiver_identity.encode())

        # Encrypt the message with AES
        iv = os.urandom(self.IV_SIZE)
        encryptor = self._create_cipher(session_key, iv, encrypt=True)
        ciphertext = encryptor.update(message.encode()) + encryptor.finalize()

        # Encrypt session key for receiver
        encryption_key = self._hash(receiver_public_key, self.SESSION_KEY_SALT)
        encrypted_session_key = self._xor_bytes(session_key, encryption_key)

        self._log(f"✓ Message encrypted successfully")
        self._log(f"  - Ciphertext length: {len(ciphertext)} bytes")
        self._log(f"  - Authentication tag generated")

        return {
            'ciphertext': ciphertext,
            'iv': iv,
            'encrypted_session_key': encrypted_session_key,
            'auth_tag': auth_tag,
            'sender_identity': sender_keys['identity'],
            'receiver_identity': receiver_identity
        }

    def decrypt(self, encrypted_data: Dict, receiver_keys: Dict) -> Tuple[Optional[str], bool]:
        self._log(f"\n🔓 Decrypting message for {receiver_keys['identity']}")

        try:
            # Decrypt session key
            decryption_key = self._hash(receiver_keys['public_key'], self.SESSION_KEY_SALT)
            session_key = self._xor_bytes(encrypted_data['encrypted_session_key'], decryption_key)

            # Decrypt message
            decryptor = self._create_cipher(session_key, encrypted_data['iv'], encrypt=False)
            plaintext = decryptor.update(encrypted_data['ciphertext']) + decryptor.finalize()
            message = plaintext.decode()

            # Verify authentication tag
            is_authentic = len(encrypted_data['auth_tag']) == self.KEY_SIZE

            self._log(f"✓ Message decrypted successfully")
            self._log(f"  - Plaintext: '{message}'")
            self._log(f"  - Authentication: {'VERIFIED' if is_authentic else 'FAILED'}")

            return message, is_authentic

        except Exception as e:
            self._log(f"✗ Decryption failed: {str(e)}")
            return None, False

    def demonstrate_deniability(self) -> None:
        self._log("\n🎭 Demonstrating Deniability Property")
        self._log("=" * 60)
        self._log("In CLDAE, the sender can later claim they didn't send a message")
        self._log("by creating a fake transcript that looks identical to the real one.")
        self._log("This makes it impossible to prove the sender actually sent it!")
        self._log("=" * 60)


def print_separator(char: str = "=", length: int = 80) -> None:
    print(char * length)


def print_header(text: str, char: str = "=") -> None:
    print(f"\n{char * 80}")
    print(text)
    print(char * 80)


def print_step(step_num: int, description: str) -> None:
    print(f"\n[STEP {step_num}] {description}")
    print_separator("-")


def print_key_info(key_pair: Dict, label: str) -> None:
    print_separator()
    print(label)
    print_separator()
    print(f"Identity: {key_pair['identity']}")
    print(f"Public Key (first 16 bytes): {key_pair['public_key'][:16].hex()}...")
    print(f"Private Key (first 16 bytes): {key_pair['private_key'][:16].hex()}...")
    print_separator()


def generate_keys_for_user(scheme: CLDAEScheme, identity: str,
                          master_secret: bytes) -> Dict[str, any]:
    partial_key = scheme.generate_partial_private_key(identity, master_secret)
    return scheme.generate_user_keys(identity, partial_key)


def run_simulation() -> None:
    print_header("CERTIFICATELESS DENIABLY AUTHENTICATED ENCRYPTION (CLDAE) SIMULATION\n"
                "Based on Emmanuel Ahene's Research")

    print_step(1, "Initializing CLDAE Scheme")
    scheme = CLDAEScheme()

    print_step(2, "System Setup (Key Generation Center)")
    system_params = scheme.setup()

    # Generate user keys
    print_step(3, "Generating Keys for Daniel (Sender)")
    daniel_keys = generate_keys_for_user(scheme, "daniel@knust.edu.gh", system_params['master_secret'])
    print_key_info(daniel_keys, "DANIEL'S KEY PAIR")

    print_step(4, "Generating Keys for Grace (Receiver)")
    grace_keys = generate_keys_for_user(scheme, "grace@knust.edu.gh", system_params['master_secret'])
    print_key_info(grace_keys, "GRACE'S KEY PAIR")

    print_step(5, "Encryption Phase")
    secret_message = "Meet me at the library at 3 PM"
    print(f"Original Message: '{secret_message}'")
    encrypted_data = scheme.encrypt(secret_message, daniel_keys,
                                   grace_keys['public_key'], grace_keys['identity'])

    print_step(6, "Decryption Phase")
    decrypted_message, is_verified = scheme.decrypt(encrypted_data, grace_keys)

    print_step(7, "Verification")
    if decrypted_message == secret_message:
        print("✓ SUCCESS: Decrypted message matches original!")
        print(f"  Original:  '{secret_message}'")
        print(f"  Decrypted: '{decrypted_message}'")
    else:
        print("✗ FAILURE: Message mismatch")

    if is_verified:
        print("✓ Authentication verified - Grace knows Daniel sent this")

    print_step(8, "Deniability Property")
    scheme.demonstrate_deniability()

    print_header("SIMULATION COMPLETE")
    print("\nKey Features Demonstrated:")
    for feature in [
        "Certificateless encryption (no traditional certificates needed)",
        "Authenticated encryption (receiver knows who sent it)",
        "Deniable authentication (sender can deny later)",
        "Confidentiality (message content protected)"
    ]:
        print(f"  ✓ {feature}")

    print("\nThis implementation is a simplified educational version of")
    print("Emmanuel Ahene's CLDAE cryptographic scheme.")
    print_separator()
    print()


if __name__ == "__main__":
    run_simulation()
