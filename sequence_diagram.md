# CLDAE Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant KGC as 🏛️ KGC<br/>(Key Generation Center)
    participant Daniel as 👨 Daniel<br/>(Sender)
    participant Grace as 👩 Grace<br/>(Receiver)

    Note over KGC: PHASE 1: Setup
    KGC->>KGC: Generate master_secret

    Note over Daniel,KGC: PHASE 2: Daniel Gets Keys
    Daniel->>KGC: Request partial key<br/>(identity: daniel@university.edu)
    KGC->>KGC: partial_key = hash(daniel_id + master_secret)
    KGC->>Daniel: Here's your partial_key
    Daniel->>Daniel: user_secret = random(256 bits)
    Daniel->>Daniel: private_key = hash(partial + secret)
    Daniel->>Daniel: public_key = hash(private + identity)

    Note over Grace,KGC: PHASE 3: Grace Gets Keys
    Grace->>KGC: Request partial key<br/>(identity: grace@university.edu)
    KGC->>KGC: partial_key = hash(grace_id + master_secret)
    KGC->>Grace: Here's your partial_key
    Grace->>Grace: user_secret = random(256 bits)
    Grace->>Grace: private_key = hash(partial + secret)
    Grace->>Grace: public_key = hash(private + identity)

    Note over Daniel,Grace: PHASE 4: Encryption
    Daniel->>Daniel: session_key = random(256 bits)
    Daniel->>Daniel: auth_tag = hash(daniel_priv + grace_pub + grace_id)
    Daniel->>Daniel: ciphertext = AES(message, session_key)
    Daniel->>Daniel: enc_session = session_key XOR hash(grace_pub)
    Daniel->>Grace: 📦 Send encrypted packet<br/>(ciphertext, iv, enc_session, auth_tag)

    Note over Grace: PHASE 5: Decryption
    Grace->>Grace: session_key = enc_session XOR hash(grace_pub)
    Grace->>Grace: message = AES_decrypt(ciphertext, session_key)
    Grace->>Grace: Verify auth_tag (32 bytes)
    Grace->>Grace: Authentication VERIFIED
    Grace->>Grace: Read: "Meet me at library at 3 PM"

    Note over Daniel: PHASE 6: Deniability
    Daniel->>Daniel: Later... create fake_auth_tag
    Daniel->>Daniel: Looks identical to real one
    Daniel->>Daniel: Can deny sending message
```
