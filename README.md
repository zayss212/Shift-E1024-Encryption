# ShiftEncryption

Prototype de recherche en cryptographie hybride post-quantique.  
Chiffrement asymétrique (Ring-LWE + ML-KEM-1024 optionnel) ou symétrique (passphrase unique), authentifié par HMAC-SHA256, streamé en AES-256-CTR parallèle.

> [!WARNING]
> **Schéma expérimental, non audité, sans preuve de sécurité formelle.**  
> La couche RLWE est solide ; le combineur dual XOR n'a pas été validé en dehors de ce prototype. Pas adapté à la protection de données commerciales ou de tiers. Pour de la production : **AES-256-GCM** ou **ChaCha20-Poly1305** (bibliothèques standard).

---

## Sommaire

- [Aperçu](#aperçu)
- [Architecture](#architecture)
- [Modes de chiffrement](#modes-de-chiffrement)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Format des fichiers](#format-des-fichiers)
- [Tests](#tests)
- [Performance](#performance)
- [Sécurité](#sécurité)
- [Historique des versions](#historique-des-versions)
- [Licence](#licence)

---

## Aperçu

ShiftEncryption offre trois modes opératoires selon le besoin :

| Mode | Cas d'usage | Clé |
|---|---|---|
| **Hybrid** (défaut) | Chiffrement asymétrique standard | Paire `*.pub` / `*.key` |
| **HybridDual** | Hybridation ShiftRLWE + ML-KEM-1024 | Paire `*.dpub` / `*.dkey` |
| **Symmetric** | Passphrase partagée, pas de keypair | `--pass "..."` |

Les quatre couches communes à tous les modes :

| Couche | Technique |
|---|---|
| **KEM** | Ring-LWE N=1024 Q≈2⁵⁴, FO⊥ IND-CCA2, CBD η=2, SHAKE-256 |
| **Flux chiffré** | AES-256-CTR seekable, parallélisé par chunks de 128 KiB |
| **Authentification** | HMAC-SHA256 Encrypt-then-MAC (couvre mode+len+ciphertext) |
| **Dérivation** | HKDF (master_seed), Argon2id (passphrase → clé) |

---

## Architecture

### Mode Hybrid

```
Clé publique ──▶ RLWE encapsulation (FO⊥) ──▶ C0, C1
                          │
                     seed (32 o)
                          │
             ┌────────────▼────────────┐
             │ HKDF → AES-256-CTR key  │──▶ keystream (goroutines)
             └─────────────────────────┘
                          │
plaintext ────────────────▶ XOR ──▶ Stream
                                        │
mode+len+C0+C1+Stream ──▶ HMAC-SHA256 ──▶ MAC
```

### Mode HybridDual

Deux KEM en parallèle — résiste si **l'un ou l'autre** tient :

```
ShiftRLWE  ──▶ seedRLWE (32 o) ─┐
                                  ├── XOR ──▶ HKDF ──▶ master_seed
ML-KEM-1024 ──▶ sharedMLKEM ────┘
```

### Mode Symmetric

```
passphrase + salt ──▶ Argon2id ──▶ seed ──▶ AES-256-CTR + HMAC-SHA256
```
Aucun keypair. Un seul secret partagé chiffre et déchiffre.

---

## Modes de chiffrement

### Asymétrique (Hybrid) — clé publique/privée

```bash
# 1. Générer la paire de clés
./shiftenc keygen -key alice

# 2. Bob chiffre avec la clé publique d'Alice
./shiftenc encrypt -file rapport.pdf -pub alice.pub -out rapport.shft

# 3. Alice déchiffre avec sa clé privée
./shiftenc decrypt -in rapport.shft -key alice.key -out rapport.pdf
```

> La clé publique peut être diffusée librement. La clé privée ne quitte jamais la machine d'Alice.

### Dual post-quantique (HybridDual)

```bash
./shiftenc dkeygen -key alice
./shiftenc dencrypt -file rapport.pdf -pub alice.dpub -out rapport.shft
./shiftenc ddecrypt -in rapport.shft -key alice.dkey -out rapport.pdf
```

Sécurité : ShiftRLWE ET ML-KEM-1024 (FIPS 203) doivent être cassés simultanément.

### Symétrique — passphrase unique

```bash
# Chiffrer
./shiftenc encrypt -file rapport.pdf -pass "ma-passphrase-secrète" -out rapport.shft

# Déchiffrer (même passphrase)
./shiftenc decrypt -in rapport.shft -pass "ma-passphrase-secrète" -out rapport.pdf
```

> La passphrase peut aussi être passée via la variable d'environnement `SHIFT_PASSPHRASE`.

---

## Installation

Nécessite [Go 1.24+](https://go.dev/dl/) (pour `crypto/mlkem` stdlib).

```bash
git clone https://github.com/<repo>/shiftencryption.git
cd shiftencryption
go build -o shiftenc .
```

Dépendances : `golang.org/x/crypto` (Argon2id, SHAKE-256, SHA3).

---

## Utilisation

### Générer une paire de clés

```bash
# Clé non protégée (SHFTKEY4)
./shiftenc keygen -key alice

# Clé chiffrée par passphrase (SHFTKEY5 — Argon2id + AES-256-GCM)
./shiftenc keygen -key alice -protect -pass "passphrase-forte"
```

### Chiffrer

```bash
# Depuis un fichier, sortie binaire
./shiftenc encrypt -file document.pdf -pub alice.pub -out document.shft

# Texte direct, sortie hex
./shiftenc encrypt -text "message" -pub alice.pub -fmt hex

# Sortie base64
./shiftenc encrypt -file document.pdf -pub alice.pub -fmt base64 -out document.b64

# Mode symétrique (passphrase)
./shiftenc encrypt -file document.pdf -pass "ma-passphrase" -out document.shft
```

### Déchiffrer

```bash
# Clé non protégée
./shiftenc decrypt -in document.shft -key alice.key -out document.pdf

# Clé protégée par passphrase
./shiftenc decrypt -in document.shft -key alice.key -passkey "passphrase-forte" -out document.pdf

# Mode symétrique
./shiftenc decrypt -in document.shft -pass "ma-passphrase" -out document.pdf
```

Le format d'entrée (hex / base64 / binaire) est auto-détecté.

### Benchmark

```bash
./shiftenc bench -size 128 -iter 5
```

---

## Format des fichiers

### Clé publique — `SHFTPUB3` (7 080 octets)

```
[8o: "SHFTPUB3"]  [32o: seed matrice A]  [7040o: B packed 55 bits/coeff]
```

### Clé privée — `SHFTKEY4` (8 136 octets, non protégée)

```
[8o: "SHFTKEY4"]  [1024o: S int8]  [32o: SeedA]  [7040o: B packed]  [32o: Z (FO reject)]
```

### Clé privée — `SHFTKEY5` (protégée par passphrase)

```
[8o: "SHFTKEY5"]  [32o: sel Argon2id]  [12o: nonce AES-GCM]  [SHFTKEY4 chiffré + tag 16o]
```

Dérivation clé : `Argon2id(passphrase, sel, t=2, m=64MiB, p=4)`.

### Clé publique Dual — `SHFTDPUB1` (8 649 octets)

```
[8o: "SHFTDPUB1"]  [SHFTPUB3]  [1568o: ML-KEM-1024 encapsulation key]  [1o: len marker]
```

### Clé privée Dual — `SHFTDKEY1` (8 201 octets)

```
[8o: "SHFTDKEY1"]  [SHFTKEY4]  [64o: ML-KEM-1024 seed "d||z"]  [1o: len marker]
```

### Ciphertext — `SHFTCT4`

**Mode Hybrid / HybridDual :**
```
[8o: "SHFTCT4"]  [1o: mode]  [C0 packed]  [C1 packed]
  [32o: MAC]  [8o: len]
  [HybridDual: 4o MLKEMCtLen + MLKEMCt]
  [Stream: len octets]
```

**Mode Symmetric :**
```
[8o: "SHFTCT4"]  [1o: mode=3]  [32o: sel Argon2id]
  [32o: MAC]  [8o: len]  [Stream: len octets]
```

Le MAC couvre `mode || len || (C0+C1 ou sel) || Stream` — toute altération invalide le déchiffrement.

---

## Tests

Suite de 15 tests unitaires couvrant toutes les couches :

```bash
go test -v ./...
```

| Test | Couvre |
|---|---|
| `TestNTTRoundTrip` | nttForward ∘ nttInverse = identité |
| `TestCBDDistribution` | distribution CBD η=2 (χ², hors-plage) |
| `TestSHAKE256Determinism` | même seed → même polynôme uniforme |
| `TestRLWERoundTrip` | chiffrement/déchiffrement RLWE brut |
| `TestFOTamperDetect` | ciphertext altéré → rejet IND-CCA2 (priv.Z) |
| `TestMACTamperDetect` | stream corrompu → erreur MAC |
| `TestEncryptDecryptStream` | round-trip mode Hybrid |
| `TestEncryptDecryptLarge` | 256 KiB — toutes les goroutines AES-CTR |
| `TestDualKEMRoundTrip` | ShiftRLWE + ML-KEM-1024 |
| `TestSymEncryptDecrypt` | round-trip mode Symmetric |
| `TestSymWrongPassphrase` | mauvaise passphrase → erreur MAC |
| `TestPrivateKeySerialisation` | SHFTKEY4 save/load |
| `TestPrivateKeyEncrypted` | SHFTKEY5 Argon2id+AES-GCM save/load |
| `TestPrivateKeyEncryptedWrongPass` | mauvaise passphrase → erreur |
| `TestCipherSerialisation` | serialize/deserialize (3 modes) |

---

## Performance

*(Indicatif — lancez `./shiftenc bench` pour vos propres chiffres)*

| Opération | Mesure indicative |
|---|---|
| Keygen simple (SHAKE-256) | ~1 ms |
| Keygen dual (+ ML-KEM-1024) | ~96 ms |
| Flux AES-256-CTR | ~5 200 Mo/s (12 cœurs) |
| EncryptStream complet | ~1 400 Mo/s |
| Argon2id (t=2, m=64MiB) | ~70 ms — intentionnellement lent (KDF) |

---

## Sécurité

### Solide

- **RLWE N=1024, Q≈2⁵⁴** — paramètres visant ~128 bits de sécurité post-quantique.
- **FO⊥ (Fujisaki-Okamoto)** — IND-CCA2 : re-chiffrement déterministe + comparaison en temps constant + rejet implicite via `priv.Z`.
- **CBD η=2** — bruit centré binomial, constant-time, remplace la distribution gaussienne CDT.
- **SHAKE-256** — XOF cryptographique pour l'expansion du polynôme A (NIST standard).
- **AES-256-CTR + HMAC-SHA256** — primitives éprouvées.
- **ML-KEM-1024 (FIPS 203)** — standard NIST post-quantique (Go stdlib).
- **Argon2id** — résistant aux attaques GPU/FPGA sur les passphrases.

### Limitations

- **Le combineur XOR dual** (`seedRLWE ⊕ sharedMLKEM → HKDF`) n'a pas fait l'objet d'une preuve formelle dans ce contexte.
- **Aucun audit externe** n'a été réalisé.
- La vérification MAC est en temps constant (`hmac.Equal`) mais l'ensemble du protocole n'a pas été formellement vérifié.

### Recommandation

| Usage | Recommandation |
|---|---|
| Apprentissage, recherche, projets personnels | Approprié |
| Données commerciales ou de tiers | Utiliser AES-256-GCM / ChaCha20-Poly1305 standard |

---

## Historique des versions

| Version | Changement |
|---|---|
| **v5.5** | Mode symétrique (passphrase unique, `ModeSymmetric`) ; clé privée chiffrée (SHFTKEY5 : Argon2id + AES-256-GCM) ; suite de 15 tests |
| **v5.4** | Dual-KEM : ShiftRLWE + ML-KEM-1024 ; master_seed = HKDF(seedRLWE ⊕ sharedMLKEM) |
| **v5.3** | SHAKE-256 remplace splitmix64+Weyl dans `sampleUniformPolyFromSeed` |
| **v5.2** | FO⊥ transform : IND-CCA2, `rlweEncryptDet`, `decapsuleSeed`, SHFTKEY4 (+ champ Z) |
| **v5.1** | CBD η=2 remplace la distribution gaussienne CDT |
| **v5.0** | Remplacement du flux chaotique par AES-256-CTR seekable parallèle |
| **≤v3.2** | Architecture flux chaotique 16 lanes (obsolète) |

> [!NOTE]
> Les ciphertexts `SHFTCT3` (≤v3.2) ne sont plus lisibles. Déchiffrer les anciens fichiers avec la version qui les a produits avant de migrer.

---

## Licence

*(à compléter selon votre choix — MIT, Apache 2.0, GPL, etc.)*
