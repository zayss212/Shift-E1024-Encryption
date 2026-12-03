# ShiftEncryption

Prototype de recherche en cryptographie hybride post-quantique.  
Chiffrement asymétrique (Ring-LWE + ML-KEM-1024 optionnel) ou symétrique (passphrase unique), authentifié par HMAC-SHA256, streamé en AES-256-CTR parallèle.

> [!WARNING]
> **Schéma expérimental, non audité, sans preuve de sécurité formelle.**  
> Depuis la v6.0 la couche RLWE utilise un régime de paramètres sain (Q=12289, bruit normalisé α≈2⁻¹³·¹, encodage 1 bit/coefficient) et le combineur dual est robuste (concaténation des deux secrets + liaison des ciphertexts). Le niveau de sécurité exact reste à confirmer par le *LWE estimator* et un audit externe. Pas adapté à la protection de données commerciales ou de tiers. Pour de la production : **ML-KEM seul** (post-quantique, FIPS 203) ou **AES-256-GCM** / **ChaCha20-Poly1305** (bibliothèques standard).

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
| **KEM** | Ring-LWE N=1024 **Q=12289** (α≈2⁻¹³·¹), encodage **1 bit/coeff**, FO⊥ IND-CCA2, CBD η=4, SHAKE-256 |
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
ShiftRLWE   ──▶ K_RLWE (32 o) ─┐
ML-KEM-1024 ──▶ K_MLKEM (32 o) ─┤
C0 ‖ C1 ‖ MLKEMCt ──────────────┴▶ HMAC("ShiftDual-v6-combiner") ──▶ master_seed
```

Combineur KEM **robuste** : concaténation des deux secrets partagés **et** liaison
des deux ciphertexts dans le KDF (au lieu de l'ancien XOR non lié).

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
# Clé non protégée (SHFTKEY6)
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

> Depuis la v6.0, Q=12289 (14 bits/coefficient) : les polynômes sont compactés à
> **14 bits/coeff** (1792 o pour B), d'où des clés ~4× plus petites qu'en v5.x.

### Clé publique — `SHFTPUB4` (1 832 octets)

```
[8o: "SHFTPUB4"]  [32o: seed matrice A]  [1792o: B packed 14 bits/coeff]
```

### Clé privée — `SHFTKEY6` (2 888 octets, non protégée)

```
[8o: "SHFTKEY6"]  [1024o: S int8]  [32o: SeedA]  [1792o: B packed]  [32o: Z (FO reject)]
```

### Clé privée — `SHFTKEY5` (protégée par passphrase)

```
[8o: "SHFTKEY5"]  [32o: sel Argon2id]  [12o: nonce AES-GCM]  [SHFTKEY6 chiffré + tag 16o]
```

Dérivation clé : `Argon2id(passphrase, sel, t=2, m=64MiB, p=4)`.

### Clé publique Dual — `SHFTDPUB2` (3 401 octets)

```
[9o: "SHFTDPUB2"]  [32o: SeedA]  [1792o: B packed]  [1568o: ML-KEM-1024 encapsulation key]
```

### Clé privée Dual — `SHFTDKEY2` (2 953 octets)

```
[9o: "SHFTDKEY2"]  [1024o: S int8]  [32o: SeedA]  [1792o: B packed]  [32o: Z]  [64o: ML-KEM-1024 seed "d||z"]
```

### Ciphertext — `SHFTCT5`

**Mode Hybrid / HybridDual :**
```
[7o: "SHFTCT5"]  [1o: mode]  [C0 packed]  [C1 packed]
  [32o: MAC]  [8o: len]
  [HybridDual: 4o MLKEMCtLen + MLKEMCt]
  [Stream: len octets]
```

**Mode Symmetric :**
```
[7o: "SHFTCT5"]  [1o: mode=2]  [32o: sel Argon2id]
  [32o: MAC]  [8o: len]  [Stream: len octets]
```

Le MAC couvre `mode || len || (C0+C1 ou sel) || Stream` — toute altération invalide le déchiffrement.

---

## Tests

Suite de 15 tests unitaires + 14 tests d'attaque/reverse (`attack_test.go` :
régime de paramètres, taux d'échec, non-malléabilité sur tous les octets,
unicité du keystream, avalanche, uniformité χ² de la clé publique, combineur
dual, fuzz round-trip) couvrant toutes les couches :

```bash
go test -v ./...
```

| Test | Couvre |
|---|---|
| `TestNTTRoundTrip` | nttForward ∘ nttInverse = identité |
| `TestCBDDistribution` | distribution CBD η=4 (χ², hors-plage) |
| `TestSHAKE256Determinism` | même seed → même polynôme uniforme |
| `TestRLWERoundTrip` | chiffrement/déchiffrement RLWE brut |
| `TestFOTamperDetect` | ciphertext altéré → rejet IND-CCA2 (priv.Z) |
| `TestMACTamperDetect` | stream corrompu → erreur MAC |
| `TestEncryptDecryptStream` | round-trip mode Hybrid |
| `TestEncryptDecryptLarge` | 256 KiB — toutes les goroutines AES-CTR |
| `TestDualKEMRoundTrip` | ShiftRLWE + ML-KEM-1024 |
| `TestSymEncryptDecrypt` | round-trip mode Symmetric |
| `TestSymWrongPassphrase` | mauvaise passphrase → erreur MAC |
| `TestPrivateKeySerialisation` | SHFTKEY6 save/load |
| `TestPrivateKeyEncrypted` | SHFTKEY5 Argon2id+AES-GCM save/load |
| `TestPrivateKeyEncryptedWrongPass` | mauvaise passphrase → erreur |
| `TestCipherSerialisation` | serialize/deserialize (3 modes) |

---

## Performance

*(Indicatif — lancez `./shiftenc bench` pour vos propres chiffres)*

| Opération | Mesure indicative |
|---|---|
| Keygen simple (SHAKE-256) | ~0,16 ms |
| Keygen dual (+ ML-KEM-1024) | ~96 ms |
| Flux AES-256-CTR | ~5 200 Mo/s (12 cœurs) |
| EncryptStream complet | ~1 400 Mo/s |
| Argon2id (t=2, m=64MiB) | ~70 ms — intentionnellement lent (KDF) |

---

## Sécurité

### Solide

- **RLWE N=1024, Q=12289** — bruit normalisé α=σ/Q≈2⁻¹³·¹, régime LWE sain (prime de NewHope-1024, comparable à Kyber ~2⁻¹²). L'ancien Q≈2⁵⁴ (v5.x) plaçait le schéma dans un régime attaquable ; c'est corrigé en v6.0.
- **Encodage 1 bit/coefficient** (Kyber/NewHope-like) — marge de déchiffrement ~45σ, taux d'échec mesuré 0 sur 3000 essais.
- **FO⊥ (Fujisaki-Okamoto)** — IND-CCA2 : re-chiffrement déterministe + comparaison en temps constant + rejet implicite via `priv.Z`.
- **Clé de travail liée au ciphertext** — K = HMAC(m, SHA256(C0‖C1)), donc une clé partagée ne peut être réutilisée indépendamment du ciphertext.
- **Combineur dual robuste** — concaténation K_RLWE‖K_MLKEM + liaison des ciphertexts (remplace le XOR non lié).
- **CBD η=4** — bruit centré binomial (σ=√(η/2)≈1.41, variance 2), constant-time, sans table de rejet ni branche sur secret. η relevé de 2 à 4 en v6.0 pour augmenter la marge de sécurité (α plus grand).
- **Sécurité estimée (core-SVP, méthodo ADPS/Kyber, attaque primale uSVP β=814)** : **≈2²³⁸ classique / 2²¹⁶ quantique** — zone NIST niveau 5, très au-delà de la cible 128 bits.
- **SHAKE-256** — XOF cryptographique pour l'expansion du polynôme A (NIST standard).
- **AES-256-CTR + HMAC-SHA256** — primitives éprouvées ; nonce CTR seekable sans réutilisation entre chunks (vérifié).
- **ML-KEM-1024 (FIPS 203)** — standard NIST post-quantique (Go stdlib).
- **Argon2id** — résistant aux attaques GPU/FPGA sur les passphrases.

### Limitations

- **Estimation core-SVP, pas une preuve** — 2²³⁸c/2²¹⁶q estimés par la méthodo ADPS/Kyber (validée sur Kyber-512/1024 et NewHope-1024). Le modèle sieving ignore les coûts mémoire, donc c'est une borne basse ; un audit externe reste nécessaire.
- **Aucun audit externe** n'a été réalisé, et aucune preuve formelle du protocole complet.
- **Décodage de bit** en temps constant (division par constante), mais le reste de `decodeSeedPoly` n'a pas été vérifié formellement côté canaux auxiliaires.

### Recommandation

| Usage | Recommandation |
|---|---|
| Apprentissage, recherche, projets personnels | Approprié |
| Données commerciales ou de tiers | Utiliser AES-256-GCM / ChaCha20-Poly1305 standard |

---

## Historique des versions

| Version | Changement |
|---|---|
| **v6.0** | **Correctif sécurité majeur.** Q 2⁵⁴→12289 + η 2→4 (α 2⁻⁵⁴→2⁻¹³·¹, régime LWE sain) ; encodage message 1 bit/coeff ; compactage 14 bits/coeff (clés ~4× plus petites) ; clé de travail liée au ciphertext ; combineur dual robuste (concat + bind cts) ; suppression du mode homomorphe (sans intégrité) et du code mort ; nouveaux formats SHFTPUB4/SHFTKEY6/SHFTCT5/SHFTDPUB2/SHFTDKEY2 ; +14 tests d'attaque/reverse |
| **v5.5** | Mode symétrique (passphrase unique, `ModeSymmetric`) ; clé privée chiffrée (SHFTKEY5 : Argon2id + AES-256-GCM) ; suite de 15 tests |
| **v5.4** | Dual-KEM : ShiftRLWE + ML-KEM-1024 ; master_seed = HKDF(seedRLWE ⊕ sharedMLKEM) |
| **v5.3** | SHAKE-256 remplace splitmix64+Weyl dans `sampleUniformPolyFromSeed` |
| **v5.2** | FO⊥ transform : IND-CCA2, `rlweEncryptDet`, `decapsuleSeed`, SHFTKEY6 (+ champ Z) |
| **v5.1** | CBD η=2 remplace la distribution gaussienne CDT |
| **v5.0** | Remplacement du flux chaotique par AES-256-CTR seekable parallèle |
| **≤v3.2** | Architecture flux chaotique 16 lanes (obsolète) |

> [!NOTE]
> Les ciphertexts `SHFTCT3` (≤v3.2) ne sont plus lisibles. Déchiffrer les anciens fichiers avec la version qui les a produits avant de migrer.

---

## Licence

*(à compléter selon votre choix — MIT, Apache 2.0, GPL, etc.)*
