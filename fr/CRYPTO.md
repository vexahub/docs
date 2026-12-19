# VexaHub - Spécification cryptographique

> **Version du document :** 39
>
> **Version du protocole :** 1
>
> **Statut :** (Brouillon) Accepté

**Voir aussi:** [Spécification cryptographique | Addenda](/fr/CRYPTO_ADDENDUM.md)

Ce document est l'unique source de vérité pour toutes les décisions cryptographiques de VexaHub. Toute modification des paramètres, algorithmes, chemins de dérivation ou formats binaires définis ici constitue un changement incompatible pour les comptes existants et **DOIT** incrémenter la version du protocole (voir [§13](#13-versionnage-du-protocole-et-migration)).

## 1. Vue d'ensemble

VexaHub est un service de stockage cloud **chiffré de bout en bout à connaissance zéro**. Le serveur n'a jamais accès aux mots de passe des utilisateurs, aux fichiers en clair, aux noms de fichiers, ni aux clés de chiffrement capables de déchiffrer les données des utilisateurs lors d'une utilisation normale.

Objectifs cryptographiques :

- Le serveur **ne peut pas** déchiffrer les fichiers des utilisateurs, même avec un accès complet à la base de données.
- Un attaquant ne volant que la base de données **ne peut pas** mener d'attaques par dictionnaire hors-ligne **(défense OPRF d'OPAQUE)**.
- Les changements de mot de passe **ne nécessitent pas** de rechiffrer les fichiers des utilisateurs.
- La mutation de fichiers est prise en charge **sans** vulnérabilités de réutilisation de nonce.
- Le partage entre utilisateurs est possible **sans** que le serveur n'apprenne le contenu partagé.
- **Résistance post-quantique** pour _l'échange de clés de partage_.
- **Cohérence** multiplateforme (web, bureau, futurs Android/iOS) grâce à une spécification publique et à des vecteurs de test partagés ([§14](#14-vecteurs-de-test)). Aujourd'hui, les primitives viennent de paquets distincts : OPAQUE, X-Wing, ML-DSA-65 et BLAKE3 sont des paquets Rust/WASM séparés, XChaCha20-Poly1305 vient de libsodium et HKDF de WebCrypto. Le protocole lui-même (dérivations, formats de blobs, AAD) est composé en TypeScript dans le client web (`engine.ts`). Un crate Rust unifié est prévu avec le second client ([§18](#18-questions-ouvertes-et-travaux-futurs)).

Objectifs explicitement non visés :

- La défense **contre** un serveur entièrement compromis agissant de connivence avec lui-même pour **attaquer un utilisateur** durant une session active. L'opt-in de session **persistante** ([§9.2](#92-sessions-persistantes-se-souvenir-de-moi-opt-in)) élargit cette surface et est documenté comme tel.
- La défense **contre** une **mise à jour client malveillante** poussée via le canal de distribution normal. Les builds **reproductibles** sont prévus dans les travaux futurs (voir [§18](#18-questions-ouvertes-et-travaux-futurs)).
- La défense **contre** un **attaquant** ayant le contrôle physique de l'appareil déverrouillé de l'utilisateur.

## 2. Primitives

| Objectif                         | Algorithme                                            | Paramètres                                                                                   |
| -------------------------------- | ----------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| AKE authentifié par mot de passe | OPAQUE ([RFC 9807][opaque_rfc])                       | Suite Ristretto255, `(3DH + ML-KEM-768)`                                                     |
| Étirement de clé (dans OPAQUE)   | Argon2id                                              | m = 131 072 Kio (128 Mio), t = 3, p = 4                                                      |
| AEAD symétrique                  | XChaCha20-Poly1305                                    | Nonces de 24 octets, tags de 16 octets                                                       |
| Dérivation de clé                | HKDF-SHA-512                                          | `info` à séparation de domaine, sel zéro                                                     |
| KEM hybride (Partage)            | X-Wing ([draft-connolly-cfrg-xwing-kem][xwing_draft]) | ML-KEM-768 + X25519, secret partagé de 32 octets                                             |
| KEM hybride (AKE OPAQUE)         | TripleDhKem (`opaque-ke`)                             | 3DH + encapsulation ML-KEM-768 dans KE1/KE2                                                  |
| Signatures numériques            | ML-DSA-65 (FIPS 204)                                  | Authenticité des invitations de partage, attestation d'appareil, rotation de clés            |
| CSPRNG                           | CSPRNG du système d'exploitation                      | `getrandom` (Rust), `crypto.getRandomValues` (web)                                           |
| Hygiène mémoire                  | `sodium.memzero` (web), crate `zeroize` (Rust)        | Web : `sodium.memzero` avec repli sur `fill(0)`. `Zeroizing<T>` ne concerne que le code Rust |

**Justification :**

- **Ristretto255** plutôt que **P-256** : groupe d'ordre premier, hash-to-curve plus simple, implémentations **temps-constant** mieux maintenues dans l'écosystème **Rust**.
- **Argon2id 128 Mio / t=3 / p=4** : au-dessus des recommandations **OWASP 2024** et des références du secteur (Bitwarden, 1Password se situent autour de 64 Mio), tout en restant en dessous du seuil de **~256 Mio** à partir duquel les allocations **WASM de Safari iOS** commencent à échouer. L'**OPRF d'OPAQUE** neutralise déjà les **attaques par précalcul** contre la base de données ; le coût d'**Argon2id** est une couche de **défense en profondeur** pour le cas où `serverSetup` est également **compromis**. Paramètres identiques et figés pour tous les utilisateurs à la version 1 du protocole. Aucune valeur de repli par utilisateur, aucun paramètre hétérogène.
- **XChaCha20-Poly1305** plutôt qu'**AES-GCM** : les nonces de 24 octets rendent la génération aléatoire de nonces sûre sans compteurs ; temps-constant sur toutes les plateformes ; aucune dépendance matérielle AES.
- **HKDF-SHA-512** : correspond au hash de la suite **OPAQUE**, universellement disponible, réservoir de sortie plus grand que **SHA-256** sans pénalité de performance dans ce contexte.
- **X-Wing** plutôt qu'un combineur **ML-KEM-768 + X25519** manuel : construction IND-CCA sécurisée formellement prouvée (IACR 2024) avec un combineur optimisé qui évite de hasher le texte chiffré ML-KEM. Sécurisé si **X25519** ou **ML-KEM-768** l'est. Élimine un combineur KDF personnalisé de notre surface d'attaque. Encore un **Internet-Draft IETF** ([draft-connolly-cfrg-xwing-kem][xwing_draft]) mais les algorithmes sous-jacents sont **finalisés par le NIST** et le format wire est stable.
- **TripleDhKem** plutôt que le **TripleDH** standard : la variante `TripleDhKem` de la crate `opaque-ke` augmente l'échange de clés **3DH d'OPAQUE** en faisant envoyer par le client une clé d'encapsulation **ML-KEM-768** dans **KE1** et en faisant encapsuler le serveur vers celle-ci dans **KE2**. Le secret partagé **ML-KEM** est mélangé dans le calendrier de clés aux côtés des **trois produits DH**. Cela ferme la menace de **collecte différée** sur les transcriptions de connexion. Un **attaquant** enregistrant des flux **OPAQUE** aujourd'hui **ne peut pas** dériver les clés de session avec un futur **CRQC**. L'OPRF **Ristretto255** reste classique ; un vol de **CRQC** + base de données + `serverSetup` permettrait des attaques hors-ligne sur les mots de passe, mais Argon2id 128 Mio reste comme dernière barrière. Il s'agit de l'**OPAQUE hybride le plus robuste** disponible aujourd'hui ; l'OPAQUE **entièrement** PQ ([draft-vos-cfrg-pqpake][pqpake_draft]) est prévu dans les **travaux futurs**.
- **ML-DSA-65** (Niveau 3 NIST) : correspond au niveau de sécurité de **ML-KEM-768** dans **X-Wing**. Sans signatures **PQ**, un **CRQC** pourrait forger des invitations de partage, des enregistrements d'appareils et des rotations de clés, compromettant le graphe de confiance **sans** jamais casser le chiffrement. Les tailles de signatures (~3,3 Ko) et les clés publiques (~1,95 Ko) sont plus grandes qu'**Ed25519** mais acceptables pour les opérations au niveau des métadonnées.

## 3. Hiérarchie des clés

<!-- markdownlint-disable MD033 -->
<img src="/public/vexahub-key-hierarchy.svg" alt="Hiérarchie des clés" width="700" />
<!-- markdownlint-enable MD033 -->

L'intermédiaire `masterKeyWrapper` existe par souci d'uniformité avec toutes les autres dérivations et pour éviter d'utiliser `exportKey` directement comme clé `AEAD`. Il n'apporte aucune sécurité supplémentaire par rapport à une tranche directe d'`exportKey`, mais maintient la cohérence du graphe de dérivation.

### 3.1 Récapitulatif des clés

| Clé                                 | Taille | Origine                                         | Durée de vie                      | Le serveur voit                          |
| ----------------------------------- | ------ | ----------------------------------------------- | --------------------------------- | ---------------------------------------- |
| password                            | var    | Saisie utilisateur                              | Frappe                            | Jamais                                   |
| exportKey                           | 64     | Sortie OPAQUE                                   | Session                           | Jamais                                   |
| masterKeyWrapper                    | 32     | HKDF(exportKey)                                 | Session                           | Jamais                                   |
| sessionKey                          | 64     | Sortie OPAQUE                                   | Session                           | Oui (pour cookie)                        |
| masterKey                           | 32     | CSPRNG à l'inscription                          | Permanent                         | Encapsulé seulement                      |
| localKey                            | 32     | CSPRNG à l'activation de « Se souvenir de moi » | Jusqu'à révocation ou déconnexion | Jamais                                   |
| collectionKey                       | 32     | CSPRNG à la création de collection              | Jusqu'à rotation                  | Encapsulé seulement                      |
| fileKey                             | 32     | CSPRNG à la création de fichier                 | Jusqu'à rotation                  | Encapsulé seulement                      |
| recoveryKey                         | 32     | HKDF(graine BIP39)                              | Récupération                      | Jamais                                   |
| Clé de désencapsulation X-Wing      | 32     | CSPRNG à l'inscription                          | Permanent                         | Encapsulé seulement                      |
| Clé d'encapsulation X-Wing (pub)    | 1216   | Dérivée de la clé de désencapsulation           | Permanent                         | En clair                                 |
| Graine de signature ML-DSA-65       | 32     | CSPRNG à l'inscription                          | Permanent                         | Encapsulé seulement                      |
| Clé de vérification ML-DSA-65 (pub) | 1952   | Dérivée de la graine de signature               | Permanent                         | En clair                                 |
| linkKey                             | 32     | CSPRNG (sans mdp) ou Argon2id (avec mdp)        | Accès au lien                     | Jamais (fragment ou dérivée côté client) |
| publicLinkWrapKey                   | 32     | HKDF(linkKey)                                   | Accès au lien                     | Copie du propriétaire seulement (`VXLW`) |
| localCacheKey                       | 32     | HKDF(masterKey)                                 | Session                           | Jamais                                   |
| searchIndexKey                      | 32     | HKDF(masterKey)                                 | Session                           | Jamais                                   |

## 4. Séparation de domaine HKDF

Format : `vexahub:v{VERSION_PROTOCOLE}:{objectif}[:{contexte}]`.

**Politique de sel :** Toutes les dérivations HKDF utilisent un **sel zéro de 32 octets**, sauf `shareWrapKey` qui utilise un **sel aléatoire de 32 octets**.

Pour les dérivations où l'**IKM** est uniformément aléatoire (ex. `masterKey`, `exportKey`, `collectionKey`, `fileKey`), un sel zéro n'a aucun impact sur la sécurité lorsque `info` est unique par objectif, et simplifie l'interopérabilité multiplateforme.

Pour `shareWrapKey`, l'**IKM** est le secret partagé **X-Wing** (sortie d'**un combineur KEM**), et non une sortie **CSPRNG** brute. Si le combineur venait à produire une sortie biaisée en raison d'un défaut d'implémentation ou d'une faiblesse dans l'un des **KEM** constitutifs, un sel aléatoire fournit une **couche de défense supplémentaire significative**. Le sel est transmis aux côtés du texte chiffré **X-Wing** dans l'enregistrement de partage et **n'a pas besoin d'être secret**.

| Dérivation                                             | Chaîne `info`                                                                                                                                                          | Longueur                     |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| masterKeyWrapper depuis exportKey                      | `vexahub:v1:masterKeyWrapper`                                                                                                                                          | 32                           |
| collectionKeyWrap depuis masterKey                     | `vexahub:v1:collectionKeyWrap:{collection_uuid}`                                                                                                                       | 32                           |
| fileKeyWrap depuis collectionKey                       | `vexahub:v1:fileKeyWrap:{file_uuid}`                                                                                                                                   | 32                           |
| contentIdKey depuis masterKey (par collection)         | `vexahub:v1:contentIdKey:{collection_uuid}`                                                                                                                            | 32                           |
| fileContentKey depuis fileKey                          | `vexahub:v1:fileContentKey`                                                                                                                                            | 32                           |
| fileMetadataKey depuis fileKey                         | `vexahub:v1:fileMetadataKey`                                                                                                                                           | 32                           |
| collectionMetadataKey depuis collectionKey             | `vexahub:v1:collectionMetadataKey`                                                                                                                                     | 32                           |
| segmentNonce depuis fileContentKey                     | `vexahub:v1:segmentNonce:` ‖ uint32_be(generation) ‖ uint64_be(segment_index)                                                                                          | 24                           |
| recoveryKey depuis la graine BIP39                     | `vexahub:v1:recoveryKey:{user_uuid}`                                                                                                                                   | 32                           |
| shareWrapKey depuis le secret partagé X-Wing           | `vexahub:v1:shareWrap:{share_uuid}`                                                                                                                                    | 32 (sel aléatoire 32 octets) |
| publicLinkWrapKey depuis linkKey                       | `vexahub:v1:publicLink:{link_id}`                                                                                                                                      | 32                           |
| jeton de session depuis sessionKey (côté serveur)      | `vexahub:v1:sessionToken`                                                                                                                                              | 32                           |
| localCacheKey depuis masterKey                         | `vexahub:v1:localCacheKey`                                                                                                                                             | 32                           |
| searchIndexKey depuis masterKey                        | `vexahub:v1:searchIndexKey`                                                                                                                                            | 32                           |
| childCollectionKeyWrap depuis la collectionKey parente | `vexahub:v1:childCollectionKeyWrap:{child_uuid}` (voir [Addenda §21](/fr/CRYPTO_ADDENDUM.md#21-création-de-sous-collection-par-un-éditeur)) | 32                           |
| shareWrapCopy depuis la masterKey                      | `vexahub:v1:shareWrapCopy:{share_uuid}`                                                                                                     | 32                           |
| publicLinkWrapCopy depuis la masterKey                 | `vexahub:v1:publicLinkWrapCopy:{link_id}`                                                                                                   | 32                           |
| shareCollectionKeyWrap depuis shareWrapKey             | `vexahub:v1:shareCollectionKeyWrap:{collection_uuid}`                                                                                       | 32                           |
| shareFileKeyWrap depuis shareWrapKey                   | `vexahub:v1:shareFileKeyWrap:{file_uuid}`                                                                                                   | 32                           |

> Les sels HKDF ne sont pas des secrets ; l'unicité est assurée exclusivement par le champ `info`.
>
> Un sel zéro simplifie l'interopérabilité multiplateforme et n'a aucun impact sur la sécurité lorsque `info` est unique par objectif.
>
> Tous les UUIDs intégrés dans les chaînes `info` HKDF **DOIVENT** être encodés en **binaire big-endian brut de 16 octets**, et non en texte avec tirets.
>
> Cela élimine toute ambiguïté de formatage entre plateformes et implémentations. Exemple : l'UUID `550e8400-e29b-41d4-a716-446655440000` est encodé en 16 octets `0x55 0x0e 0x84 ...`, et non en ASCII de 36 caractères.

La `collectionKey` dans `collectionMetadataKey` est unique par collection, donc aucun `collection_uuid` n'est nécessaire dans la chaîne `info`.

```rs
collectionMetadataKey = HKDF-SHA-512(
    ikm  = collectionKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:collectionMetadataKey",
    L    = 32
)
```

La `collectionKeyWrapKey` et la `fileKeyWrapKey` sont dérivées uniquement pour encapsuler/désencapsuler leurs clés stockées respectives :

```rs
collectionKeyWrapKey = HKDF-SHA-512(
    ikm  = masterKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:collectionKeyWrap:" || collection_uuid,
    L    = 32
)

fileKeyWrapKey = HKDF-SHA-512(
    ikm  = collectionKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:fileKeyWrap:" || file_uuid,
    L    = 32
)
```

Chaque côté d'un partage encapsule sa copie de `shareWrapKey` ([§5.15](#515-vxsw---copie-de-la-clé-dencapsulation-de-partage)) sous une clé dérivée de sa propre `masterKey`, et le propriétaire d'un lien public sa copie de `publicLinkWrapKey` ([§5.16](#516-vxlw---copie-de-la-clé-dencapsulation-de-lien)). Les clés de collection ([§5.8](#58-vxck---clé-de-collection-encapsulée)) et les clés de fichier ([§5.9](#59-vxfk---clé-de-fichier-encapsulée)) d'un partage sont encapsulées sous une clé dérivée de `shareWrapKey`, jamais sous `shareWrapKey` elle-même, qui encapsule déjà le `VXSH` :

```rs
shareWrapCopyKey = HKDF-SHA-512(
    ikm  = masterKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:shareWrapCopy:" || share_uuid,
    L    = 32
)

publicLinkWrapCopyKey = HKDF-SHA-512(
    ikm  = masterKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:publicLinkWrapCopy:" || link_id,
    L    = 32
)

shareCollectionKeyWrapKey = HKDF-SHA-512(
    ikm  = shareWrapKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:shareCollectionKeyWrap:" || collection_uuid,
    L    = 32
)

shareFileKeyWrapKey = HKDF-SHA-512(
    ikm  = shareWrapKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:shareFileKeyWrap:" || file_uuid,
    L    = 32
)
```

`shareWrapKey` est elle-même une sortie HKDF, uniformément aléatoire : la politique du sel zéro s'applique.

> `linkKey` est soit une sortie CSPRNG brute (lien sans mot de passe), soit une sortie Argon2id (lien protégé par mot de passe). Dans les deux cas, la séparation de domaine HKDF via `link_id` garantit des clés d'enveloppement distinctes par lien. Le sel zéro s'applique (même politique que pour les autres dérivations dont l'IKM provient du CSPRNG).

## 5. Formats de blob binaires

Tous les blobs chiffrés utilisent des formats binaires versionnés et auto-descriptifs, préfixés par 4 octets magiques, une version de format et un identifiant d'algorithme. Les parseurs **DOIVENT** vérifier les octets magiques, la version et l'algorithme avant le déchiffrement. Les valeurs inconnues **DOIVENT** provoquer une erreur, jamais un repli silencieux.

Le serveur vérifie les mêmes champs d'en-tête sur chaque blob qu'il reçoit, ainsi que sa taille (exacte ou minimale, selon chaque section) et son encodage base64url sans padding. Sinon, il refuse la requête (HTTP 400). Il ne peut pas vérifier le texte chiffré lui-même (zero-knowledge).

Identifiants d'algorithme :

- `0x01` -> XChaCha20-Poly1305
- `0x02` -> X-Wing (ML-KEM-768 + X25519)

Identifiants d'algorithme de signature :

- `0x10` -> ML-DSA-65

### 5.1 `VXWM` - Clé maître encapsulée (dérivée du mot de passe)

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXWM" (0x56 0x58 0x57 0x4D)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o masterKey + 16 o tag)
--------
Total : 78 octets
```

```rs
AAD : user_id (16 octets, UUID brut)
```

### 5.2 `VXRM` - Clé maître encapsulée (dérivée de la phrase de récupération)

Structure identique à `VXWM`, octets magiques distincts pour éviter toute utilisation croisée.

```rs
Décalage  Taille  Champ
0         4       Magique "VXRM" (0x56 0x58 0x52 0x4D)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o masterKey + 16 o tag)
Total : 78 octets
```

```rs
AAD : user_id (16 octets, UUID brut)
```

### 5.3 `VXFC` - Segment de contenu de fichier

```rs
Décalage  Taille   Champ
0         4        Magique "VXFC"
4         1        Version de format (0x01)
5         1        Identifiant d'algorithme (0x01)
6         16       ID de fichier (UUID, octets bruts)
22        4        Génération de fichier (uint32 BE)
26        8        Index de segment (uint64 BE)
34        24       Nonce (dérivé de manière déterministe)
58        N+16     Texte chiffré + tag
```

```rs
AAD = version ‖ alg_id ‖ file_id ‖ generation ‖ segment_index
// 1 + 1 + 16 + 4 + 8 = 30 octets
```

L'**AAD** lié à chaque segment est le tuple de **30 octets** `version ‖ alg_id ‖ file_id ‖ generation ‖ segment_index`. Cela lie chaque texte chiffré à sa position et sa génération, empêchant les attaques de réordonnancement et de retour en arrière dans un fichier.

### 5.4 `VXFM` - Métadonnées de fichier

```rs
Décalage  Taille   Champ
0         4        Magique "VXFM"
4         1        Version de format (0x01)
5         1        Identifiant d'algorithme (0x01)
6         16       ID de fichier (UUID, octets bruts)
22        4        Génération de fichier (uint32 BE)
26        24       Nonce (aléatoire)
50        N+16     Texte chiffré (métadonnées encodées en CBOR) + tag
```

```rs
AAD = version ‖ alg_id ‖ file_id ‖ generation
// 1 + 1 + 16 + 4 = 22 octets
```

Schéma CBOR pour les métadonnées en clair (CBOR canonique, [RFC 8949 §4.2.1][cbor_rfc]) :

```rs
{
  "n":  tstr,           // nom de fichier
  "m":  tstr,           // type MIME
  "s":  uint,           // taille en clair en octets
  "sc": uint,           // nombre total de segments
  "ct": uint,           // heure de création, secondes Unix
  "mt": uint,           // heure de modification, secondes Unix
  "h":  bstr .size 32,  // hash BLAKE3 du contenu en clair (intégrité)
}
```

> **Contraintes sur le nom de fichier :** Le champ `"n"` **DOIT** être validé par le client avant le chiffrement :
>
> - UTF-8 valide, normalisé NFC.
> - Maximum **1024 octets** (encodé).
> - **NE DOIT PAS** contenir d'octets nuls ni de caractères de contrôle (U+0000-U+001F, U+007F).
> - **NE DOIT PAS** être vide.
>
> Le serveur ne voit jamais les noms de fichiers en clair. La validation est une responsabilité uniquement côté client.
>
> **Exigence de nonce :** Un nonce aléatoire frais **DOIT** être généré à chaque chiffrement `VXFM`, y compris lors du rechiffrement à l'incrément de génération. La `fileMetadataKey` est dérivée depuis `fileKey` sans `generation` dans le chemin de dérivation, ce qui signifie que la clé de métadonnées est **stable entre les générations**. La réutilisation d'un nonce sous la même `fileMetadataKey` est catastrophique. Elle compromet la confidentialité de **XChaCha20-Poly1305**.
>
> Les implémenteurs **NE DOIVENT PAS** mettre en cache ni réutiliser un nonce `VXFM` précédent.
>
> **Vérification du nombre de segments :** Avant de démarrer un téléchargement, le client **DOIT** lire `sc` depuis `VXFM` et vérifier que le nombre de segments reçus correspond. Une discordance indique une troncature ou une falsification et le client **DOIT** interrompre le téléchargement sans exposer de contenu partiel. Cela détecte la troncature avant de consommer la bande passante, contrairement à la vérification du hash **BLAKE3** au [§6.5.9](#659-vérification-dintégrité-finale) qui ne s'exécute qu'après le téléchargement complet.

Les clés CBOR inconnues **DOIVENT** être préservées lors du rechiffrement pour permettre des ajouts de champs rétrocompatibles.

> Les parseurs **DOIVENT** rejeter les entrées **CBOR** non canoniques. Tout blob ou charge utile non conforme à l'encodage déterministe du [RFC 8949 §4.2.1][cbor_rfc] **DOIT** provoquer une erreur critique, **jamais** une acceptation silencieuse ou une recanonicalisation.

### 5.5 `VXCM` - Métadonnées de collection

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXCM"
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         16      ID de collection (UUID, octets bruts)
22        24      Nonce (aléatoire, frais à chaque écriture)
46        N+16    Texte chiffré (métadonnées encodées en CBOR) + tag
```

```rs
AAD = version ‖ alg_id ‖ collection_id
```

Schéma CBOR :

```json
{
  "n": tstr,   // nom de collection
  "ct": uint,  // heure de création
  "mt": uint,  // heure de modification
}
```

> **Exigence de nonce :** La `collectionMetadataKey` est stable pour la durée de vie d'une `collectionKey`. Un nonce aléatoire frais **DOIT** être généré à chaque écriture `VXCM` (renommage, mise à jour d'horodatage). La réutilisation d'un nonce sous la même `collectionMetadataKey` est catastrophique.
>
> Lors de la rotation d'une `collectionKey` (révocation de partage), la `collectionMetadataKey` change et l'espace de nonces est réinitialisé, mais cela **ne relâche pas** l'exigence de nonce frais.

### 5.6 `VXPS` - Blob de session persistante

Stocké **côté serveur** dans `persistent_sessions`. La `localKey` (32 octets **CSPRNG**, générée à l'activation de « Se souvenir de moi ») est stockée exclusivement dans `IndexedDB` sur l'appareil de l'utilisateur et **n'est jamais transmise au serveur**.

```rs
Décalage  Taille  Champ
0         4       Magique "VXPS"
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o masterKey + 16 o tag)
Total : 78 octets
```

```rs
AAD = user_id ‖ session_id (32 octets, UUID brut)
```

> `session_id` est un **UUID v4** généré **côté client** à l'activation, avant le chiffrement. Le client chiffre `VXPS` avec `user_id ‖ session_id` en **AAD**, puis envoie `{ sessionId, vxps, device }` à `POST /api/v1/auth/persistent-session/create`. Le serveur utilise `sessionId` comme id de la ligne `persistent_sessions` et répond **409** si cet id existe déjà.
>
> Le client **DOIT** stocker `session_id` aux côtés de `localKey` dans `IndexedDB` et l'inclure dans l'**AAD** à chaque chiffrement et déchiffrement `VXPS`. Cela lie cryptographiquement le blob à une session spécifique.
>
> Un blob `VXPS` d'une session révoquée **ne peut pas** être réutilisé dans une nouvelle.

### 5.7 `VXSK` - Clés de partage encapsulées

```rs
Décalage  Taille   Champ
0         4        Magique "VXSK"
4         1        Version de format (0x01)
5         1        Identifiant d'algorithme (0x01)
6         24       Nonce (aléatoire)
30        91       Texte chiffré (objet CBOR de 75 o + 16 o tag)
--------
Total : 121 octets
```

```rs
AAD : user_id (16 octets, UUID brut)
```

Schéma CBOR, clés dans l'ordre canonique (`ds` puis `xw`) :

```json
{
  "ds": bstr .size 32,    // graine ML-DSA-65 (et non la clé de signature étendue)
  "xw": bstr .size 32,    // clé de désencapsulation X-Wing (graine)
}
```

Clair CBOR : en-tête de map (1) + `"ds"` (3) + bstr(32) (34) + `"xw"` (3) + bstr(32) (34) = 75 octets.

> Les parseurs **DOIVENT** rejeter les entrées **CBOR** non canoniques. Tout blob ou charge utile non conforme à l'encodage déterministe du [RFC 8949 §4.2.1][cbor_rfc] **DOIT** provoquer une erreur critique, **jamais** une acceptation silencieuse ou une recanonicalisation.

### 5.8 `VXCK` - Clé de collection encapsulée

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXCK" (0x56 0x58 0x43 0x4B)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o collectionKey + 16 o tag)
--------
Total : 78 octets
```

```rs
// Copie du propriétaire, clé : collectionKeyWrapKey (§4)
AAD : user_id ‖ collection_id ‖ uint32_be(key_generation) // 36 octets

// Copie d'un partage, clé : shareCollectionKeyWrapKey (§4)
AAD : share_id ‖ collection_id ‖ uint32_be(key_generation) // 36 octets
```

`key_generation` est la génération de la `collectionKey` encapsulée. La copie du propriétaire est dans `collection_keys` ([§10.3](#103-tables-des-clés-de-fichiers-et-collections)), celle d'un partage dans `share_collection_keys` ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)), pour la collection partagée seulement. Une copie de partage à la génération `K` encapsule la même `collectionKey` que la copie du propriétaire, ou que le `VXCC` ([§5.14](#514-vxcc---clé-de-collection-encapsulée-par-la-collection-parente)), à la génération `K`.

> **Liaison de la génération :** `VXCK`, `VXFK` ([§5.9](#59-vxfk---clé-de-fichier-encapsulée)) et `VXCC` ([§5.14](#514-vxcc---clé-de-collection-encapsulée-par-la-collection-parente)) lient la génération de clé dans leur AAD : le serveur ne peut pas servir une clé plus ancienne, connue d'un destinataire révoqué, comme une plus récente, car la désencapsulation échoue. Il peut encore cacher une génération plus récente. Les clients **DEVRAIENT** garder en local la plus haute génération vue par collection et par fichier, et **NE DOIVENT PAS** chiffrer de nouveau contenu ni encapsuler une nouvelle clé sous une génération plus basse que celle qu'ils gardent.
>
> **Nouvelles générations :** une écriture qui ajoute une génération d'une `collectionKey` ou d'une `fileKey` la nomme avec `keyGeneration`, celle pour laquelle ses blobs sont encapsulés : la dernière plus un, lue dans le plan ou le fichier. Le serveur **DOIT** refuser toute autre sous le verrou de la clé (HTTP 409, avec la dernière génération) : il ne stocke jamais un blob à une génération que son AAD ne lie pas. Une requête renvoyée après être passée est refusée de la même façon, et la dernière génération qu'elle reçoit est celle qu'elle a envoyée. Cela couvre une rotation d'une clé de collection ou d'une clé de fichier ([§11.1](#111-révocation-de-partage)), un déplacement de fichier ([§11.4](#114-déplacement-de-fichier-entre-collections)), et une version avec une `fileKey` neuve ou un rechiffrement ([§6.5.6.1](#6561-commit)).

### 5.9 `VXFK` - Clé de fichier encapsulée

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXFK" (0x56 0x58 0x46 0x4B)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o fileKey + 16 o tag)
--------
Total : 78 octets
```

```rs
// Copie du propriétaire, clé : fileKeyWrapKey (§4)
AAD : collection_id ‖ file_id ‖ uint32_be(key_generation) // 36 octets

// Copie d'un partage, clé : shareFileKeyWrapKey (§4)
AAD : share_id ‖ file_id ‖ uint32_be(key_generation) // 36 octets
```

`key_generation` est la génération de la `fileKey` encapsulée dans `file_keys` ([§10.3](#103-tables-des-clés-de-fichiers-et-collections)). La copie du propriétaire est dans `file_keys`, celle d'un partage dans `share_file_keys` ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)), pour un partage de fichier seulement. Une copie de partage à la génération `K` encapsule la même `fileKey` que la copie du propriétaire à la génération `K`.

### 5.10 `VXSH` - Clé de partage encapsulée

```rs
Décalage  Taille   Champ
--------  ------   ---------------------------------------
0         4        Magique "VXSH"
4         1        Version de format (0x01)
5         1        Identifiant d'algorithme KEM (0x02 = X-Wing)
6         24       Nonce (aléatoire)
30        N+16     Texte chiffré (CBOR { "p": uint, "id": bstr, "kind": "file" | "collection" }) + tag
--------
Total : 80 octets (partage de fichier) / 86 octets (partage de collection)
```

```rs
AAD : sender_id ‖ recipient_id (32 octets, UUIDs bruts)
```

```json
// Objet CBOR interne (canonique, RFC 8949 §4.2.1) :

{
  "p":    uint,             // masque de bits de permission (voir §11.6)
  "id":   bstr .size 16,    // collection_id ou file_id, UUID brut de 16 octets
  "kind": tstr ("collection" | "file"),
}

// L'encodage déterministe RFC 8949 §4.2.1 ordonne les clés de map selon
// l'ordre lexicographique par octets de leur encodage CBOR canonique, ce qui
// pour les clés de type texte se réduit à longueur-puis-lexicographique.
// Les clés s'encodent comme suit :

    "p"    -> 0x61 0x70              (2 octets)
    "id"   -> 0x62 0x69 0x64         (3 octets)
    "kind" -> 0x64 0x6b 0x69 0x6e 0x64 (5 octets)

L'ordre canonique est donc : "p" -> "id" -> "kind", pour les deux types.

Disposition :

    En-tête de map (3 entrées, 0xa3)                        : 1 octet
    Clé "p" (0x61 0x70)                                     : 2 octets
    Valeur "p" : uint(1) (0x01)                             : 1 octet
    Clé "id" (0x62 0x69 0x64)                               : 3 octets
    Valeur "id" : en-tête bstr(16) (0x50) + 16 données      : 1 + 16 = 17 octets
    Clé "kind" (0x64 0x6b 0x69 0x6e 0x64)                   : 5 octets
    Valeur "kind" : tstr "collection" (0x6a + 10 octets)    : 1 + 10 = 11 octets
    Valeur "kind" : tstr "file"        (0x64 + 4 octets)    : 1 +  4 =  5 octets

Texte en clair CBOR (partage de collection) :
    1 + 2 + 1 + 3 + 17 + 5 + 11 = 40 octets
Texte en clair CBOR (partage de fichier) :
    1 + 2 + 1 + 3 + 17 + 5 +  5 = 34 octets

Total du blob chiffré :
    Partage de collection : 6 (en-tête) + 24 (nonce) + 40 (texte en clair) + 16 (tag) = 86 octets
    Partage de fichier :    6 (en-tête) + 24 (nonce) + 34 (texte en clair) + 16 (tag) = 80 octets
```

**Aucune clé :** le `VXSH` ne porte aucune clé, quel que soit le type. Les clés de collection et les clés de fichier n'arrivent au destinataire que sous forme de copies de partage ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)), servies une fois le partage accepté : une invitation refusée ne laisse donc aucune clé. Le `VXSH` lie quand même `"p"`, `"id"` et `"kind"` sous `shareWrapKey`, et le désencapsuler prouve que le destinataire a bien dérivé cette clé.

**Vérifications :** le serveur ne peut pas lire le texte en clair. Il vérifie l'en-tête et que la taille correspond au type du partage, 86 octets pour un partage de collection et 80 pour un partage de fichier, sur chaque route qui prend un `VXSH` (HTTP 400 sinon). Le destinataire vérifie le reste après la signature ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)) et **DOIT** rejeter le partage sauf si :

- la map a exactement `"p"`, `"id"` et `"kind"`, avec `"kind": "collection"` pour un partage de collection ou `"kind": "file"` pour un partage de fichier ;
- `"id"` est le `collection_id` ou le `file_id` de l'enregistrement de partage et `"kind"` son type ;
- `"p"` correspond à la colonne `permission` ([§11.6](#116-permissions-de-partage)).

L'ordre dans lequel l'encodeur _reçoit_ les champs n'a pas d'importance ; ce qui compte, c'est que l'encodeur **CBOR canonique** les émette dans l'ordre longueur-puis-lexicographique. Tout encodeur qui implémente l'encodage déterministe du [RFC 8949 §4.2.1][cbor_rfc] produit cet ordonnancement ; une implémentation **NE DOIT PAS** se fier à un comportement par défaut de bibliothèque qui ne serait pas déterministe. Les vecteurs de test au [§14](#14-vecteurs-de-test) **DOIVENT** vérifier une sortie identique octet par octet entre les implémentations.

Il s'agit d'une **défense en profondeur** aux côtés de la signature **ML-DSA-65**. Si une vérification de signature est **accidentellement** omise en raison d'un bug, la liaison **AAD** **empêche** quand même le serveur de rediriger des partages entre utilisateurs.

> Les parseurs **DOIVENT** rejeter les entrées **CBOR** non canoniques. Tout blob ou charge utile non conforme à l'encodage déterministe du [RFC 8949 §4.2.1][cbor_rfc] **DOIT** provoquer une erreur critique, **jamais** une acceptation silencieuse ou une recanonicalisation.

### 5.11 `VXPL` - Blob de lien public

Enveloppe une `collectionKey` ou une `fileKey` pour un accès anonyme via un lien public, un blob pour chaque génération de cette clé. Le blob est agnostique du type (les deux font 32 octets) ; l'enregistrement `public_links` côté serveur indique si la cible est un fichier ou une collection.

```rs
Offset  Taille  Champ
------  ------  ---------------------------------------
0       4       Magic "VXPL" (0x56 0x58 0x50 0x4C)
4       1       Version du format (0x01)
5       1       ID algorithme (0x01)
6       24      Nonce (aléatoire)
30      48      Texte chiffré (32 o clé + 16 o tag)
------
Total : 78 octets
```

```rs
AAD : link_id ‖ uint32_be(key_generation) // 20 octets
```

`key_generation` est la génération de la clé encapsulée : de la `fileKey` pour un lien de fichier, de la `collectionKey` pour un lien de collection. L'AAD empêche le serveur de servir une copie destinée à un autre lien ou à une autre génération.

**Dérivation de la clé d'enveloppement :**

```rs
publicLinkWrapKey = HKDF-SHA-512(
    ikm  = linkKey,
    salt = 32 octets zéro,
    info = "vexahub:v1:publicLink:" || link_id,
    L    = 32
)
```

`linkKey` est dérivée selon l'un des deux chemins, selon que le lien est protégé par mot de passe ou non :

**Lien sans mot de passe :**

```rs
linkKey = CSPRNG(32)
URL : /share/{token}#key={base64url(linkKey)}
```

La `linkKey` est placée dans le fragment de l'URL, qui n'est jamais envoyé au serveur. Le `token` est une valeur opaque aléatoire de 32 octets générée côté serveur, distincte de `link_id`.

**Lien protégé par mot de passe :**

```rs
linkKey = Argon2id(
    password  = mot de passe fourni par l'utilisateur (UTF-8, normalisé NFC),
    salt      = passwordSalt (32 octets, CSPRNG, stocké côté serveur),
    m         = 131072 Kio (128 Mio),
    t         = 3,
    p         = 4,
    L         = 32
)
URL : /share/{token}
```

Pas de fragment dans l'URL. Le visiteur accède au lien via `token`, le serveur renvoie `passwordSalt` (et `link_id`), et le client dérive `linkKey` à partir du mot de passe saisi par le visiteur. Le serveur ne voit jamais le mot de passe.

`/share/{token}` est la page de la webapp. Elle lit le lien par l'API `GET /api/v1/links/{token}`.

Les liens protégés par mot de passe sont limités à **5 tentatives par 15 minutes**. Au-delà, le serveur refuse l'accès jusqu'à la fin de la fenêtre. Le serveur ne sait jamais si un mot de passe est le bon : une tentative est une lecture du lien, comptée par compte ou par IP. Un visiteur qui a lu le lien une fois essaie les mots de passe hors ligne, contre Argon2id.

**Copies de clé :** un lien détient un `VXPL` pour chaque génération de la clé de sa cible, dans `public_link_keys`. Les anciennes versions et les anciens fichiers restent sous les anciennes clés, donc chaque génération compte.

- **Création :** `POST /api/v1/storage/files/{id}/link` ou `POST /api/v1/storage/collections/{id}/link` avec `{ linkId, keys: [{ keyGeneration, vxpl }], vxlw, passwordSalt, maxDownloads, expiresAt }`, par le propriétaire seulement. `maxDownloads` est pour un lien de fichier : une collection se parcourt et ses fichiers se choisissent un par un, donc un lien de collection ne prend pas de limite de téléchargements et prend fin avec son expiration ou sa révocation. `vxlw` est la copie de `publicLinkWrapKey` du propriétaire ([§5.16](#516-vxlw---copie-de-la-clé-dencapsulation-de-lien)), et un `passwordSalt` d'une autre taille que 32 octets est refusé (HTTP 400). Sous le verrou de la cible, celui que prend chaque écriture qui ajoute une génération, le serveur **DOIT** refuser `keys` s'il ne contient pas exactement une copie pour chaque génération de la clé de la cible (HTTP 400, avec les générations attendues). Une collection en attente de rotation ne prend aucun lien (HTTP 409, avec les collections à faire tourner d'abord, [§11.1](#111-révocation-de-partage)) : son propriétaire la fait tourner d'abord.
- **Nouvelles générations :** chaque écriture qui ajoute une génération de la clé de la cible donne une copie à chaque lien **actif**, avec `linkKeys: [{ linkId, vxpl }]` : une version d'un fichier périmé ([§6.5.6.1](#6561-commit)), une rotation de clé de fichier ou de collection ([§11.1](#111-révocation-de-partage)), un déplacement de fichier ([§11.4](#114-déplacement-de-fichier-entre-collections)). Le serveur **DOIT** refuser `linkKeys` s'il ne couvre pas chaque lien actif de la cible exactement une fois (HTTP 409, avec les liens attendus). Un lien est actif tant qu'il n'est ni révoqué, ni expiré, ni à sa limite de téléchargements, ou s'il est suspendu par la modération sans avoir pris fin entre-temps (plus bas) : les autres ne servent plus jamais, donc ils ne reçoivent pas de copie. Les plans de ces écritures listent les liens actifs avec leur `ownerVxlw`.
- **Lien de fichier :** servi tant que le lien détient une copie à `files.content_key_generation`, renvoyée comme `vxpl` avec sa `keyGeneration`. Le contenu et `files.vxfm` sont sous la clé du contenu, donc le serveur sert directement `files.vxfm`. Sans cette copie, le serveur répond HTTP 410.
- **Lien de collection :** le serveur renvoie toutes les copies du lien, la plus récente d'abord (`keys`), et le `VXCM` sous la dernière clé (`vxcmKeyGeneration`). Il liste les fichiers dont la clé du contenu (la ligne `file_keys` à `files.content_key_generation`) est encapsulée sous une génération dont le lien détient une copie, chacun avec ce `VXFK` et sa `collectionKeyGeneration`. Le visiteur prend la copie de cette génération. Chaque rotation de la collection donne sa copie au lien, donc la copie la plus récente est sur la dernière clé : sans elle, le serveur répond HTTP 410.
- **Collections en dessous :** un lien de collection atteint chaque collection sous sa collection, aucune dans la corbeille, quel qu'en soit le créateur. Le lien ouvre sur sa collection les générations dont il détient une copie, et sur chaque collection en dessous les générations des `VXCC` ([§5.14](#514-vxcc---clé-de-collection-encapsulée-par-la-collection-parente)) encapsulés sous une génération qu'il ouvre sur le parent. Le visiteur parcourt l'arbre un niveau à la fois. `GET /api/v1/links/{token}/collections/{collectionId}/collections` liste les collections juste sous une collection que le lien atteint, chacune avec son `VXCM` sous sa dernière clé (`vxcmKeyGeneration`) et les `VXCC` que le lien ouvre (`childKeys`), du plus récent au plus ancien : une collection dont le lien n'ouvre pas la dernière clé est laissée de côté. `GET /api/v1/links/{token}/collections/{collectionId}/files` liste les fichiers d'une collection que le lien atteint dont la clé du contenu est encapsulée sous une génération que le lien ouvre sur elle, et `GET /api/v1/links/{token}/collections/{collectionId}/files/{fileId}/download` les sert, selon la même règle.

> **Les paramètres Argon2id** sont identiques à ceux de l'enregistrement OPAQUE dans [§2](#2-primitives). C'est intentionnel : la même implémentation WASM/native est réutilisée, et le coût est approprié pour une opération de déverrouillage unique.

**Schéma côté serveur :**

```sql
CREATE TABLE public_links (
    id              UUID PRIMARY KEY,        -- link_id, UUID v7 généré côté client
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    file_id         UUID REFERENCES files(id) ON DELETE CASCADE,
    collection_id   UUID REFERENCES collections(id) ON DELETE CASCADE,
    token           TEXT NOT NULL UNIQUE,     -- 32 octets aléatoires, base64url
    owner_vxlw      BYTEA NOT NULL,           -- VXLW, 78 octets (§5.16)
    password_salt   BYTEA,                    -- 32 octets ou NULL (sans mot de passe)
    max_downloads   INTEGER,                  -- NULL = illimité
    download_count  INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ,              -- NULL = pas d'expiration
    revoked_at      TIMESTAMPTZ,
    moderated_at    TIMESTAMPTZ,              -- désactivé par la modération (revoked_at est aussi posé)
    moderation_case_id UUID,
    owner_revoked_at TIMESTAMPTZ,             -- révoqué par son propriétaire, définitivement
    marked_at       TIMESTAMPTZ,              -- terminé, sa cible marquée pour une clé neuve
    CONSTRAINT public_links_target_check CHECK (
        (file_id IS NOT NULL AND collection_id IS NULL)
        OR (file_id IS NULL AND collection_id IS NOT NULL)
    )
);

CREATE INDEX ON public_links (token) WHERE revoked_at IS NULL;
CREATE INDEX ON public_links (user_id) WHERE revoked_at IS NULL;
CREATE INDEX ON public_links (expires_at)
    WHERE marked_at IS NULL AND expires_at IS NOT NULL;

-- Un VXPL pour chaque génération de la clé de la cible
CREATE TABLE public_link_keys (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    link_id         UUID NOT NULL REFERENCES public_links(id) ON DELETE CASCADE,
    vxpl            BYTEA NOT NULL,           -- 78 octets, sous publicLinkWrapKey
    key_generation  INTEGER NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX public_link_keys_active
    ON public_link_keys (link_id, key_generation);
```

**Fin d'un lien :** un lien cesse de servir définitivement quand son propriétaire le révoque, quand il expire, et avec le dernier téléchargement qu'il permet. Ses visiteurs peuvent garder la clé, donc sa cible en prend une neuve, comme après une révocation de partage ([§11.1](#111-révocation-de-partage)). Rien ne tourne tout de suite, et le propriétaire n'a pas besoin d'être en ligne. Le serveur marque la cible une fois, et pose `marked_at` :

- **Lien de fichier :** le fichier est marqué `key_rotation_pending = TRUE`. Il est périmé ([§6.5.6.1](#6561-commit)) : sa prochaine version prend une `fileKey` neuve, et une version qui garde la clé est refusée (HTTP 409), y compris une version en cours quand la marque est validée. Le propriétaire **PEUT** faire tourner la clé du fichier plus tôt ([§11.1](#111-révocation-de-partage)).
- **Lien de collection :** la collection et toutes les collections en dessous, corbeille comprise, sont marquées `key_rotation_pending = TRUE`. Elles attendent leur rotation comme après une révocation de partage ([§11.1](#111-révocation-de-partage)).

Quand le serveur marque :

- **Révocation par le propriétaire :** `DELETE /api/v1/storage/files/{id}/links/{linkId}` ou `DELETE /api/v1/storage/collections/{id}/links/{linkId}`. Dans une seule transaction, sous le verrou de la cible, le serveur pose `revoked_at` et `owner_revoked_at` et marque la cible, sauf si elle l'est déjà. Ses **visiteurs sont refusés immédiatement**. Le propriétaire peut révoquer tout lien qu'il n'a pas encore révoqué : actif, expiré, épuisé ou suspendu. Un lien déjà révoqué par son propriétaire répond HTTP 404.
- **Dernier téléchargement :** le téléchargement qui atteint `max_downloads` marque la cible dans la transaction qui le compte.
- **Expiration :** une tâche serveur marque les cibles des liens expirés toutes les minutes. Le lien refuse ses visiteurs dès son `expires_at`, mais jusqu'à la tâche une version peut encore garder la clé.
- **Téléchargement refusé :** un téléchargement refusé avant de commencer est décompté, sous le verrou de la cible. Un lien marqué perd sa marque, sauf si la clé de la cible a pris une nouvelle génération entre-temps : le lien n'en a pas de copie, donc le téléchargement compte comme utilisé et la marque reste. Un lien épuisé sert de nouveau, un lien expiré est marqué de nouveau par la tâche suivante. La marque de la cible reste : au pire une rotation de plus. Un téléchargement coupé ou annulé garde son décompte, et ses reprises n'en prennent aucun.

Chaque marque prend le verrou de la cible avant la ligne du lien, le verrou que prend chaque écriture qui ajoute une génération. Une écriture en cours se termine d'abord, la suivante voit la marque.

La clé enveloppée dans `VXPL` est la **vraie** `fileKey` ou `collectionKey`. Un visiteur qui a gardé le `VXPL` et la `linkKey` peut encore déchiffrer le contenu écrit sous cette clé avant la fin du lien. C'est la même limitation inhérente au E2EE que la révocation de partage ([§11.1](#111-révocation-de-partage)). Le rechiffrement ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)) s'y applique aussi : la fin d'un lien de fichier marque le fichier à rechiffrer.

**Modération :** le serveur peut désactiver un lien signalé. Il pose `moderated_at` et `revoked_at` et enregistre le `moderation_case_id`, si bien que tout contrôle d'accès refuse le lien. Une suspension ne marque rien, puisqu'elle peut être levée : le lien continue de recevoir une copie de chaque nouvelle génération de la clé de sa cible, donc une suspension levée le retrouve entier. Annuler la décision le rétablit, sauf si son propriétaire l'a révoqué ou si sa cible a été marquée entre-temps (`owner_revoked_at` ou `marked_at` posé). Le serveur ne voit jamais le contenu derrière le lien, sauf si le signalement lui fournit la clé du lien (par exemple une URL complète sans mot de passe avec son fragment `#key=`). La modération agit sur l'accès, pas sur le chiffrement.

> **`link_id` vs `token` :** `link_id` (UUID) est généré côté client et utilisé dans la chaîne `info` HKDF et l'AAD. `token` (32 octets aléatoires) est généré côté serveur comme valeur opaque de recherche pour le chemin URL. Cette séparation empêche le serveur de manipuler la liaison cryptographique : même si le serveur intervertit les valeurs `token` entre les liens, la non-correspondance de l'AAD sur `link_id` provoque l'échec du déchiffrement.

### 5.12 `VXMC` - Entrée du cache local de métadonnées

Chiffre une entrée du cache local de métadonnées du client web dans `IndexedDB`. Jamais envoyé au serveur.

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXMC" (0x56 0x58 0x4D 0x43)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        N+16    Texte chiffré + tag
--------
Minimum : 46 octets
```

```rs
AAD = en-tête (6 octets) ‖ user_id ‖ entry_id (38 octets, UUIDs bruts)
```

Clé : `localCacheKey` ([§3.1](#31-récapitulatif-des-clés), [§4](#4-séparation-de-domaine-hkdf)), dérivée de `masterKey` et conservée dans le Crypto Worker pendant la session.

### 5.13 `VXSI` - Index de recherche chiffré

L'index de recherche chiffré des fichiers et collections de l'utilisateur, construit par le client et stocké côté serveur dans la table `search_index` (une ligne par utilisateur) via `GET`, `PUT` et `DELETE /api/v1/storage/search/index`. La recherche se fait entièrement dans le client : le serveur ne voit jamais une requête ni un nom.

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXSI" (0x56 0x58 0x53 0x49)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         1       Identifiant de compression (0x01 = deflate-raw)
7         2       Nombre de blocs B (uint16 big-endian, au moins 1)
9         ...     B blocs : nonce (24, aléatoire) ‖ texte chiffré ‖ tag (16)
--------
Taille : 9 + 40 x B + P octets, P étant la longueur du clair rembourré ci-dessous.
```

**Encodage**, dans cet ordre :

1. Les documents en CBOR canonique (ci-dessous).
2. Compressés en deflate-raw ([RFC 1951][deflate_rfc], sans enveloppe zlib ni gzip) : `C`, de longueur `Lc`.
3. Cadrés et rembourrés : `uint32_be(Lc) ‖ C ‖ octets nuls`, jusqu'à `P = Padmé(4 + Lc)` octets.
4. Découpés en blocs de 4 Mio (4 194 304 octets) de clair : chaque bloc contient exactement 4 Mio sauf le dernier, qui contient le reste (au moins 1 octet). `B = ceil(P / 4 Mio)`.
5. Chaque bloc chiffré en XChaCha20-Poly1305 sous `searchIndexKey`, avec son propre nonce aléatoire.

```rs
AAD(i) = en-tête (9 octets) ‖ user_id (16 octets, UUID brut) ‖ uint16_be(i) // 27 octets, i = indice du bloc à partir de 0
```

Le nombre de blocs est dans l'en-tête et l'indice de chaque bloc dans son AAD : un bloc retiré, répété ou déplacé ne se déchiffre pas.

```rs
Padmé(N), N >= 2 :
    E = floor(log2(N))
    S = floor(log2(E)) + 1
    Z = E - S
    Padmé(N) = N                      si Z <= 0
    Padmé(N) = ceil(N / 2^Z) x 2^Z    sinon
```

Padmé arrondit la longueur au multiple de `2^Z` supérieur : au plus environ 12 % d'octets en plus, et la taille indique l'ordre de grandeur de l'index, pas sa longueur exacte.

**Décodage :** un lecteur **DOIT** rejeter le blob, comme un déchiffrement échoué, quand l'identifiant de compression est inconnu, que `B` vaut 0, que la taille ne correspond pas à `B` blocs découpés comme ci-dessus, qu'un bloc ne se déchiffre pas, que `Lc > P - 4`, que `P != Padmé(4 + Lc)`, qu'un octet de rembourrage n'est pas nul, ou que des octets suivent la fin du flux deflate. Les autres identifiants de compression sont réservés.

```rs
searchIndexKey = HKDF-SHA-512(
    ikm  = masterKey,
    salt = 32 octets nuls,
    info = "vexahub:v1:searchIndexKey",
    L    = 32
)
```

**Clair :** les documents bruts, jamais l'export interne d'une librairie de recherche. Le client reconstruit son index en mémoire à partir d'eux après déchiffrement : le format ne dépend d'aucune librairie.

```json
{
  "d": [
    {
      "k":  uint,              // 0 = fichier, 1 = collection
      "m":  tstr,              // type MIME, absent pour les collections
      "n":  tstr,              // nom
      "p":  bstr .size 16,     // collection_id (fichier) ou parent_id (collection), UUID brut, absent pour la collection racine
      "id": bstr .size 16,     // file_id ou collection_id, UUID brut
      "mt": uint,              // date de modification, secondes unix
    }
  ],
  "v": uint,
}
```

Les champs optionnels (`m`, `p`) sont omis quand ils n'ont pas de valeur, jamais encodés en `null`. Ordre canonique : `d` < `v` au premier niveau, et `k` < `m` < `n` < `p` < `id` < `mt` dans une entrée. Les parseurs **DOIVENT** rejeter un CBOR non canonique. Une valeur de `v` inconnue **DOIT** provoquer une reconstruction complète, jamais une lecture partielle.

**Périmètre :** uniquement les fichiers et collections de l'utilisateur qui ne sont pas dans la corbeille. Les éléments partagés avec l'utilisateur ne sont pas indexés.

**Écritures :**

- Chaque `PUT` **DOIT** utiliser un nonce aléatoire neuf pour chaque bloc : `searchIndexKey` est stable tant que `masterKey` ne change pas.
- **Version des données :** un nombre qui augmente à chaque changement des fichiers ou collections de l'utilisateur (création, renommage, déplacement, mise à la corbeille, restauration, suppression). Il vaut 0 avant le premier. Il peut aussi augmenter sur un changement que l'index ne montre pas : le client reconstruit alors le même résultat, et ne manque jamais un changement.
- `GET` renvoie `{ vxsi, builtFrom, dataVersion, stale }`. `builtFrom` est la version des données à partir de laquelle l'index stocké a été construit (`null` sans index), `dataVersion` la version actuelle. `stale` vaut `true` sans index ou quand `builtFrom < dataVersion`.
- `PUT` porte `{ vxsi, builtFrom }`. `builtFrom` est la `dataVersion` que le client a lue **avant** de lister les données à partir desquelles il construit, jamais une plus récente : un changement qui arrive pendant la construction laisse le nouvel index périmé au lieu d'en manquer. Un `builtFrom` au-dessus de la version actuelle est refusé.
- Le serveur ne garde un `PUT` que si son `builtFrom` n'est pas plus petit que celui stocké : un client lent ne peut pas écraser un index récent par une construction plus ancienne.
- Le client reconstruit et renvoie l'index quand `stale` vaut `true`, quand le décodage échoue, ou quand `v` est inconnu. La `dataVersion` de ce `GET` est le `builtFrom` de la reconstruction.
- Un changement de mot de passe ou une récupération laissent `VXSI` valide (`masterKey` ne change pas). Une réinitialisation destructive et une suppression de compte le suppriment.

**Modèle de confiance :** `VXSI` est un cache, jamais une source de vérité.

- Le serveur ne peut ni lire ni forger d'entrées (AEAD, clé dérivée de `masterKey`, AAD lié à `user_id`).
- Le serveur peut le supprimer ou servir une version plus ancienne. Le client **DOIT** donc vérifier chaque résultat contre les données réelles (l'élément existe encore et son `VXFM` / `VXCM` se déchiffre) avant de l'afficher, et écarter les entrées qui ne passent pas.
- Le serveur connaît la taille du blob et le moment où il change. Le rembourrage limite la taille à l'ordre de grandeur de l'index, y compris face à quelqu'un qui choisit une partie des noms et regarde la taille changer. Le nombre de fichiers et de collections est déjà connu du serveur.
- Un serveur qui sert un `VXSI` plus ancien peut rendre la recherche **incomplète** : la vérification de chaque résultat écarte les entrées qui n'existent plus, mais ne peut pas ajouter celles que l'ancien index n'a jamais eues. Le serveur peut déjà masquer des éléments dans les listes, ce n'est donc pas une capacité nouvelle.

`IndexedDB` peut garder une copie locale du même blob avec son `builtFrom` ([§9.6.1](#961-clients-web)).

### 5.14 `VXCC` - Clé de collection encapsulée par la collection parente

Encapsule la `collectionKey` d'une sous-collection sous la `collectionKey` de sa parente. Chaque sous-collection en a un par `key_generation`, qu'elle ait été créée par le propriétaire ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)) ou par un éditeur ([Addenda §21](/fr/CRYPTO_ADDENDUM.md#21-création-de-sous-collection-par-un-éditeur)) ; une collection racine n'en a pas. Un partage n'a de copies que pour sa collection partagée et ouvre tout ce qui est dessous par la chaîne de `VXCC`.

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXCC" (0x56 0x58 0x43 0x43)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o collectionKey + 16 o tag)
--------
Total : 78 octets
```

```rs
AAD : parent_id ‖ collection_id ‖ uint32_be(parent_key_generation) // 36 octets
Clé : childCollectionKeyWrapKey (§4)
```

`parent_key_generation` est la génération de la `collectionKey` parente sous laquelle le blob est encapsulé : un `VXCC` ne se désencapsule qu'avec la clé parente de cette génération.

Le magique distinct indique à tout lecteur de désencapsuler avec la `collectionKey` parente, jamais avec une `masterKey`. La séparation de domaine avec `VXCK` vient de la dérivation `childCollectionKeyWrap` et de l'AAD, pas du magique.

Stockage côté serveur : `child_collection_keys` ([§10.3](#103-tables-des-clés-de-fichiers-et-collections)), une ligne par `key_generation` de la sous-collection, commune au propriétaire et à chaque partage qui l'atteint ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)). Un `VXCC` ne porte aucune liaison à un utilisateur : les mêmes octets servent à tous, et l'accès reste contrôlé côté serveur. Un `VXCC` n'est jamais stocké dans une colonne `vxck`.

Un nouveau `VXCC` est toujours encapsulé sous la **dernière** `key_generation` de la `collectionKey` de sa parente. Une rotation de la parente laisse les `VXCC` en dessous tels quels : ils restent sous l'ancienne génération de la parente, que le propriétaire et les partages gardent, jusqu'à ce que la sous-collection tourne à son tour ([§11.1](#111-révocation-de-partage)).

**`VXCK` du propriétaire :** le propriétaire garde un `VXCK` pour les collections qu'il crée, pour les ouvrir sans la chaîne. Pour une collection créée par un éditeur, son client **DEVRAIT** ajouter son propre `VXCK` pour chaque génération en `VXCC` ([Addenda §21.3](/fr/CRYPTO_ADDENDUM.md#213-accès)), et **DOIT** l'envoyer avec un déplacement à la racine, où aucune clé parente ne peut l'encapsuler ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)). Le `VXCC` reste, pour les partages qui l'ouvrent avec la clé parente.

### 5.15 `VXSW` - Copie de la clé d'encapsulation de partage

Chaque côté d'un partage garde sa propre copie de `shareWrapKey` ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)), encapsulée sous une clé dérivée de sa propre `masterKey`. Cette copie permet à un côté de retrouver `shareWrapKey` sans la désencapsulation X-Wing : une fois les deux copies posées, le partage ne dépend plus de la paire de clés de partage.

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXSW" (0x56 0x58 0x53 0x57)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o shareWrapKey + 16 o tag)
------
Total : 78 octets
```

```rs
AAD : share_id ‖ user_id ‖ role // 33 octets, role : 0x01 expéditeur, 0x02 destinataire
Clé : shareWrapCopyKey (§4)
```

`user_id` est le côté qui détient la copie. L'AAD empêche le serveur de servir une copie à l'autre côté ou pour un autre partage. Le serveur vérifie le format comme pour tout autre blob ([§5](#5-formats-de-blob-binaires)).

Stockage côté serveur : `shares.sender_vxsw` (posé à la création) et `shares.recipient_vxsw` (posé à l'acceptation, ou plus tôt par une rotation de la paire de clés de partage, voir [§11.3](#113-rotation-de-la-paire-de-clés-de-partage)). Chaque côté ne reçoit jamais que sa propre copie.

### 5.16 `VXLW` - Copie de la clé d'encapsulation de lien

Le propriétaire d'un lien public garde une copie de `publicLinkWrapKey` ([§5.11](#511-vxpl---blob-de-lien-public)), encapsulée sous une clé dérivée de sa `masterKey`. La `linkKey` n'existe que dans le fragment de l'URL ou dans le mot de passe, donc cette copie est ce qui permet au propriétaire d'encapsuler une nouvelle génération de la clé de la cible pour le lien ([§5.11](#511-vxpl---blob-de-lien-public)), depuis n'importe quel appareil, sans l'URL ni le mot de passe.

```rs
Décalage  Taille  Champ
--------  ------  ---------------------------------------
0         4       Magique "VXLW" (0x56 0x58 0x4C 0x57)
4         1       Version de format (0x01)
5         1       Identifiant d'algorithme (0x01)
6         24      Nonce (aléatoire)
30        48      Texte chiffré (32 o publicLinkWrapKey + 16 o tag)
------
Total : 78 octets
```

```rs
AAD : link_id ‖ user_id // 32 octets
Clé : publicLinkWrapCopyKey (§4)
```

`user_id` est le propriétaire du lien. La copie est envoyée à la création et obligatoire (HTTP 400 sinon). Le serveur la stocke dans `public_links.owner_vxlw`, vérifie son format comme pour tout autre blob ([§5](#5-formats-de-blob-binaires)), et ne la renvoie qu'au propriétaire, dans les plans de rotation. Elle n'est jamais encapsulée sous une clé de collection : un membre révoqué d'un partage la garderait et lirait toutes les copies suivantes du lien.

## 6. Chiffrement de fichier

### 6.1 Segmentation

Les fichiers sont divisés en segments de texte clair de taille fixe. Taille de segment MVP : **1 Mio** (1 048 576 octets). Le dernier segment peut être plus court. La taille de segment fixe permet des requêtes Range précises à l'octet sur le texte chiffré, des envois reprenables via `tus`, et un traitement parallèle.

Les fichiers de zéro octet sont **pris en charge**. Un fichier avec N=0 octets en texte clair produit zéro segment, `ciphertext_length = 0`, et `VXFM.sc = 0`. La vérification du nombre de segments **DOIT** passer pour `sc = 0` avec **zéro** segment reçu. Le hachage d'intégrité **BLAKE3** dans `VXFM` **DOIT** être calculé sur une entrée vide.

### 6.2 Dérivation de nonce par segment

Les nonces de segment sont dérivés de manière déterministe à partir de la génération du fichier et de l'index du segment :

```rs
nonce = HKDF-SHA-512(
    ikm  = fileContentKey,
    salt = 32 octets nuls,
    info = "vexahub:v1:segmentNonce:" ‖ uint32_be(generation) ‖ uint64_be(segment_index),
    L    = 24
)
```

### 6.3 Compteur de génération de fichier (mutabilité)

Chaque fichier porte un compteur `generation` commençant à `0` à la création. **Toute modification du contenu d'un fichier incrémente `generation` de 1** avant le re-chiffrement. La nouvelle génération est stockée côté serveur de manière atomique avec les nouveaux blobs de texte chiffré.

Cela prévient la vulnérabilité catastrophique de réutilisation de nonce XChaCha20-Poly1305 qui surviendrait autrement lors du re-chiffrement d'un segment modifié avec la même paire `(fileContentKey, segment_index)`. En incluant `generation` dans l'info HKDF, chaque modification produit un espace de nonce neuf.

**Invariants obligatoires :**

- Le serveur **DOIT** rejeter tout envoi dont la valeur `generation` est inférieure ou égale à `files.max_generation`, la plus haute génération jamais validée pour ce fichier. `max_generation` est mise à jour dans la même transaction que `generation` à chaque commit, et une restauration de version ne la fait jamais reculer ([§19.5](#195-versions-de-fichiers)) : une génération n'est donc jamais réutilisée sous la même `fileContentKey`.
- Le serveur **DOIT** stocker `generation` dans la ligne du fichier et la retourner avec les métadonnées du fichier afin que les clients puissent vérifier la monotonicité.
- Lorsqu'un client envoie une nouvelle génération, tous les segments appartenant à cette génération **DOIVENT** être envoyés de manière atomique (commit transactionnel ou par étapes). Les envois de génération partiels **DOIVENT** être supprimés par le ramasse-miettes après un court TTL.
- Les clients **DOIVENT** refuser de déchiffrer un segment dont le champ `generation` dans l'en-tête `VXFC` ne correspond pas à la génération attendue issue des métadonnées du fichier.

Le champ `generation` est sur 32 bits, offrant 4 milliards de modifications par fichier. C'est effectivement illimité pour toute charge de travail réaliste.

### 6.4 Séparation des clés de contenu et de métadonnées

`fileContentKey` et `fileMetadataKey` sont dérivées du même `fileKey` via des chaînes d'info HKDF distinctes. Cela empêche toute réutilisation croisée de nonces entre les segments de contenu et les blobs de métadonnées.

> **Avertissement aux implémenteurs :** `fileMetadataKey` n'inclut **PAS** `generation` dans son chemin de dérivation. Elle est stable à travers toutes les générations d'un fichier. C'est voulu.
>
> La séparation de la clé de métadonnées des clés de contenu est l'objectif. Cependant, cela signifie que chaque chiffrement `VXFM` **DOIT** utiliser un nonce aléatoire neuf. Voir [§5.4](#54-vxfm---métadonnées-de-fichier) pour l'exigence de nonce explicite.

### 6.5 Identification du contenu et intégration des envois reprenables

VexaHub utilise le protocole d'envoi reprenable [tus 1.0.0][tus_protocol] pour les envois de fichiers entre clients et serveur, avec une exception : les fichiers dont le clair fait moins de **5 Mio** sont envoyés en une seule requête à `POST /api/v1/uploads/direct` (corps multipart avec un champ `metadata` qui porte `vxfm`, et `vxfk` avec `collectionKeyGeneration`, plus `keyGeneration` pour un fichier existant, pour un nouveau fichier, un fichier périmé ou un rechiffrement seulement ([§6.5.6.1](#6561-commit)), et les paramètres d'envoi, et une partie fichier `ciphertext`). Le serveur refuse un envoi direct dont le texte chiffré dépasse **5 Mio + 370 octets** (5 segments de 74 octets de surcoût). Le format du texte chiffré est identique dans les deux cas. Cette section spécifie comment la conception cryptographique s'intègre avec **tus**, et comment le **client** identifie le contenu du fichier d'une manière qui préserve la garantie **zéro-connaissance**.

### 6.5.1 Objectifs

- Permettre à un **client** de détecter qu'un envoi précédemment interrompu existe sur le serveur et de le reprendre depuis le bon décalage, **sans** renvoyer les segments déjà transférés.
- Permettre à un **client** de détecter que le fichier que l'utilisateur est sur le point d'envoyer **existe déjà** dans son compte, et proposer de le passer, le remplacer ou le dupliquer.
- Préserver la propriété **zéro-connaissance** : le serveur **NE DOIT PAS** être capable de déterminer le contenu en texte clair d'un fichier à partir de son identifiant de contenu, et **NE DOIT PAS** être capable de détecter que deux utilisateurs distincts possèdent le même fichier en texte clair.

### 6.5.2 Identifiant de contenu par utilisateur

Pour **chaque** fichier, le **client** calcule un identifiant de contenu sous forme de hachage à clé lié au `masterKey` de l'utilisateur :

```rs
contentIdKey = HKDF-SHA-512(
    ikm  = masterKey,
    salt = 32 octets nuls,
    info = "vexahub:v1:contentIdKey:" || collection_uuid,
    L    = 32
)

content_id = BLAKE3_keyed(contentIdKey, plaintext)   // 32 bytes
```

Propriétés :

- **Déterministe par utilisateur par collection** : le même texte clair produit le même `content_id` pour le même utilisateur dans la même collection, permettant une détection fiable de reprise.
- **Distinct selon les utilisateurs** : deux utilisateurs différents avec le même texte clair produisent des valeurs `content_id` différentes, car leur `masterKey` diffère.
- **Distinct selon les collections** : le même texte clair dans des collections différentes produit des valeurs `content_id` différentes, car le `collection_uuid` dans l'info HKDF diffère. Le serveur ne peut pas corréler le contenu entre les collections d'un utilisateur.
- **Non inversible** : le serveur ne peut pas retrouver le texte clair à partir de `content_id`.
- **Non testable contre un contenu connu** : le serveur ne peut pas pré-calculer les hachages de fichiers connus, car le hachage à clé nécessite `contentIdKey` que le serveur ne voit jamais.
- **Pas de recalcul lors d'une rotation de clé** : `contentIdKey` est dérivée de `masterKey` (qui ne tourne jamais), pas de `collectionKey`. La détection de reprise et de doublon reste pleinement fonctionnelle immédiatement après une révocation de partage et une rotation de `collectionKey`.

> **Compromis accepté :** Après une rotation de `collectionKey` lors d'une révocation de partage, les valeurs `content_id` au sein de la collection restent inchangées. Le serveur peut observer que le même ensemble de fichiers existe avant et après la rotation.
>
> Il s'agit d'une **mineure** fuite de métadonnées. Le serveur sait déjà que la collection existe, combien de fichiers elle contient, et leurs tailles de texte chiffré. Savoir que l'ensemble de fichiers n'a pas changé après une rotation de clé ne divulgue qu'une information supplémentaire négligeable.
>
> Le contenu des fichiers, les noms, et toutes les autres métadonnées restent entièrement protégés par les clés tournées.
>
> Dériver `contentIdKey` de `collectionKey` éliminerait cette fuite mais nécessiterait de télécharger et de re-hacher le texte clair complet de chaque fichier à chaque révocation. Ce qui est impraticable pour les grandes collections et constitue une pénalité UX sévère qui l'emporte sur le gain marginal de confidentialité.

**Collection d'un `content_id` :** le serveur garde avec lui `content_id_collection_id`, la collection dont la `contentIdKey` l'a calculé. Un déplacement garde les deux ([§11.4.1](#1141-sémantique-de-content_id-lors-des-déplacements)), un rechiffrement le recalcule pour la collection courante ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)). Les routes de fichier le renvoient sous le nom `contentIdCollectionId`, au propriétaire seulement.

Le **client** transmet `content_id` au **serveur** en clair dans le cadre des requêtes de recherche et de création d'envoi. Le **serveur** le stocke indexé **par utilisateur** mais **ne peut pas** l'utiliser pour une quelconque **analyse inter-utilisateurs**.

### 6.5.3 Pas de déduplication inter-utilisateurs

Par conception, **VexaHub** n'effectue **pas** de **déduplication inter-utilisateurs** du contenu stocké. Si deux **utilisateurs** envoient le même fichier, **deux blobs de texte chiffré distincts** sont **stockés**.

Il s'agit d'un **compromis** délibéré : la **déduplication inter-utilisateurs** est **incompatible** avec les garanties **zéro-connaissance** fortes car elle **divulgue** l'existence de contenu dupliqué entre **comptes** et crée un **oracle** pour la présence de contenu.

### 6.5.4 Calcul en flux

`BLAKE3_keyed` supporte le hachage **incrémental**. Le client **DOIT** calculer `content_id` de manière **en flux** au fur et à mesure qu'il lit le fichier **local**, sans jamais charger le **texte clair** complet en **mémoire**. Pour les fichiers **très** volumineux (plusieurs Gio), le client **DEVRAIT** afficher un indicateur de progression **"Préparation de l'envoi"** pendant cette phase, car elle **précède** l'envoi réel.

### 6.5.5 Intégration tus

VexaHub utilise le protocole de base [tus 1.0.0][tus_protocol] avec les extensions **Creation** et **Termination**. Le point d'entrée tus est `/api/v1/cloud` (création par `POST /api/v1/cloud`, puis `HEAD`, `PATCH` et `DELETE` sur `/api/v1/cloud/{tusId}`), et non `/uploads`. Les routes sous `/api/v1/uploads` sont les extensions VexaHub (envoi direct, recherche, commit, rembobinage, abandon). L'extension **Checksum** n'est **PAS** utilisée : les balises d'authentification **Poly1305** par segment fournissent déjà une intégrité **cryptographique**, et ajouter une **somme de contrôle** au niveau tus (md5/sha1/crc32) serait **redondant** et **plus faible**.

**Sémantique Upload-Length** : l'en-tête tus `Upload-Length` porte la longueur du **texte chiffré**, pas la longueur du texte clair. Le client calcule la longueur de texte chiffré attendue de manière déterministe à partir de la longueur du texte clair :

```rs
plaintext_size                        = N octets
SEGMENT_PLAINTEXT_SIZE                = 1 Mio = 1 048 576 octets
SEGMENT_HEADER_SIZE                   = 58 octets (en-tête VXFC, inclut file_id)
SEGMENT_TAG_SIZE                      = 16 octets (Poly1305)
SEGMENT_CIPHERTEXT_OVERHEAD           = SEGMENT_HEADER_SIZE + SEGMENT_TAG_SIZE = 74 octets
SEGMENT_CIPHERTEXT_SIZE_FULL          = SEGMENT_PLAINTEXT_SIZE + SEGMENT_CIPHERTEXT_OVERHEAD = 1 048 650 octets

full_segments                         = floor(N / SEGMENT_PLAINTEXT_SIZE)
last_segment_plaintext                = N mod SEGMENT_PLAINTEXT_SIZE
last_segment_ciphertext               = (last_segment_plaintext > 0)
                                          ? last_segment_plaintext + SEGMENT_CIPHERTEXT_OVERHEAD
                                          : 0

ciphertext_length = full_segments x SEGMENT_CIPHERTEXT_SIZE_FULL + last_segment_ciphertext
```

La taille du **texte clair** n'est **jamais** envoyée au **serveur**. Le **serveur** ne connaît **que** la taille du texte chiffré via `Upload-Length`.

**Identifiant de fichier :** chaque envoi nomme son fichier à la création, `file_id` dans les métadonnées tus (`fileId` pour un envoi direct) : le fichier dont il est une version, ou pour un nouveau fichier l'UUID v7 que génère le client, déjà lié dans l'AAD de chaque segment ([§5.3](#53-vxfc---segment-de-contenu-de-fichier)). Le serveur **DOIT** refuser une création sans lui (HTTP 400).

### 6.5.6 Flux de recherche d'envoi

Avant de **créer** un nouvel envoi tus, le **client** interroge le **serveur** pour détecter un **envoi reprenable** ou un fichier **existant** validé, et connaître la taille de part de stockage de l'envoi ([§6.5.7](#657-alignement-de-reprise)) :

```rs
GET /api/v1/uploads/lookup?content_id={hex}&collection_id={uuid}&upload_length={int}
Accept: application/vnd.vexahub.v1+json
```

`upload_length` est la longueur chiffrée du fichier ([§6.5.5](#655-intégration-tus)), l'`Upload-Length` que portera l'envoi.

Le serveur répond toujours **200 OK** avec :

```json
{
  "upload": null | { ... },
  "patchSegments": <int>
}
```

`patchSegments` est le nombre de segments d'une part de stockage pour cet `upload_length` (`STORAGE_PART_SEGMENTS`, [§6.5.7](#657-alignement-de-reprise)). `upload` est l'un de :

- **`null`** : aucun envoi existant ni fichier validé ne correspond.

  Le client **DOIT** procéder avec un nouveau tus `POST /api/v1/cloud` pour créer une nouvelle ressource d'envoi (ou un envoi direct pour les petits fichiers).

- **`{ "kind": "incomplete", "uploadId": "...", "tusId": "...", "fileId": "...", "vxfk": "...", "uploadOffset": <int>, "generation": <int>, "expiresAt": "..." }`** :

  Un envoi incomplet existe pour cet utilisateur avec ce `content_id` dans cette collection. `fileId` est toujours présent : une reprise chiffre ses segments suivants sous lui, nouveau fichier compris. `vxfk` est présent quand l'envoi en porte un (un nouveau fichier ou un fichier périmé). Le client DEVRAIT envoyer un tus `HEAD` vers `/api/v1/cloud/{tusId}` pour confirmer le décalage, puis reprendre avec des requêtes `PATCH`.

- **`{ "kind": "committed", "fileId": "...", "generation": <int> }`** :

  Le fichier existe déjà entièrement validé dans la collection. Le client **DOIT** inviter l'utilisateur à choisir entre passer, remplacer (crée generation+1), ou dupliquer (crée un nouveau `file_id`).

Le serveur **DOIT** restreindre la recherche à l'utilisateur authentifié. Une correspondance dans un autre compte n'est jamais renvoyée : la réponse est `upload: null`, comme sans correspondance.

### 6.5.6.1 Commit

Une fois le transfert tus terminé (`uploadOffset == uploadLength`), le client **DOIT** finaliser l'upload via :

```rs
POST /api/v1/uploads/{tus_id}/commit
Content-Type: application/json

{
    "vxfk": "<base64url>",            // blob VXFK (78 octets), nouveau fichier ou fichier périmé seulement
    "collectionKeyGeneration": <int>, // avec vxfk : la génération de clé de collection sous laquelle il est encapsulé
    "keyGeneration": <int>,           // avec le vxfk d'un fichier existant : sa génération, la dernière plus un
    "shareKeys": [                    // avec le vxfk d'un fichier périmé : un par partage de fichier actif
        { "shareId": "<uuid>", "vxfk": "<base64url>" }
    ],
    "linkKeys": [                     // avec le vxfk d'un fichier périmé : un par lien public actif
        { "linkId": "<uuid>", "vxpl": "<base64url>" }
    ],
    "vxfm": "<base64url>"             // blob VXFM (>=66 octets)
}
```

Un fichier est **périmé** quand un de ses partages de fichier a été révoqué ou qu'un de ses liens publics a pris fin depuis sa dernière clé (`files.key_rotation_pending`, [§11.1](#111-révocation-de-partage), [§5.11](#511-vxpl---blob-de-lien-public)), ou quand son dernier `VXFK` est encapsulé sous une génération de la clé de sa collection plus ancienne que la dernière, générations `VXCK` du propriétaire et `VXCC` comprises : sa collection a tourné depuis.

- **Nouveau fichier :** `vxfk` est **obligatoire** (HTTP 400 sinon).
- **Nouvelle version d'un fichier périmé :** `vxfk` est **obligatoire**, une `fileKey` neuve sous la dernière clé de collection (HTTP 409 sinon, avec la dernière génération). L'ancienne clé reste connue de ceux avec qui la collection ou le fichier était partagé, donc le nouveau contenu ne passe jamais sous elle. `keyGeneration` nomme la génération de la clé neuve, la dernière `key_generation` plus un (HTTP 409 sinon, avec la dernière génération, [§5.8](#58-vxck---clé-de-collection-encapsulée)).
- **Rechiffrement** du contenu courant ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)) : `vxfk` est **requis** (HTTP 400 sinon), une `fileKey` neuve avec sa `keyGeneration`, comme pour un fichier périmé.
- **Nouvelle version de tout autre fichier :** `vxfk` est **refusé** (HTTP 400) : une nouvelle version garde la clé du fichier, que ses partages et ses liens détiennent déjà. Une version qui garde la clé est refusée (HTTP 409, avec la dernière génération) si un partage de fichier du fichier a été révoqué ou qu'un lien public du fichier a pris fin entre-temps : le client la renvoie avec une clé neuve.

`shareKeys` accompagne le `vxfk` d'un fichier périmé : la `fileKey` neuve encapsulée sous la `shareFileKeyWrapKey` de chaque partage actif du fichier, en attente ou accepté, depuis son `senderVxsw` ([§5.15](#515-vxsw---copie-de-la-clé-dencapsulation-de-partage)). Le serveur le vérifie sous le verrou du fichier : il **DOIT** couvrir chaque partage actif du fichier exactement une fois et rien d'autre (HTTP 409 sinon, avec les partages attendus : le client relit le plan de rotation du fichier, [§11.1](#111-révocation-de-partage)). Les partages de fichier gardent leur accès à travers la version. Les ids de partage viennent de `GET /api/v1/shares/files/{file_id}/rotation-plan`, vide pour un fichier sans partage de fichier.

`linkKeys` l'accompagne aussi : la `fileKey` neuve encapsulée sous la `publicLinkWrapKey` de chaque lien public actif du fichier, depuis son `ownerVxlw` ([§5.16](#516-vxlw---copie-de-la-clé-dencapsulation-de-lien)), à la nouvelle génération. Le serveur le vérifie sous le même verrou : il **DOIT** couvrir chaque lien actif du fichier exactement une fois (HTTP 409 sinon, avec les liens attendus). Les liens continuent de servir à travers la version ([§5.11](#511-vxpl---blob-de-lien-public)). Le plan de rotation du fichier les liste.

`collectionKeyGeneration` accompagne chaque `vxfk`. Le serveur la vérifie sous le verrou de la collection : elle **DOIT** être la dernière génération (HTTP 409 sinon, avec la dernière génération : le client relit les clés de la collection et réencapsule). Une collection en attente de rotation de clé ne prend ni nouveau fichier ni nouvelle version (HTTP 409, [§11.1](#111-révocation-de-partage)). La création tus applique les mêmes règles en amont : `vxfk` dans ses métadonnées seulement pour un nouveau fichier, un fichier périmé ou un rechiffrement (HTTP 400 sinon), aucun envoi dans une collection en attente de rotation (HTTP 409). `shareKeys` et `keyGeneration` ne sont envoyés qu'au commit.

Le verrou pris est celui de la collection indiquée par l'envoi, avant la lecture du fichier : ni déplacement ni rotation de clé du fichier ne peut passer entre les deux. La dernière génération de la clé de collection est lue une fois le verrou tenu, jamais avant. Une version **DOIT** être refusée (HTTP 409) si le fichier n'est pas dans cette collection, déplacé avant la requête ou pendant l'attente du verrou : ses clés et son `content_id` sont pour la collection que le client a lue, le client relit donc le fichier.

Le endpoint de commit effectue les opérations suivantes de manière atomique au sein d'une seule transaction :

1. Vérifie que le transfert est complet.
2. Vérifie le quota de stockage.
3. **Nouveau fichier :** crée la ligne `files`, incluant `vxfm`, avec `content_key_generation = 0`, et la ligne `file_keys` avec `vxfk`, `key_generation = 0` et `collection_key_generation` posée à la dernière génération de clé de collection.
4. **Nouvelle version :** conserve la génération précédente comme version ([§19.5](#195-versions-de-fichiers)), puis met à jour la ligne `files` (incrémentation de génération, `vxfm`), pose `content_key_generation` à la dernière `key_generation` de `file_keys`, et `pending_key_rotation` et `key_rotation_pending` à `FALSE`. Pour un fichier périmé, la ligne `file_keys` avec le nouveau `vxfk` vient d'abord, à la `key_generation` suivante et avec la dernière `collection_key_generation`, avec les lignes `share_file_keys` de `shareKeys` et les lignes `public_link_keys` de `linkKeys` à la même génération, et le contenu est sous elle. Sinon aucune ligne `file_keys` n'est créée.
5. **Rechiffrement :** comme une nouvelle version avec une clé neuve, sauf que la génération précédente n'est pas conservée : son objet est supprimé après le commit ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)).
6. Marque la ligne `tus_uploads` comme terminée, seulement si l'envoi est encore incomplet. Un envoi abandonné ou expiré avant la fin du commit est refusé (HTTP 404), et le commit ne laisse rien derrière lui.

**Invariant :** `files.vxfm` et le contenu courant sont toujours chiffrés sous la `fileKey` à `files.content_key_generation`. Les routes de fichier renvoient deux clés : `vxfk`, le `VXFK` à `content_key_generation`, pour lire le contenu et `files.vxfm`, et `latestVxfk`, le `VXFK` à la dernière `key_generation`, pour chiffrer une nouvelle version. Elles ne diffèrent qu'après une rotation de clé ([§11.1](#111-révocation-de-partage)).

Le paramètre de route est l'id d'envoi tus (`tusId`), et non l'id de la ligne `tus_uploads`. Le minimum de `VXFM` est de 66 octets : 50 octets d'en-tête et de nonce, plus le tag de 16 octets.

Pour un **nouveau fichier**, le client **DOIT** générer `fileKey` via CSPRNG, dériver `fileKeyWrapKey` depuis la `collectionKey` parente, envelopper `fileKey` dans le blob `VXFK`, dériver `fileMetadataKey` depuis `fileKey`, et chiffrer les métadonnées du fichier dans le blob `VXFM` **avant** d'appeler le commit. Pour une **nouvelle version**, le client désencapsule `latestVxfk`, chiffre le contenu et le `VXFM` sous cette `fileKey`, et n'envoie pas de `vxfk`. Pour un fichier périmé, il génère à la place une nouvelle `fileKey`, l'encapsule sous la dernière `collectionKey`, sous la clé de chaque partage de fichier et sous la clé de chaque lien public, et chiffre le contenu et le `VXFM` sous elle. Le serveur valide le format des blobs ([§5](#5-formats-de-blob-binaires)) mais ne peut pas vérifier l'exactitude cryptographique (zero-knowledge).

Si l'upload cible un fichier existant (son `file_id` nomme un fichier de l'utilisateur), le serveur applique :

- **Génération monotone :** `generation` **DOIT** être supérieure à `files.max_generation`, à la création de l'envoi puis au commit. Le commit pose `generation` et `max_generation` à la nouvelle valeur dans la même transaction ([§6.3](#63-compteur-de-génération-de-fichier-mutabilité)).
- **Concurrence optimiste :** quand le client envoie la génération sur laquelle se base sa modification (`expected_generation` dans les métadonnées tus, `expectedGeneration` dans celles de l'envoi direct), le serveur **DOIT** la comparer à `files.generation` dans la transaction du commit et rejeter avec HTTP 409 en cas d'écart ([§11.5.2](#1152-flux-de-résolution)).

Les clients calculent la génération suivante comme `max_generation + 1`, lue sur `GET /api/v1/storage/files/{id}` juste avant l'envoi, et non comme `generation + 1`.

### 6.5.7 Alignement de reprise

Un tus `PATCH` **PEUT** contenir n'importe quel nombre d'octets, et peut s'interrompre à n'importe quelle limite d'octet. Lorsqu'un envoi interrompu est repris via `HEAD` suivi de `PATCH`, le `Upload-Offset` rapporté par le serveur peut se trouver au milieu d'un segment crypto **VexaHub** ou d'une part de stockage. Le client **NE DOIT PAS** soumettre du texte chiffré commençant à ce décalage arbitraire, car `XChaCha20-Poly1305` ne supporte pas les écritures **AEAD** partielles et le stockage exige que toutes les parts non terminales aient une taille identique.

La cible de rembobinage **DOIT** satisfaire deux contraintes d'alignement :

1. **Alignement segment** : le décalage **DOIT** tomber sur une limite de segment chiffré (`offset % SEGMENT_CIPHERTEXT_SIZE_FULL == 0`), car `XChaCha20-Poly1305` ne supporte pas les écritures **AEAD** partielles. Un segment est une unité de chiffrement atomique unique.

2. **Alignement part de stockage** : le décalage **DOIT** tomber sur une limite de part de stockage. Le stockage découpe les envois en parts de taille fixe pour le transfert multipart ; toutes les parts non terminales doivent avoir une taille identique. Reprendre au milieu d'une part produit une part sous-dimensionnée qui provoque l'échec de la finalisation multipart. La taille de part est définie comme `STORAGE_PART_SIZE = SEGMENT_CIPHERTEXT_SIZE_FULL * STORAGE_PART_SEGMENTS`.

`STORAGE_PART_SEGMENTS` dépend de la longueur chiffrée de l'envoi et reste fixe toute sa vie : les gros envois ont de plus grandes parts. C'est toujours un multiple de 8. Le serveur le donne avec la recherche (`patchSegments`, [§6.5.6](#656-flux-de-recherche-denvoi)). Le client **DOIT** utiliser cette valeur, jamais une constante ni son propre calcul, et **DEVRAIT** envoyer chaque corps de `PATCH` en parts de stockage entières, la dernière exceptée.

Une part de stockage est un nombre entier de segments : l'alignement sur les parts de stockage satisfait donc aussi l'alignement sur les segments.

Procédure de reprise :

1. Le client envoie `HEAD {tus_url}` et lit `Upload-Offset` (`O`).
2. Le client calcule le décalage de reprise aligné sur les parts de stockage :

   ```rs
       raw_segment  = floor(O / SEGMENT_CIPHERTEXT_SIZE_FULL)
       aligned_seg  = raw_segment - (raw_segment % STORAGE_PART_SEGMENTS)
       aligned_off  = aligned_seg * SEGMENT_CIPHERTEXT_SIZE_FULL
   ```

3. Si `O > aligned_off`, le serveur détient une part de stockage partielle. Le client **DOIT** demander au serveur de tronquer l'envoi jusqu'à `aligned_off` via l'endpoint personnalisé :

   ```rs
       POST /api/v1/uploads/{tus_id}/rewind
       { "to_offset": <aligned_off> }
   ```

   Le serveur **DOIT** vérifier que le décalage demandé est aligné sur une part de stockage, tronquer l'objet de stockage sous-jacent, y ramener le décalage de l'envoi, et répondre 204. Un décalage non aligné sur une part de stockage est refusé avec `HTTP 400 Bad Request`, dont `params.earliestValidOffset` donne le début de la dernière part de stockage complétée.

4. Le client reprend avec `PATCH` depuis `aligned_off`, en re-dérivant chaque nonce de segment depuis `(generation, segment_index)` tel que défini en [§6.2](#62-dérivation-de-nonce-par-segment).

L'endpoint rewind ne fait **PAS** partie du standard tus. C'est une extension **VexaHub** nécessaire car tus seul ne peut pas exprimer la contrainte que les envois doivent être alignés sur les limites de segment **AEAD** et de part de stockage.

#### 6.5.7.1 Alignement de la couche de stockage

Le serveur **VexaHub** persiste les données d'envoi vers le stockage. Le serveur traduit en interne les requêtes tus `PATCH` en parties d'envoi multipart. Cette section spécifie les contraintes qui relient le modèle de segment cryptographique avec les mécanismes d'envoi **multipart du serveur**.

**Invariant côté client :** Chaque requête tus `PATCH` **DOIT** contenir un ou plusieurs segments de texte chiffré `VXFC` **complets**. Le client **NE DOIT PAS** envoyer un segment partiel dans un corps de `PATCH`. Ceci est imposé par le pipeline de chiffrement du client : le client chiffre un segment de texte clair complet en un blob `VXFC` et ne l'écrit dans le flux `PATCH` qu'ensuite. Le dernier `PATCH` d'un envoi **PEUT** contenir un segment final plus court que `SEGMENT_CIPHERTEXT_SIZE_FULL` (car le dernier segment de texte clair peut être plus court que 1 Mio), mais c'est tout de même un blob `VXFC` **complet**.

**Conséquence :** Si une interruption réseau survient en plein milieu d'un `PATCH`, les octets reçus par le serveur peuvent se terminer à un décalage arbitraire. Le serveur stocke les octets de queue qui tombent en dessous de la taille minimale de partie comme une **partie incomplète** (un objet `.part` séparé). Ces octets peuvent contenir zéro ou plusieurs segments `VXFC` complets suivis optionnellement d'un segment partiel. Les octets de segment partiel ne sont **pas utilisables**.

`XChaCha20-Poly1305` nécessite le texte chiffré complet et la balise pour déchiffrer.

**Alignement de la taille de partie :**

Le serveur **DOIT** sélectionner une taille de partie qui est un multiple de `SEGMENT_CIPHERTEXT_SIZE_FULL`. Cela garantit que les parties multipart complétées contiennent toujours un nombre exact de segments `VXFC` complets. Lorsque le serveur redimensionne automatiquement la taille de partie pour accommoder les fichiers volumineux, il **DOIT** arrondir la taille résultante au multiple supérieur de `SEGMENT_CIPHERTEXT_SIZE_FULL`. Si la taille de partie résultante dépasse la taille de partie maximale autorisée, le serveur **DOIT** rejeter l'envoi.

**Gestion des réponses `HEAD` (obligatoire) :**

Le serveur rapporte `Upload-Offset` comme `committed_parts_size + incomplete_part_size`. Pour les envois **VexaHub**, ce décalage peut tomber en milieu de segment lorsqu'une interruption est survenue en plein milieu d'un blob `VXFC`. Le serveur **DOIT** intercepter les réponses `HEAD` pour les envois **VexaHub** et appliquer la logique suivante :

1. Calculer `committed_offset` = somme des tailles des parties multipart complétées.
2. Obtenir `incomplete_part_size` depuis l'objet `.part`, ou `0` s'il n'en existe pas.
3. Si `(committed_offset + incomplete_part_size)` est divisible par `SEGMENT_CIPHERTEXT_SIZE_FULL`, OU est égal à `upload_length`, les octets de `.part` sont alignés sur les segments. Rapporter `Upload-Offset = committed_offset + incomplete_part_size`. Ne **PAS** supprimer `.part`.
4. Sinon, les octets de `.part` se terminent en milieu de segment. Supprimer l'objet `.part`. Rapporter `Upload-Offset = committed_offset`.

Cela garantit que chaque réponse `HEAD` rapporte un décalage aligné sur les segments, et que le mécanisme de préfixe du serveur ne se déclenche que lorsque les octets préfixés sont eux-mêmes des segments complets.

> **Pourquoi intercepter au moment du `HEAD` plutôt qu'à chaque `PATCH` ?**
>
> La méthode d'écriture du serveur préfixe automatiquement les octets de `.part` aux données du prochain `PATCH`. Ce comportement est correct lorsque `.part` contient des segments complets (les octets préfixés sont des blobs `VXFC` valides). Il est corrupteur uniquement lorsque `.part` contient un segment partiel en queue. Supprimer `.part` inconditionnellement avant chaque écriture supprimerait des segments complets valides et causerait un décalage entre le `Upload-Offset` rapporté par le serveur et l'état validé réel. Intercepter au moment du `HEAD` est précis : `.part` n'est supprimé que lorsque ses octets sont dangereux à préfixer, et le décalage rapporté est toujours aligné sur les segments.

**Procédure de rembobinage :**

L'endpoint de rembobinage existe pour les cas au-delà du nettoyage automatique au moment du `HEAD` : rembobinage explicite initié par le client (par ex. modification en cours d'envoi selon [§6.5.8](#658-transitions-de-génération-pendant-les-envois-en-cours)), ou rembobinage vers un décalage antérieur au `Upload-Offset` courant.

```sh
POST /api/v1/uploads/{tus_id}/rewind
{ "to_offset": <segment_start> }
```

Le serveur **DOIT** :

1. Vérifier que `to_offset` satisfait toutes les conditions suivantes :
   - `to_offset = 0`, OU `to_offset = k x SEGMENT_CIPHERTEXT_SIZE_FULL` pour un entier positif `k`.
   - `to_offset <=` l'`Upload-Length` de l'envoi.
   - `to_offset <=` l'`Upload-Offset` courant de l'envoi.

   Rejeter avec `HTTP 400 Bad Request` en cas d'échec.

2. Vérifier que le décalage demandé tombe sur ou après la limite de la dernière partie multipart complétée. Si le décalage demandé tombe **à l'intérieur** d'une partie complétée, retourner `HTTP 409 Conflict` dont `params.earliestValidOffset` donne le décalage de rembobinage valide le plus ancien (le début de la dernière partie complétée). Avec des parties alignées sur les segments et des requêtes `PATCH` à segments complets, un rembobinage dans une partie complétée ne devrait jamais survenir. Le serveur **NE DOIT PAS** tenter de re-envoyer ou de reconstruire des parties.

   Vérifier ensuite que `to_offset` est aligné sur une part de stockage ([§6.5.7](#657-alignement-de-reprise)). Sinon, rejeter avec `HTTP 400 Bad Request` dont `params.earliestValidOffset` donne le début de la dernière partie complétée.

3. Supprimer l'objet de partie incomplète (`{upload_id}.part`) s'il en existe un.

4. Ramener l'`Upload-Offset` de l'envoi à `to_offset`.

5. Répondre `204 No Content`.

**Verrouillage :** L'endpoint de rembobinage **DOIT** acquérir le même verrou par envoi utilisé par les opérations tus `PATCH` (via le **Locker** configuré). Le rembobinage et `PATCH` sur le même `upload_id` sont mutuellement exclusifs. Les requêtes de rembobinage concurrentes sur le même `upload_id` sont également mutuellement exclusives.

**État BLAKE3 côté client lors d'un rembobinage :**

Le calcul de `content_id` en [§6.5.4](#654-calcul-en-flux) traite les segments de texte clair de manière incrémentale au fur et à mesure que le client lit le fichier local. Lorsqu'un rembobinage survient, l'état du hacheur **BLAKE3** du client a consommé des segments de texte clair qui ne sont plus présents dans l'envoi.

Après toute opération de rembobinage (nettoyage automatique au moment du `HEAD` ou appel explicite à l'endpoint de rembobinage), le client **DOIT** :

1. Abandonner l'état du hacheur **BLAKE3** en cours.
2. Redémarrer le calcul de `content_id` depuis le début du texte clair local.
3. Re-chiffrer tous les segments depuis `to_offset / SEGMENT_CIPHERTEXT_SIZE_FULL` et au-delà, en dérivant des nonces par segment frais depuis `(generation, segment_index)` selon [§6.2](#62-dérivation-de-nonce-par-segment).

Le `content_id` recalculé **DOIT** correspondre à la valeur initialement enregistrée auprès du serveur en [§6.5.6](#656-flux-de-recherche-denvoi). Une non-correspondance indique que le texte clair local a changé pendant l'envoi ; le client **DOIT** traiter cela comme une transition de génération selon [§6.5.8](#658-transitions-de-génération-pendant-les-envois-en-cours) et démarrer un envoi neuf.

> Les implémentations **PEUVENT** optimiser en sauvegardant l'état du hacheur **BLAKE3** à chaque limite de segment et en le restaurant lors d'un rembobinage, éliminant le re-hachage complet. Il s'agit d'une amélioration de performance **non normative** ; la spec exige uniquement que le `content_id` résultant soit correct.

**Résumé des invariants :**

> Au moment où la méthode d'écriture du serveur commence à traiter tout `PATCH` pour un envoi **VexaHub** :
>
> - Soit aucun objet `.part` n'existe pour cet ID d'envoi, SOIT
> - L'objet `.part` contient exclusivement des segments `VXFC` complets (sa longueur en octets est divisible par `SEGMENT_CIPHERTEXT_SIZE_FULL`, ou est égale au décalage du segment de queue).

Une violation produit une corruption silencieuse des données qui n'est détectable qu'au moment du téléchargement via un échec d'authentification **AEAD** ou une non-correspondance d'intégrité **BLAKE3**.

### 6.5.8 Transitions de génération pendant les envois en cours

Si l'utilisateur modifie un fichier localement pendant qu'un envoi pour ce fichier est encore en cours, le client **DOIT** :

1. Envoyer `DELETE {tus_url}` (extension Termination de tus) pour supprimer l'envoi en cours côté serveur.
2. Recalculer `content_id` pour le nouveau texte clair.
3. Incrémenter le compteur `generation` du fichier de 1.
4. Créer un nouvel envoi tus via `POST /api/v1/cloud` avec le nouveau `content_id`, le nouveau `Upload-Length`, et le `generation` incrémenté dans les métadonnées d'envoi.
5. Une fois le transfert terminé, finaliser avec de nouveaux blobs `VXFK` et `VXFM` via `POST /api/v1/uploads/{tus_id}/commit` ([§6.5.6.1](#6561-commit)).

Le serveur **NE DOIT PAS** autoriser deux envois concurrents pour la même paire `(user_id, file_id)`. La contrainte d'unicité définie en [§6.5.10](#6510-schéma-côté-serveur) l'impose.

### 6.5.9 Vérification d'intégrité finale

Après la complétion d'un téléchargement, le client **DOIT** recalculer `BLAKE3(plaintext)` et le comparer au champ `h` stocké dans le blob `VXFM` du fichier (voir [§5.4](#54-vxfm---métadonnées-de-fichier)). Une non-correspondance indique une corruption, une troncature ou une altération, et le client **DOIT** refuser de présenter le fichier à l'utilisateur, **DOIT** journaliser l'incident, et DEVRAIT proposer de réessayer le téléchargement.

Ce hachage BLAKE3 est le hachage de texte clair non à clé et sert uniquement de vérification d'intégrité sur un téléchargement reconstruit. Il est distinct de `content_id` en [§6.5.2](#652-identifiant-de-contenu-par-utilisateur), qui est à clé et sert d'identifiant par utilisateur pour la détection de reprise et de doublon.

### 6.5.10 Schéma côté serveur

```sql
CREATE TABLE tus_uploads (
    id            UUID PRIMARY KEY DEFAULT uuidv7(),
    tus_id        TEXT NOT NULL UNIQUE,       -- id d'envoi tus, utilisé dans /api/v1/cloud/{tusId}
    crypto_version SMALLINT NOT NULL DEFAULT 1,
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    file_id       UUID NOT NULL,              -- fixé à la création, le fichier visé
    collection_id UUID NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    content_id    BYTEA NOT NULL,             -- 32 octets BLAKE3_keyed
    reencrypt_content_id BYTEA,               -- §11.1.1 : content_id du contenu rechiffré
    generation    INTEGER NOT NULL,
    upload_length BIGINT NOT NULL,            -- octets de texte chiffré
    upload_offset BIGINT NOT NULL DEFAULT 0,
    storage_path  TEXT NOT NULL,              -- ex. tus-incomplete/{id}
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,       -- TTL pour les envois abandonnés
    completed_at  TIMESTAMPTZ,                -- NULL jusqu'au commit
    expected_current_generation INTEGER       -- concurrence optimiste, voir ci-dessous
);

-- Empêche deux envois concurrents du même contenu pour le même utilisateur
CREATE UNIQUE INDEX tus_uploads_user_content_active
    ON tus_uploads (user_id, content_id)
    WHERE completed_at IS NULL;

-- Empêche deux envois concurrents pour le même fichier logique
CREATE UNIQUE INDEX tus_uploads_user_file_active
    ON tus_uploads (user_id, file_id)
    WHERE completed_at IS NULL;

CREATE INDEX tus_uploads_expires_active
    ON tus_uploads (expires_at)
    WHERE completed_at IS NULL;

CREATE INDEX tus_uploads_user_collection
    ON tus_uploads (user_id, collection_id);
```

> Le `crypto_version` sur un envoi tus **DOIT** correspondre au `crypto_version` qui sera validé dans la table `files`.
>
> Si un client met à niveau la version crypto en cours d'envoi (par ex. lors d'une migration de protocole), l'envoi en cours **DOIT** être abandonné et redémarré sous la nouvelle version.

Sémantique de `expected_current_generation` :

- `NULL` pour les flux normaux de premier envoi (le fichier n'existe pas encore) et pour les flux normaux de modification où le client n'a pas demandé de concurrence optimiste.
- Défini à un `M` non NULL uniquement lorsque le client a demandé un écrasement avec CAS via le flux de résolution de conflit.
- Lorsque non NULL, la logique de commit du serveur vérifie `files.generation = expected_current_generation` dans la même transaction qui met à jour `files.generation` et le texte chiffré. Non-correspondance -> HTTP 409 avec la génération courante, envoi abandonné.
- Vérifié uniquement au commit, pas à chaque `PATCH`.

### 6.5.11 Collecte des ordures des envois abandonnés

Un job planifié **DOIT** périodiquement (recommandé : toutes les heures) supprimer les lignes de `tus_uploads` où `completed_at IS NULL AND expires_at < now()`, et **DOIT** supprimer l'objet correspondant à `storage_path` du stockage. Le TTL par défaut pour un envoi incomplet est de **7 jours** à partir de `created_at`, renouvelé à 7 jours à chaque `PATCH` réussi. Les envois de longue durée de très grands fichiers restent donc actifs tant que l'utilisateur progresse, mais les envois véritablement abandonnés sont nettoyés en moins d'une semaine.

Qui supprime un envoi incomplet (ce job, le client avec `DELETE /api/v1/uploads/{tus_id}`, ou le serveur) ne supprime ses objets que s'il a lui-même supprimé l'envoi. Un envoi validé entre-temps garde ses objets : ils sont désormais ceux de son fichier.

### 6.5.12 Ajouts au modèle de menace

| Capacité de l'attaquant                                                                            | Réponse VexaHub                                                                                                                                                                                                     |
| -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Le serveur tente de tester la base de données pour du texte clair connu via le hachage             | Bloqué : `content_id` est à clé par `contentIdKey` par utilisateur, jamais vu par le serveur                                                                                                                        |
| Le serveur tente une déduplication inter-utilisateurs pour inférer des relations                   | Bloqué : des utilisateurs distincts produisent des `content_id` distincts pour un texte clair identique                                                                                                             |
| Le serveur tronque un envoi pour injecter un fichier plus court                                    | Détecté au téléchargement via le hachage BLAKE3 du texte clair dans `VXFM` ([§5.4](#54-vxfm---métadonnées-de-fichier), [§6.5.9](#659-vérification-dintégrité-finale))                                               |
| Le serveur réordonne les segments au sein d'une génération                                         | Bloqué par le **AAD** par segment liant `(version, alg, file_id, generation, segment_index)`                                                                                                                        |
| Le serveur échange les métadonnées VXFM entre fichiers                                             | Bloqué par le **AAD** liant `(version, alg, file_id, generation)` sur VXFM                                                                                                                                          |
| Le serveur échange les blobs d'enveloppement de clé entre utilisateurs                             | Bloqué par le **AAD** liant sur `VXWM`, `VXRM`, `VXSK` (`user_id`) et `VXPS` (`user_id ‖ session_id`)                                                                                                               |
| Le serveur sert une ancienne génération de clé comme la dernière                                   | Bloqué par `key_generation` dans l'AAD de `VXCK`, `VXFK` et `VXCC`. Cacher une génération plus récente n'est pas bloqué (§5.8)                                                                                      |
| Le serveur tronque le téléchargement (supprime les segments de queue)                              | Détecté par le compte de segments `sc` dans `VXFM` avant la fin du téléchargement complet                                                                                                                           |
| Le serveur effectue un retour arrière vers une génération plus ancienne                            | Bloqué par l'application monotone de `generation` ([§6.3](#63-compteur-de-génération-de-fichier-mutabilité)) et la vérification côté client                                                                         |
| Le serveur tente de corréler des fichiers entre collections pour le même utilisateur               | Bloqué : `contentIdKey` est par collection, le même texte clair produit des `content_id` différents dans des collections différentes                                                                                |
| Le serveur observe des valeurs `content_id` inchangées après une rotation de `collectionKey`       | Accepté : fuite de métadonnées mineure (ensemble de fichiers inchangé), négligeable par rapport à ce que le serveur sait déjà (nombre de fichiers, tailles de texte chiffré). Le contenu reste entièrement protégé. |
| Le serveur met à niveau `permission` sur un enregistrement de partage pour accorder un accès élevé | Détecté : le destinataire **DOIT** vérifier que le `"p"` déchiffré correspond à la colonne `permission` visible par le serveur; non-correspondance -> partage rejeté                                                |
| Le serveur intervertit les blobs VXPL entre les liens ou les générations                           | Bloqué par la liaison AAD sur `link_id` et `key_generation`                                                                                                                                                         |
| Le serveur tente de forcer un lien protégé par mot de passe                                        | Bloqué : Argon2id 128 Mio ; le serveur ne voit jamais le mot de passe ni la `linkKey`                                                                                                                               |
| Le serveur capture le fragment URL d'un lien sans mot de passe                                     | Impossible : les fragments URL ne sont jamais envoyés au serveur selon la spécification HTTP                                                                                                                        |
| Un attaquant capture l'URL complète avant la révocation du lien                                    | Limitation inhérente au E2EE : identique à la révocation de partage ([§11.1](#111-révocation-de-partage))                                                                                                           |

## 7. Protocole OPAQUE

### 7.1 Implémentation

VexaHub implémente **OPAQUE** ([RFC 9807][opaque_rfc]) sur la base du crate Rust `opaque-ke`, empaqueté séparément pour chaque côté :

- `@vexahub/opaque-client` : build **WebAssembly** utilisé par la webapp **SvelteKit**.
- `@vexahub/opaque-server` : build utilisé par le **serveur**.

Les futurs clients (desktop, **Android (Kotlin)**, **iOS (Swift)**) sont prévus sur un crate Rust unifié ([§18](#18-questions-ouvertes-et-travaux-futurs)). L'identité des sorties octet par octet entre cibles est vérifiée par les vecteurs de test en [§14](#14-vecteurs-de-test).

### 7.2 Suite cryptographique (figée à la version 1 du protocole)

- Groupe OPRF : Ristretto255
- Groupe KE : Ristretto255
- Hachage : SHA-512
- Échange de clés : TripleDhKem (Triple Diffie-Hellman + hybride ML-KEM-768)
- Fonction d'étirement de clé : Argon2id avec les paramètres en [§2](#2-primitives)

Cette suite cryptographique est identique sur chaque client et le serveur. Tout changement constitue une montée de version du protocole.

> La variante `TripleDhKem` étend l'échange de clés OPAQUE 3DH standard avec un saut KEM post-quantique. Lors de KE1, le client génère une paire de clés ML-KEM-768 éphémère et envoie la clé d'encapsulation aux côtés de l'éphémère DH standard. Dans KE2, le serveur encapsule vers la clé ML-KEM-768 du client et inclut le texte chiffré dans la réponse. Les deux parties absorbent le texte chiffré KEM dans le hachage de transcript et mélangent le secret partagé ML-KEM avec les trois produits DH lors de la dérivation des clés de session.
>
> Cela garantit que les clés de session sont résistantes aux quantiques : un attaquant doit casser à la fois le DH Ristretto255 et le ML-KEM-768 pour récupérer une clé de session depuis un transcript de connexion enregistré. L'OPRF (Ristretto255) reste classique. Voir [§17](#17-résumé-du-modèle-de-menace) pour le modèle de menace résiduel.

### 7.3 Configuration du serveur

> Le `serverSetup` **DOIT** être chiffré au repos et chargé en mémoire au démarrage du processus.
> Il ne **DOIT PAS** persister en clair sur le disque.

Au premier déploiement, le serveur génère un `serverSetup` unique contenant la clé secrète **OPRF** (le poivre global) et la paire de clés **AKE** statique du serveur.

**Exigences de stockage :**

- Chargé dans le SERVEUR via la variable d'environnement `OPAQUE_SERVER_SETUP`.
- JAMAIS validé dans Git, JAMAIS journalisé, JAMAIS retourné dans une réponse API.
- Sauvegardé chiffré dans au moins deux emplacements indépendants (coffre-fort **Pass** + **sauvegarde** chiffrée hors ligne sur **stockage froid**).
- La rotation invalide tous les comptes existants et est traitée strictement comme une action de reprise après sinistre.

**La perte de `serverSetup` = perte permanente de tous les comptes utilisateurs.** La discipline de sauvegarde est **non négociable**.

### 7.4 Épinglage de la clé publique statique du serveur

Tous les clients épinglent la clé publique statique du serveur, dérivée de `serverSetup` et codée en dur au moment de la compilation. À chaque complétion de flux OPAQUE, le client compare le `serverStaticPublicKey` reçu avec la valeur épinglée. Une non-correspondance **DOIT** interrompre le flux et afficher un avertissement de sécurité à l'utilisateur.

Cela défend contre un serveur substitué, sous réserve que le canal de distribution du client ne soit pas compromis (voir [§17](#17-résumé-du-modèle-de-menace) et [§18](#18-questions-ouvertes-et-travaux-futurs)).

## 8. Flux d'inscription et de connexion

### 8.1 Inscription

1. Client : l'utilisateur saisit son email, son nom d'affichage et son mot de passe. L'email est canonicalisé (`NFC_normalize(lowercase(email))`) avant usage.
2. Client : `opaque.client.startRegistration({ password })` -> `{ clientRegistrationState, registrationRequest }`.
3. Client -> Serveur : `POST /api/v1/auth/signup/start { email, registrationRequest }`.
4. Serveur : rejette un email non canonique. Un email déjà enregistré ou encore sous suppression après une suppression de compte ([§19.3](#193-suppression-de-compte)) n'est **pas** refusé : le serveur répond exactement comme pour un email libre mais n'envoie aucun code, si bien que `signup/start` ne révèle pas si une adresse a un compte.
5. Serveur : `opaque.server.createRegistrationResponse({ serverSetup, userIdentifier: email, registrationRequest })` -> `{ registrationResponse }`.
6. Serveur : attribue le nouvel `userId`, conserve l'inscription en attente pendant 30 minutes (l'utilisateur note sa phrase de récupération entre-temps) et envoie un code de vérification à l'adresse. Aucune ligne utilisateur n'existe encore. Un nouveau code se demande avec `POST /api/v1/auth/resend-verification { email }`.
7. Serveur -> Client : `{ registrationResponse, userId }`. `userId` sert d'AAD à `VXWM`, `VXRM` et `VXSK` ([§5](#5-formats-de-blob-binaires)) : le client en a besoin avant d'envelopper quoi que ce soit.

   > **Identifiants OPAQUE :** `client` = email canonique, `server` = `vexahub.com`, à l'inscription comme à la connexion. Changer l'un des deux est un changement de protocole.

8. Client : `opaque.client.finishRegistration(...)` -> `{ registrationRecord, exportKey, serverStaticPublicKey }`.
9. Client : vérifie que `serverStaticPublicKey` correspond à l'épingle codée en dur ; interrompt en cas de non-correspondance.
10. Client : dérive `masterKeyWrapper` depuis `exportKey`.
11. Client : génère `masterKey` (32 octets aléatoires depuis un CSPRNG).
12. Client : génère une paire de clés X-Wing et une paire de clés de signature ML-DSA-65.
13. Client : enveloppe `masterKey` avec `masterKeyWrapper` -> blob `VXWM` (AAD `userId`).
14. Client : enveloppe les clés privées de partage avec `masterKey` -> blob `VXSK` (AAD `userId`).
15. Client : génère une phrase de récupération BIP39 de 24 mots, dérive `recoveryKey`, enveloppe `masterKey` -> blob `VXRM` (voir [§12](#12-récupération-de-compte)).
16. Client : crée la **collection racine** : génère son UUID v7 et sa `collectionKey`, enveloppe la clé -> `VXCK`, chiffre ses métadonnées -> `VXCM`.
17. Client : demande à l'utilisateur de confirmer la phrase de récupération en ressaisissant des positions de mots spécifiques, puis le code reçu par email.
18. Client -> Serveur : `POST /api/v1/auth/signup/finish { userId, email, displayName, code, registrationRecord, vxwm, vxsk, vxrm, sharingPublicXwing, sharingPublicSignature, rootCollectionId, rootVxck, rootVxcm }`.
19. Serveur : vérifie `code` par rapport à l'inscription en attente. Un code faux compte comme une tentative échouée, et l'inscription en attente est supprimée après 5. Si le code est bon, le serveur stocke la ligne utilisateur (email déjà vérifié) et la collection racine de manière atomique, puis supprime l'inscription en attente. Aucune session n'est créée : le client se connecte normalement ([§8.2](#82-connexion)). Si l'onglet est fermé avant cette étape, rien n'est stocké et l'inscription recommence.
20. Client : zéroïse `password`, `exportKey`, `masterKeyWrapper`, les clés privées en texte clair, la phrase de récupération, `recoveryKey`. Maintient `masterKey` et les clés privées de partage actifs dans le Crypto Worker.

### 8.2 Connexion

1. Client : l'utilisateur saisit son email et son mot de passe.
2. Client : `opaque.client.startLogin({ password })` -> `{ clientLoginState, startLoginRequest }`.
3. Client -> Serveur : `POST /api/v1/auth/signin/start { login, authRequest }` (`login` est l'email canonique).
4. Serveur : recherche l'utilisateur, charge `registrationRecord`. Pour un email inconnu, il utilise la réponse OPAQUE factice déjà produite par `startLogin` : la réponse a la même forme que le compte existe ou non.
5. Serveur : `opaque.server.startLogin(...)` -> `{ loginResponse, serverLoginState }`.
6. Serveur : stocke `serverLoginState` côté serveur sous un `loginSessionId` aléatoire avec un TTL de **120 secondes**.

   > Si le `loginSessionId` expire avant que le client envoie `signin/finish`, le serveur retourne **HTTP 401**. Le client **DOIT** redémarrer le flux de connexion depuis l'**étape 1**.
   >
   > La fenêtre de **120 secondes** accommode le calcul **Argon2id** sur des cibles WASM bas de gamme plus la latence réseau. Elle peut être modifiée côté serveur **sans** montée de version du protocole.

7. Serveur -> Client : `{ loginResponse, loginSessionId }`. Aucun blob de clé n'est renvoyé à cette étape.
8. Client : `opaque.client.finishLogin(...)` -> `{ finishLoginRequest, sessionKey, exportKey, serverStaticPublicKey }`.
9. Client : vérifie la clé épinglée.
10. Client -> Serveur : `POST /api/v1/auth/signin/finish { loginSessionId, authFinish }`.
11. Serveur : récupère et supprime immédiatement `serverLoginState`.
12. Serveur : `opaque.server.finishLogin(...)` -> `{ sessionKey }`. Le mot de passe est maintenant prouvé.
13. Serveur : une des trois issues suivantes :

    - **Compte suspendu :** erreur, aucune session n'est créée. Ce n'est révélé qu'une fois le mot de passe prouvé.
    - **2FA requise :** la réponse porte un `twoFactorToken` de courte durée ; le client termine avec `POST /api/v1/auth/2fa/verify` ([AUTHENTICATION §4.5](/fr/AUTHENTICATION.md#45-authentification-à-deux-facteurs)). Pas encore de session. Avant de la créer, `2fa/verify` revérifie le compte : suspendu ou supprimé, pas de session.
    - **Succès :** voir l'étape 14.

    > **Échecs répétés :** les connexions échouées d'une adresse sont comptées, qu'elle ait un compte ou non. Au-delà de 10 échecs en 15 minutes, `signin/start` accepte une tentative par minute pour cette adresse. Rien n'est jamais bloqué, personne ne peut donc empêcher un propriétaire de se connecter, et la réponse ne révèle rien du compte. Le propriétaire d'un compte existant est prévenu une fois par email. Un mot de passe prouvé remet le compte à zéro.

14. Serveur : dérive le jeton de session, stocke une ligne de session hachée et pose le cookie :

    ```rs
    token  = HKDF-SHA-512(ikm = sessionKey, salt = 32 octets nuls, info = "vexahub:v1:sessionToken", L = 32)
    cookie = APPSESSID = "{session_id}.{base64url(token)}"
    stored = SHA-256(utf8(base64url(token)))   // sessions.secret_hash
    ```

    Attributs du cookie : [§16.3](#163-cookies).

15. Serveur -> Client : `vxwm` et `vxsk` sont renvoyés avec la réponse qui termine la connexion (`signin/finish`, ou `2fa/verify` quand la 2FA est requise), jamais avant que le mot de passe soit prouvé.
16. Client : dérive `masterKeyWrapper`, analyse `VXWM`, déchiffre `masterKey`.

    > 16a. À chaque accès à un fichier, le client **DOIT** vérifier que le champ `generation` à l'intérieur du blob `VXFM` déchiffré correspond au `generation` stocké dans la réponse de métadonnées de fichier du serveur. Une **non-correspondance** indique que le serveur sert un blob de métadonnées périmé d'une génération précédente et le client **DOIT** rejeter le fichier.

17. Client : analyse `VXSK`, déchiffre les clés privées de partage avec `masterKey`.
18. Client : zéroïse `password`, `exportKey`, `masterKeyWrapper`. `masterKey` et les clés privées de partage sont chargés dans le Crypto Web Worker.

> **Note sur le changement de mot de passe :** `VXSK` est enveloppé sous `masterKey`, pas sous `masterKeyWrapper`. Comme les changements de mot de passe ré-enveloppent `masterKey` sous un nouveau `masterKeyWrapper` mais ne changent pas `masterKey` lui-même, le blob `VXSK` existant reste valide et n'a pas besoin d'être ré-enveloppé.
>
> Le serveur **DOIT** continuer à retourner le `VXSK` existant après un changement de mot de passe.

## 9. Gestion des sessions

### 9.1 Sessions actives (par défaut)

- `masterKey` et les clés de partage privées résident exclusivement à l'intérieur du Crypto Web Worker dédié, jamais dans l'heap JavaScript du thread principal.
- La communication principale <--> Worker utilise un protocole strict de demande/réponse (`encryptSegment`, `decryptSegment`, `unwrapCollectionKey`, `createShareInvitation`, `acceptShareInvitation`, etc.). Le Worker renvoie des résultats d'opérations, pas du matériau de clé, avec une exception : `localKey` est renvoyée au thread principal à la création d'une session persistante, pour être stockée en IndexedDB ([§9.2](#92-sessions-persistantes-se-souvenir-de-moi-opt-in)).
- Délai d'inactivité : 30 minutes. À l'expiration, le Worker est terminé et tout le matériau de clé en mémoire est mis à zéro ; l'utilisateur doit se réauthentifier.
- Cookie de session : expire 24 heures après la dernière activité, une session utilisée n'expire donc pas, `HttpOnly; Secure; SameSite=Strict`.
- Fermer l'onglet détruit le Worker et la `masterKey`. Sans session persistante, la prochaine visite nécessite une nouvelle connexion.
- Le script Worker est servi en même origine sous strictes entêtes de sécurité (CSP) du web ([§16](#16-en-têtes-de-sécurité-web)), pas d'inline, pas d'éval au-delà de `wasm-unsafe-eval`.

> **Définition de l'activité :** La minuterie d'inactivité est réinitialisée par l'un des événements suivants :
>
> - n'importe quelle interaction de l'utilisateur qui déclenche une demande **API** authentifiée (liste de fichiers, parcourir la collection, récupérer les métadonnées, téléverser, télécharger).
> - n'importe quel message envoyé au **Crypto Worker** (chiffrer, déchiffrer, envelopper, développer).
>
> Le thread principal est responsable de la signalisation du Worker sur activité de l'**API**. Le Worker **DOIT** exposer un message `resetInactivityTimer()` que le thread principal appelle à chaque réponse **API** authentifiée. La minuterie du Worker fonctionne indépendamment et n'est pas accessible au thread principal en dehors de ce signal.

### 9.2 Sessions persistantes ("Se souvenir de moi", opt-in)

Un mécanisme de reprise lié à l'appareil. **JAMAIS** activé par défaut.

#### Activation

1. Le client génère `localKey` (**32 octets aléatoires** _via_ **CSPRNG**) et un `session_id` (UUID v4).
2. Le client chiffre `masterKey` avec `localKey` -> blob `VXPS`, AAD `user_id ‖ session_id` (voir [§5.6](#56-vxps---blob-de-session-persistante)).
3. Le client stocke `localKey` et `session_id` dans l'**IndexedDB**.
4. Le client envoie `POST /api/v1/auth/persistent-session/create { sessionId, vxps, device }`. Le serveur ne l'accepte que dans les 10 minutes qui suivent l'ouverture de la session, donc juste après une connexion : sur la page de connexion, ou sur un déverrouillage qui rejoue la connexion. Une session plus ancienne, un cookie volé par exemple, ne peut pas se rendre persistante.

   > **Note de mise en oeuvre:** Si le client **crash** ou **perd** la connection entre l'**étape 3** _et_ l'**étape 4**,
   > `localKey` est laissé orpheline dans l'`IndexedDB` sans session côté serveur associée. Cela est sans conséquence :
   > lors de la prochaine visite, l'absence de cookie `PS-AUTH` fait ignorer silencieusement le `localKey` orphané. Les implémentations **PEUT** effectuer une purge des entrées `localKey` orphelines au démarrage.

5. Le serveur stocke `{ id: sessionId, userId, vxps, secretHash, device, createdAt, lastVerifiedAt, expiresAt }` dans `persistent_sessions`, ou répond **409** si `sessionId` existe déjà.
6. Le serveur délivre un cookie `PS-AUTH` : `HttpOnly; Secure; SameSite=Strict; Max-Age=30d`. Sa valeur est `{session_id}.{secret}`, où le secret fait 120 bits aléatoires (base32) ; seul son SHA-256 est stocké (`secret_hash`). Le cookie n'est pas renouvelé à l'usage.

#### Reprise

1. Le client détecte la cookie `PS-AUTH` **et** `localKey` dans l'`IndexedDB`.

   > Si `PS-AUTH` est présent mais `localKey` est absent de l'`IndexedDB` (ex. **stockages effacés**), la session persistante **DOIT** être discrètement abandonnée et le formulaire de mot de passe affiché. La session côté serveur reste valide **jusqu'à son expiration** ou **jusqu'à révocation explicite**.

2. Le client propose une fenêtre "Reprendre en tant que `<user>`" au lieu d'un formulaire de mot de passe.
3. `GET /api/v1/auth/persistent-session/resume` (cookie auto-attachée).
4. Le serveur valide le cookie, retourne `{ vxps, vxsk }`.
5. Le client récupère `localKey` de l'`IndexedDB`, déchiffre `VXPS` -> charge `masterKey` dans le **Crypto Worker**.
6. Le serveur délivre **un nouveau cookie de session active** en plus du persistant. Son jeton est aléatoire, puisqu'il n'y a pas de `sessionKey` OPAQUE à la reprise.

#### Revocation

- **Se déconnecter**: le client supprime `localKey` de l'`IndexedDB`. La route de déconnexion révoque aussi la session persistante de l'appareil qui l'appelle, par son cookie `PS-AUTH`, et efface ce cookie. `DELETE /api/v1/account/persistent-sessions/{id}` révoque toute autre session persistante.
- **Déconnecter de partout**: le client vide l'`IndexedDB` + `DELETE /api/v1/account/persistent-sessions` (sans id) révoque toutes les `persistent_sessions` de l'utilisateur.
- **Changement de mot de passe**: le serveur éfface toutes les `persistent_sessions`; le client doit réactiver "Se souvenir de moi".

#### Compromis de sécurité (doit être divulgué lors de l'activation/opt-in)

> **Se souvenir de moi** stocke une copie chiffrée de votre clé maîtresse sur les serveurs **VexaHub** (blob `VXPS`), et la clé de déchiffrement (`localKey`) sur cet appareil dans l'`IndexedDB`. Aucun des deux éléments ne suffit individuellement à récupérer vos données.
>
> Un attaquant qui **simultanément** prend le contrôle complet des serveurs VexaHub **et** capture votre cookie de session `PS-AUTH` **et** lit les données de votre appareil de l'`IndexedDB` pourrait déchiffrer cette session mémorisée. Sous une opération normale, vos données restent privées.
>
> Pour **des garanties de zéro connaissance strictes**, laissez **Se souvenir de moi** décocher et authentifiez-vous avec votre mot de passe à chaque session. Les clients desktop "PC" et mobile atteignent des sessions persistantes à zéro connaissance **via le coffre-fort du système d'exploitation**. Le serveur ne conserve **aucun matériel de clé dans les deux cas**.

#### 9.2.1 Niveaux de zéro-connaissance

| Mode                                        | Zéro-connaissance               | Le serveur détient    |
| ------------------------------------------- | ------------------------------- | --------------------- |
| Web (sans `Se souvenir de moi`)             | ✅ Oui                          | Rien                  |
| Web (`Se souvenir de moi`)                  | ⚠️ Compromis documenté (opt-in) | `vxps` (blob chiffré) |
| Web (`Se souvenir de moi` + `WebAuthn` PRF) | ✅ Oui                          | `vxps` (blob chiffré) |
| Bureau / Mobile                             | ✅ Oui                          | Rien                  |

#### 9.2.2 WebAuthn PRF (futur, non trivial)

Les navigateurs prenant en charge l'extension WebAuthn `prf` peuvent dériver un secret lié à l'appareil depuis une clé d'accès ou un authentificateur matériel qui ne quitte jamais l'appareil, remplaçant entièrement `localKey`. La prise en charge est désormais large sur Android, sur les plateformes Apple (clés d'accès iCloud Keychain) et avec Windows Hello, et passe sous Linux par des clés matérielles itinérantes ; les clés itinérantes sur les plateformes Apple restent la principale lacune. L'implémentation nécessite une clé d'accès enregistrée par appareil. PRF est opt-in, et les utilisateurs qui l'activent remplacent entièrement `localKey` plutôt que d'y revenir. Le serveur détient toujours `vxps`. Suivi au [§18](#18-questions-ouvertes-et-travaux-futurs).

#### 9.2.3 Mesures de protection obligatoires

- Opt-in strict.
- Page de paramètres listant chaque session persistante avec le label de l'appareil, l'heure de création, la dernière utilisation, et une révocation en un clic.
- Le changement de mot de passe révoque toutes les sessions persistantes.
- Expiration côté serveur : la session persistante expire côté serveur après 30 jours sans utilisation ; chaque usage repousse l'échéance.
- « Déconnecter partout » efface les sessions persistantes côté serveur et le blob IndexedDB local.

### 9.3 Schémas de session

```sql
CREATE TABLE sessions (
    id               TEXT PRIMARY KEY,         -- première partie de la valeur du cookie
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    secret_hash      BYTEA NOT NULL,           -- SHA-256 de la partie jeton du cookie
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_verified_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ,
    remote_ip        INET,                     -- adresse complète
    user_agent       TEXT
);

CREATE TABLE persistent_sessions (
    id               UUID PRIMARY KEY,         -- session_id, UUID v4 généré côté client
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    vxps             BYTEA NOT NULL,
    secret_hash      BYTEA NOT NULL,
    device           TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_verified_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ
);

CREATE INDEX ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX ON persistent_sessions (user_id) WHERE revoked_at IS NULL;
```

### 9.4 Mise en cache des clés côté client dans le Crypto Worker

Le Crypto Worker conserve la `masterKey` et les clés privées de partage pour la durée d'une session. Les valeurs de `collectionKey` et `fileKey` sont désencapsulées à la demande et mises en cache dans le Worker avec une politique d'éviction bornée. Cette section définit cette politique.

#### 9.4.1 Structure du cache

Le Worker maintient deux caches LRU distincts :

- **Cache de clés de collection** : indexé par `collection_id`, contient les valeurs de `collectionKey` désencapsulées.
- **Cache de clés de fichier** : indexé par `file_id`, contient les valeurs de `fileKey` désencapsulées.

Les deux caches résident exclusivement en **mémoire du Worker**. Ils ne sont jamais sérialisés, jamais écrits dans **IndexedDB**, jamais transmis au thread principal.

#### Limites par défaut (sujettes à l'implémentation)

| Plateforme       | Cache de collection | Cache de fichier | Justification                                                                                               |
| ---------------- | ------------------- | ---------------- | ----------------------------------------------------------------------------------------------------------- |
| Web (navigateur) | 128                 | 512              | Même ensemble de travail que le bureau ; l'éviction en inactivité et la fin du Worker limitent l'exposition |
| Mobile (UniFFI)  | 64                  | 256              | Mémoire d'appareil contrainte ; zéroïsation native fiable                                                   |
| Bureau           | 128                 | 512              | Ensembles de travail plus grands ; zéroïsation native ; moins de pression mémoire                           |

Les implémentations **PEUVENT** remplacer ces valeurs par défaut pour des raisons d'expérience utilisateur (ex. un client bureau avec des milliers de fichiers se retrouverait en situation de cache-miss permanent avec 128 collections). Les remplacements **DOIVENT** être documentés dans le modèle de sécurité de la plateforme. Les implémentations **NE DOIVENT PAS** rendre les caches non bornés. Les implémentations **NE DOIVENT PAS** augmenter les limites uniquement pour éviter d'implémenter la logique d'éviction.

#### Exigences REQUISES indépendantes de la plateforme

- Les deux caches **DOIVENT** avoir une limite supérieure explicite appliquée par éviction LRU.
- Le Worker **DOIT** exécuter un minuteur d'éviction en inactivité en plus du délai d'inactivité de session. **Après 60 secondes d'inactivité du cache** (aucune opération de chiffrement/déchiffrement/encapsulation/désencapsulation touchant ce cache), le Worker **DOIT** évincer l'intégralité du cache et zéroïser toutes les entrées en une seule opération. L'objectif de sécurité est de minimiser la durée de vie du matériel de clés dans le tas pendant les périodes d'inactivité.
- L'éviction en inactivité est indépendante du délai d'inactivité de session de 30 minutes. Le délai de session termine le Worker et zéroïse tout ; l'éviction en inactivité réduit proactivement l'ensemble de travail durant une session active.
- L'éviction **DOIT** zéroïser le matériel de clés (`Uint8Array.fill(0)` sur le web, drop `Zeroizing<T>` sur natif) avant de libérer la référence.

#### Pourquoi l'éviction en inactivité est importante sur le web

Le GC JavaScript peut avoir déjà copié les octets de clés vers d'autres régions du tas avant qu'un `fill(0)` explicite ne s'exécute. Le mécanisme de zéroïsation réel sur le web est la **terminaison du Worker**, qui désalloue le tas du Worker. L'éviction en inactivité réduit la population de clés exposées aux copies GC durant une session active. Il s'agit d'une défense en profondeur, non d'une garantie. Le modèle de menace au [§17](#17-résumé-du-modèle-de-menace) reconnaît cela.

#### 9.4.2 Récupération et désencapsulation des clés à la demande

Lorsque le Worker reçoit une demande d'opération pour un `file_id` ou `collection_id` qu'il ne détient pas en cache, il procède comme suit.

Le thread principal maintient un cache réseau de blobs chiffrés (`VXCK`, `VXFK`) reçus du serveur. Ce cache contient uniquement du texte chiffré. Le thread principal ne voit jamais de matériel de clés en clair. Lorsque le Worker a besoin d'un blob, il signale au thread principal, qui retourne soit le blob depuis son cache réseau, soit le récupère depuis le serveur.

**Pour une `collectionKey` :**

1. Le Worker signale au thread principal de fournir le blob `VXCK` pour `collection_id`.
2. Le thread principal retourne le blob (depuis le cache réseau ou une récupération fraîche depuis le serveur).
3. Le Worker dérive `collectionKeyWrapKey` depuis `masterKey` et `collection_id`.
4. Le Worker désencapsule `collectionKey` et la stocke dans le cache LRU de clés de collection.
5. `collectionKeyWrapKey` est zéroïsée immédiatement après désencapsulation.

**Pour une `fileKey` :**

1. Le Worker s'assure d'abord que la `collectionKey` parente est en cache, la récupérant selon la procédure ci-dessus si nécessaire.
2. Le Worker signale au thread principal de fournir le blob `VXFK` pour `file_id`.
3. Le thread principal retourne le blob (depuis le cache réseau ou une récupération fraîche depuis le serveur).
4. Le Worker dérive `fileKeyWrapKey` depuis `collectionKey` et `file_id`.
5. Le Worker désencapsule `fileKey` et la stocke dans le cache LRU de clés de fichier.
6. `fileKeyWrapKey` est zéroïsée immédiatement après désencapsulation.

Le thread principal n'est jamais informé de quelle clé est dérivée ni pour quelle opération. Il ne voit que des demandes de récupération de blobs et des réponses de blobs.

#### 9.4.3 Éviction du cache

Les deux caches utilisent l'éviction LRU. Lorsqu'un cache atteint sa taille maximale et qu'une nouvelle entrée doit être ajoutée, l'entrée la moins récemment utilisée est évincée et son matériel de clés est explicitement zéroïsé avant la libération de la mémoire.

Les clés sont également évincées immédiatement dans les situations suivantes :

- Délai d'inactivité de session (30 minutes d'inactivité) : l'intégralité du cache est vidée et le Worker est terminé.
- Déconnexion : l'intégralité du cache est vidée avant la terminaison du Worker.
- Changement de mot de passe : l'intégralité du cache est vidée. L'utilisateur se réauthentifie et les clés sont récupérées à la demande dans la nouvelle session.
- Révocation de partage reçue du serveur lors d'une synchronisation : le `collection_id` ou `file_id` affecté est évincé immédiatement du cache qui le contient.
- Discordance de `reset_generation` détectée à la connexion : l'intégralité du cache est vidée avant que le Worker ne traite d'autres requêtes.

#### 9.4.4 Concurrence dans le Worker

Le Worker traite une seule opération de désencapsulation à la fois par clé. Les demandes d'opérations concurrentes pour la même paire `(collection_id, file_id)` sont mises en file d'attente et résolues contre la même valeur mise en cache une fois disponible. Le Worker n'initie jamais deux opérations de désencapsulation concurrentes pour la même clé.

### 9.5 Ordre de récupération des clés à la connexion et au premier accès à un fichier

La connexion ([§8.2](#82-connexion)) désencapsule `masterKey` et les clés privées de partage de manière anticipée. Tout autre matériel de clés est récupéré paresseusement au premier accès.

#### 9.5.1 Modèle de récupération paresseuse

Aucune `collectionKey` ni `fileKey` n'est désencapsulée au moment de la connexion. Le Worker ne détient que `masterKey` et les clés de partage après la connexion. Cela maintient la connexion rapide indépendamment du nombre de collections et fichiers de l'utilisateur, et évite de charger le matériel de clés pour des collections que l'utilisateur pourrait ne jamais visiter dans cette session.

#### 9.5.2 Flux d'accès au premier fichier

Lorsque l'utilisateur ouvre un fichier pour la première fois dans une session :

1. Le thread principal envoie une demande de déchiffrement au Worker incluant `file_id` et `collection_id`.
2. Le Worker vérifie le cache de clés de fichier. En cas de cache-miss, le Worker vérifie le cache de clés de collection.
3. En cas de cache-miss sur les clés de collection, le Worker signale au thread principal de récupérer le blob `VXCK` depuis le serveur.
4. Le thread principal récupère `VXCK` et le transmet au Worker. Le thread principal ne voit jamais la clé en clair.
5. Le Worker désencapsule `collectionKey` et la met en cache.
6. Le Worker signale au thread principal de récupérer le blob `VXFK` depuis le serveur.
7. Le thread principal récupère `VXFK` et le transmet au Worker.
8. Le Worker désencapsule `fileKey` et la met en cache.
9. Le Worker procède à l'opération de déchiffrement et ne retourne que le résultat de l'opération au thread principal.

Lors des accès ultérieurs au même fichier dans la session, les étapes 2 à 8 sont entièrement ignorées si les deux clés sont encore en cache.

#### 9.5.3 Indication de prérécupération de collection

Le thread principal **PEUT** envoyer une indication de prérécupération au Worker lorsque l'utilisateur navigue dans une collection, pour préchauffer le cache de clés de collection avant l'ouverture d'un fichier. Une indication de prérécupération amène le Worker à désencapsuler et mettre en cache uniquement la `collectionKey` de cette collection. Elle ne **déclenche PAS** la désencapsulation de valeurs de `fileKey` dans la collection, puisque l'utilisateur n'a encore accédé à aucun fichier spécifique.

Les indications de prérécupération sont une optimisation des performances uniquement. Le Worker traite une indication de prérécupération de manière identique à un cache-miss de clé de collection déclenché par une vraie opération. Les indications de prérécupération **NE DOIVENT PAS** être envoyées pour des collections vers lesquelles l'utilisateur n'a pas explicitement navigué.

### 9.6 Comportement hors ligne et sur bureau

#### 9.6.1 Clients web

Les clients web ne maintiennent aucun stockage local persistant de matériel de clés en clair ni de contenu de fichier en clair. Lorsqu'un client web passe hors ligne en cours de session :

- Le Worker continue de détenir `masterKey`, les clés de partage, et toutes les valeurs de `collectionKey` et `fileKey` mises en cache en mémoire.
- Les opérations sur les clés déjà mises en cache continuent de fonctionner pour le contenu dont le texte chiffré a déjà été téléchargé dans le navigateur.
- Les opérations nécessitant une récupération depuis le serveur échoueront avec une erreur réseau. Le client **DOIT** présenter cela à l'utilisateur comme une erreur hors ligne, non comme un échec de déchiffrement.
- Le délai d'inactivité continue de s'exécuter. Si l'utilisateur est hors ligne pendant 30 minutes, le Worker est terminé et le matériel de clés est zéroïsé normalement. La réauthentification nécessite un accès réseau.

Les clients web **NE DOIVENT PAS** tenter de mettre en cache le contenu de fichier en clair ni le matériel de clés désencapsulé dans IndexedDB, localStorage, ou tout autre stockage navigateur. IndexedDB contient `localKey` et l'id de session persistante ([§9.2](#92-sessions-persistantes-se-souvenir-de-moi-opt-in)), le cache de métadonnées chiffré (`VXMC`, [§5.12](#512-vxmc---entrée-du-cache-local-de-métadonnées)) et l'index de recherche. Jamais de contenu ni de clé en clair hors `localKey`.

#### 9.6.2 Clients bureau

Les clients bureau utilisent le trousseau du système d'exploitation pour stocker `masterKey` entre les sessions, permettant de véritables sessions persistantes à zéro connaissance sans implication du serveur. L'entrée du trousseau est créée à la première connexion et mise à jour lors d'un changement de mot de passe.

**Entrée du trousseau :**

```rs
service:  "vexahub"
account:  user_id
secret:   masterKey (32 octets bruts)
```

L'entrée du trousseau est protégée par le système d'exploitation et accessible uniquement au processus VexaHub. Elle n'est jamais écrite sur disque directement par VexaHub.

**Reprise de session sur bureau :**

1. L'application démarre et lit `masterKey` depuis le trousseau du système d'exploitation.
2. L'application envoie une requête au serveur en utilisant le cookie de session stocké pour récupérer `vxsk`.
3. Si le serveur retourne 401 (session expirée ou révoquée), l'application **DOIT** supprimer le cookie mis en cache, inviter l'utilisateur à ressaisir son mot de passe, et exécuter le flux de connexion OPAQUE complet ([§8.2](#82-connexion)). L'entrée du trousseau pour `masterKey` reste valide et n'a pas besoin d'être remplacée sauf si le flux de changement de mot de passe est déclenché.
4. Après récupération réussie, l'application déchiffre `VXSK` en utilisant `masterKey` pour récupérer les clés privées de partage.
5. Le Worker est initialisé avec `masterKey` et les clés de partage. Aucune saisie de mot de passe n'est requise.

Si l'entrée du trousseau est absente (première installation, ou après que l'utilisateur l'a manuellement effacée), l'utilisateur est invité à s'authentifier avec son mot de passe indépendamment de l'état du cookie.

**Fonctionnement hors ligne sur bureau :**

Les clients bureau PEUVENT maintenir un cache local chiffré de contenu de fichiers et de métadonnées pour l'accès hors ligne. Si un cache local est implémenté :

- Le contenu des fichiers **DOIT** être stocké sous forme de segments de texte chiffré `VXFC` originaux, et non en clair. Le déchiffrement s'effectue dans le Worker au moment de l'accès.
- Les métadonnées des fichiers **DOIVENT** être stockées sous forme de blob `VXFM` original, et non en CBOR en clair.
- L'index du cache local (quels fichiers sont mis en cache, leurs tailles et générations) **PEUT** être stocké en clair, car cette information est déjà connue du serveur.
- À la reconnexion, le client **DOIT** récupérer les valeurs de `generation` actuelles pour tous les fichiers mis en cache et évincer ceux dont la génération mise en cache est antérieure à la génération actuelle du serveur. Les textes chiffrés périmés **NE DOIVENT PAS** être servis à l'utilisateur.
- Le cache local **DOIT** être entièrement supprimé à la déconnexion et en cas de discordance de `reset_generation`.

> **Argon2id :**
>
> Le contexte de l'application bureau n'utilise pas les en-têtes d'isolation d'origine navigateur. `crossOriginIsolated` tel que vérifié via `window.crossOriginIsolated` n'est pas applicable dans le moteur de rendu de l'application.
>
> Argon2id s'exécute via l'implémentation Rust native avec `p = 4` tel que spécifié au [§2](#2-primitives). Le chemin WASM n'est pas utilisé.
>
> La vérification de démarrage `crossOriginIsolated` ([§16.2](#162-autres-en-têtes)) **DOIT** être ignorée sur l'application. Les builds de l'application **DOIVENT** plutôt vérifier au démarrage que l'implémentation Argon2id native est active et que le paramètre de parallélisme correspond à la valeur spécifiée.

### 9.7 Comportement multi-onglets sur le web

Plusieurs onglets navigateur pour la même origine ne partagent pas les Web Workers. Chaque onglet crée son propre Crypto Worker, détient sa propre copie de `masterKey` dans la mémoire du Worker, et gère ses propres caches de clés indépendamment.

#### 9.7.1 Implications

- `masterKey` peut exister en mémoire dans plusieurs Workers simultanément lorsque l'utilisateur a plusieurs onglets ouverts. Il s'agit d'une conséquence acceptée du modèle de sécurité web. Le nombre de copies en mémoire est borné par le nombre d'onglets ouverts.
- Le délai d'inactivité de chaque Worker s'exécute indépendamment. Un onglet laissé inactif pendant 30 minutes terminera son Worker et zéroïsera son matériel de clés, même si d'autres onglets restent actifs.
- Il n'y a aucune communication inter-onglets de matériel de clés. Les onglets **NE DOIVENT PAS** utiliser `BroadcastChannel`, `SharedArrayBuffer`, ou tout autre mécanisme inter-onglets pour transmettre du matériel de clés entre Workers.

#### 9.7.2 Invalidation de session entre onglets

Le cookie de session est partagé entre tous les onglets automatiquement par le navigateur. Lorsqu'un utilisateur se déconnecte explicitement dans un onglet, le client **DOIT** :

1. Appeler le point d'accès de déconnexion du serveur pour invalider la ligne de session dans DB.
2. Terminer son propre Worker et zéroïser son matériel de clés.
3. Diffuser un signal de déconnexion aux autres onglets via `BroadcastChannel` (nom du canal : `"vexahub:session"`).

Les autres onglets écoutant sur `"vexahub:session"` **DOIVENT** terminer leurs Workers et zéroïser leur matériel de clés immédiatement à la réception du signal de déconnexion, puis rediriger vers l'écran de connexion.

Les onglets qui manquent la diffusion (par exemple, un onglet ouvert dans une autre fenêtre de navigateur sans accès `BroadcastChannel` partagé) rencontreront un 401 lors de leur prochaine requête API en raison du cookie de session invalidé. À la réception d'une réponse 401 à toute requête API authentifiée, un onglet **DOIT** terminer son Worker, zéroïser le matériel de clés, et rediriger vers l'écran de connexion.

Un 401 reçu lors d'une opération normale (sans suite à une diffusion de déconnexion) doit être traité de la même manière : la session a expiré ou a été révoquée côté serveur, et le client doit se réauthentifier.

### 9.8 Service Worker de téléchargement

Un Service Worker dédié (`src/service-worker/`) est enregistré en même origine pour gérer les téléchargements de fichiers volumineux sous forme de flux. Il agit comme un proxy entre le Crypto Worker et le mécanisme de téléchargement natif du navigateur, permettant de télécharger des fichiers de taille arbitraire sans mettre l'intégralité du texte en clair en mémoire tampon.

**Rôle :** recevoir les segments de texte en clair déchiffrés du Crypto Worker et les transmettre au navigateur sous forme d'un flux de réponse HTTP standard. Le Service Worker de téléchargement ne détient aucune clé cryptographique et n'observe jamais `masterKey`, `fileKey`, ni aucun autre matériel secret.

#### 9.8.1 Flux de téléchargement

1. Le thread principal demande au Crypto Worker de déchiffrer le blob `VXFM` du fichier et de retourner `sc` (nombre total de segments). Le Crypto Worker déchiffre `VXFM` en utilisant `fileMetadataKey` (dérivée de `fileKey`) et ne retourne que `sc` et `h` au thread principal. Aucun matériel de clés brut ne quitte le Worker. Au fur et à mesure que les segments sont reçus, le thread principal suit le décompte courant et **DOIT** interrompre le téléchargement si le nombre de segments reçus ne correspond pas à `sc` (voir [§5.4](#54-vxfm---métadonnées-de-fichier)). Cela détecte la troncature côté serveur avant la fin du téléchargement complet.
2. Le thread principal initie un téléchargement et enregistre une URL de flux à usage unique auprès du Service Worker de téléchargement via `postMessage`.
3. Le navigateur navigue vers cette URL ; le Service Worker intercepte la requête et retourne une réponse `ReadableStream`.
4. Le thread principal crée un `MessageChannel` et transfère un port au Crypto Worker et l'autre au Service Worker de téléchargement, chacun via `postMessage` avec transfert de propriété `Transferable`. Cette étape d'amorçage **DOIT** passer par le thread principal : un Worker dédié ne peut pas envoyer un `MessagePort` directement à un Service Worker sans le thread principal comme intermédiaire. Après le transfert des ports, le thread principal ne détient plus de port et ne joue plus de rôle dans le chemin de données en clair. Le thread principal conserve son canal `postMessage` existant vers le Crypto Worker pour la livraison des blobs de texte chiffré (étape 5a) et pour recevoir le hash `BLAKE3` final (étape 7) ; seul le texte en clair est maintenu hors du tas du thread principal.
5. Pour chaque segment, le Crypto Worker :
   a. Signale au thread principal de fournir le blob de texte chiffré `VXFC` pour le segment. Le thread principal le récupère depuis le serveur via une requête d'intervalle d'octets sur le chemin de stockage du fichier (voir [§6.1](#61-segmentation)) et retransmet le texte chiffré au Worker. Le thread principal ne voit jamais le texte en clair.
   b. Le déchiffre via `downloadSegment`.
   c. Met à jour l'état de son hacheur `BLAKE3` incrémental avec les octets en clair (voir [§9.8.5](#985-vérification-dintégrité-durant-le-flux)).
   d. Transfère l'`ArrayBuffer` en clair au Service Worker via le port `MessageChannel` en utilisant le transfert de propriété `Transferable`.
6. Le Service Worker enfile chaque `ArrayBuffer` reçu dans son contrôleur `ReadableStream` et le transmet au navigateur. Chaque buffer est éligible au GC dès que le navigateur le consomme depuis le flux.
7. Après le transfert de tous les segments, le Crypto Worker finalise le hash `BLAKE3` et l'envoie au thread principal via le canal `postMessage` existant du Worker (et non le port `MessageChannel`, qui appartient au Service Worker). Le thread principal le vérifie contre le champ `h` dans `VXFM` (voir [§6.5.9](#659-vérification-dintégrité-finale)) avant de signaler au Service Worker de fermer le flux.
8. Si la vérification `BLAKE3` échoue, le thread principal **DOIT** ordonner au Service Worker d'interrompre le flux immédiatement, **DOIT** afficher une erreur à l'utilisateur, et **NE DOIT PAS** laisser le téléchargement partiel accessible.

> **Pourquoi un canal direct Crypto Worker -> Service Worker :** acheminer le texte en clair via le thread principal exposerait le contenu déchiffré du fichier au tas JavaScript du thread principal, créant une surface en clair inutile. Le chemin direct via `MessageChannel` confine le texte en clair au Crypto Worker et au Service Worker après l'amorçage initial des ports, aucun des deux n'étant accessible au JavaScript du thread principal.

#### 9.8.2 Contraintes de sécurité

- Le Service Worker de téléchargement **NE DOIT PAS** recevoir de matériel de clés. Sa seule entrée est constituée de segments `ArrayBuffer` en clair reçus via le port `MessageChannel`.
- Toutes les communications entre le Crypto Worker et le Service Worker **DOIVENT** utiliser `postMessage` avec transfert de propriété `Transferable`. `SharedArrayBuffer` **NE DOIT PAS** être utilisé sur aucune branche de ce pipeline.
- L'URL de flux à usage unique enregistrée auprès du Service Worker **DOIT** être limitée à la session authentifiée et **DOIT** être invalidée immédiatement après la fin ou l'interruption du téléchargement. Elle **NE DOIT PAS** être devinable ni réutilisable entre sessions.
- Le script du Service Worker **DOIT** être servi en même origine sous la CSP définie au [§16](#16-en-têtes-de-sécurité-web). L'enregistrement du Service Worker est régi par `script-src 'self'` (et non `worker-src`, qui couvre uniquement les Workers dédiés et partagés). La directive `script-src 'self'` existante au §16.1 couvre le chargement du script du Service Worker. Aucun script en ligne, pas d'eval.
- Le Service Worker **NE DOIT PAS** mettre en cache aucun corps de réponse. La réponse synthétisée **DOIT** inclure `Cache-Control: no-store`.
- Les ports `MessageChannel` des deux côtés **DOIVENT** être fermés et déréférencés après la fin ou l'interruption du téléchargement, afin que le canal ne puisse pas être réutilisé pour injecter des données dans un futur flux de téléchargement.

#### 9.8.3 Relation avec COOP/COEP

Le Service Worker de téléchargement partage le même groupe de contexte de navigation que le Crypto Worker sous `Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Embedder-Policy: require-corp` (voir [§16.2](#162-autres-en-têtes)).

Ces en-têtes **DOIVENT** rester en place. Leur objectif dans cette architecture est la **mitigation des canaux auxiliaires de type Spectre**, non l'accès à `SharedArrayBuffer` (qui n'est utilisé nulle part dans le pipeline de téléchargement). Sans isolation inter-origines, une page d'une autre origine partageant le même processus de rendu pourrait utiliser des minuteurs haute résolution pour mener des attaques par canal auxiliaire de synchronisation contre la mémoire WASM du Crypto Worker, qui contient `masterKey`, `collectionKey` et `fileKey` en direct lors des opérations de déchiffrement actives.

> **Justification de COOP/COEP dans ce code :** l'isolation inter-origines place l'application dans son propre processus de rendu, empêchant les pages d'autres origines d'utiliser des canaux auxiliaires de synchronisation de type Spectre pour lire le tas WASM du Crypto Worker, qui contient `masterKey`, `collectionKey` et `fileKey` en direct lors des opérations de déchiffrement actives. `SharedArrayBuffer` n'est utilisé nulle part dans ce code. Voir [§16.2](#162-autres-en-têtes) pour les définitions autoritatives des en-têtes et [§16.7](#167-restrictions-dutilisation-de-sharedarraybuffer) pour l'interdiction SAB.

#### 9.8.4 Pipeline de segments et parallélisme

Le thread principal **PEUT** maintenir un pool borné de requêtes de récupération de texte chiffré en vol (recommandé : 2 à 4 segments concurrents) pour mettre en pipeline la latence de récupération réseau contre la latence de déchiffrement. Les blobs de texte chiffré récupérés sont mis en file d'attente sur le thread principal et transmis au Crypto Worker un par un. Le Crypto Worker déchiffre les segments séquentiellement dans sa boucle d'événements mono-threadée ; le pipeline réside uniquement côté thread principal et n'introduit pas d'accès concurrent aux clés dans le Worker.

La taille du pool **DOIT** être bornée. Une prérécupération non bornée accumulerait le texte chiffré dans la mémoire du thread principal sans limite et compromettrait la contre-pression du flux de téléchargement du navigateur.

#### 9.8.5 Vérification d'intégrité durant le flux

`BLAKE3` prend en charge le hachage incrémental. Le Crypto Worker **DOIT** maintenir un état de hacheur `BLAKE3` courant tout au long du téléchargement et y injecter chaque segment de texte en clair déchiffré immédiatement après le déchiffrement, avant de transférer le segment au Service Worker. Cela évite de mettre en mémoire tampon l'intégralité du texte en clair pour une passe de hachage post-téléchargement, satisfaisant [§6.5.9](#659-vérification-dintégrité-finale) sans compromettre le modèle mémoire en flux.

Le hash finalisé est envoyé au thread principal uniquement après le transfert du dernier segment. Le thread principal **DOIT** le vérifier contre `VXFM.h` avant de signaler la fin du flux. Le Service Worker **NE DOIT PAS** fermer le flux avec succès avant de recevoir un signal de complétion explicite du thread principal ; il **DOIT** maintenir le flux ouvert (sans transmettre de données supplémentaires) pendant la vérification du hash.

#### 9.8.6 Interaction avec l'éviction en inactivité durant les téléchargements

Le minuteur d'éviction en inactivité du Crypto Worker (voir [§9.4.3](#943-éviction-du-cache)) se déclenche après **60 secondes d'inactivité du cache**. Chaque appel à `downloadSegment` touchant une clé mise en cache constitue une activité du cache et réinitialise le minuteur. En cas de cache-miss, le minuteur n'est pas réinitialisé tant que la clé n'est pas entièrement désencapsulée et stockée.

Il y a une fenêtre au début d'un cache-miss où le minuteur continue de s'exécuter. Sur des connexions réseau lentes, l'intervalle entre segments peut également dépasser 60 secondes, amenant le Worker à évincer `collectionKey` et `fileKey` en cours de téléchargement et à faire échouer l'appel de déchiffrement suivant.

Pour éviter cela, le Crypto Worker **DOIT** suspendre l'éviction en inactivité pour toute clé participant activement à un téléchargement. Concrètement :

- Lorsqu'un téléchargement commence, le Crypto Worker **DOIT** marquer la `fileKey` concernée (et sa `collectionKey` parente) comme **épinglée pour téléchargement**.
- Les clés épinglées pour téléchargement **NE DOIVENT PAS** être évincées par le minuteur d'éviction en inactivité pour la durée du téléchargement, indépendamment de l'intervalle entre segments.
- Le statut d'épinglage pour téléchargement **DOIT** être effacé dès que le téléchargement se termine, est interrompu, ou que le flux est fermé. Selon ce qui survient en premier.
- Le délai d'inactivité de session de 30 minutes n'est **pas** suspendu. Si le délai de session se déclenche durant un téléchargement, le Worker est terminé, le flux de téléchargement est interrompu, et l'utilisateur doit se réauthentifier.
- Seules les clés directement requises pour le téléchargement actif sont épinglées. Le minuteur d'éviction en inactivité continue d'évincer normalement toutes les autres clés mises en cache.

### 9.9 Réauthentification

Trois actions changent ce qui protège le compte : le changement de mot de passe ([AUTHENTICATION §6.4](/fr/AUTHENTICATION.md#64-changement-de-mot-de-passe)), la rotation de la phrase de récupération ([§12.3](#123-rotation-de-la-phrase)) et la rotation des paires de clés de partage ([§11.3](#113-rotation-de-la-paire-de-clés-de-partage)). Une session seule ne suffit pas pour elles. Un cookie de session volé ne porte pas la `masterKey`, mais il pourrait remplacer `VXWM`, `VXRM` ou les clés de partage par des blobs que le propriétaire ne peut plus ouvrir. Ces actions **DOIVENT** suivre une réauthentification récente de la même session :

1. Client -> Serveur : `POST /api/v1/auth/reauth/start { authRequest }` -> `{ loginResponse }` : une connexion **OPAQUE** du compte connecté, comme en [§8.2](#82-connexion).
2. Client -> Serveur : `POST /api/v1/auth/reauth/finish { authFinish, otp }`. `otp` est un code TOTP ou un code de secours, exigé quand le compte a la 2FA, absent sinon.
3. Serveur : une fois le mot de passe prouvé, et le second facteur quand il y en a un, les actions sensibles de **cette session seulement** s'ouvrent pour 10 minutes. Les autres sessions de l'utilisateur restent telles quelles.

La même réauthentification récente est exigée pour les actions qu'un cookie volé pourrait retourner contre le propriétaire :

- **L'activation de la 2FA**, configuration et vérification : le cookie pourrait lier le compte à un authentificateur à lui et empêcher le propriétaire de se connecter.
- **La désactivation ou l'effacement du journal d'audit** ([Addenda §20.4](/fr/CRYPTO_ADDENDUM.md#204-activation-et-désactivation), [§20.5](/fr/CRYPTO_ADDENDUM.md#205-effacement-du-journal-daudit)) : il effacerait les traces de ce que le cookie a fait.

L'élévation 2FA de `POST /api/v1/auth/2fa/elevate` est liée à la session de la même façon ([AUTHENTICATION §4.5](/fr/AUTHENTICATION.md#45-authentification-à-deux-facteurs)), et une réauthentification avec un second facteur l'accorde aussi.

Les mauvais mots de passe d'une réauthentification sont comptés par session et par utilisateur, jamais par adresse : ils ne ralentissent donc jamais les connexions du propriétaire ([§8.2](#82-connexion)) :

- Après 5 échecs, la session prend fin.
- Après 15 échecs de l'utilisateur dans la journée, toutes ses sessions et sessions persistantes prennent fin, et le propriétaire est prévenu par email. Une session persistante volée ne peut pas ouvrir une nouvelle session pour continuer à deviner.
- Une réauthentification réussie remet les deux comptes à zéro.

## 10. Stockage côté serveur

### 10.1 Table des utilisateurs

Seules les colonnes utiles à cette spécification sont listées. La table réelle contient aussi des colonnes de profil, de facturation et de modération.

```sql
CREATE TABLE users (
    id                       UUID PRIMARY KEY,
    email                    VARCHAR(319) NOT NULL,  -- email canonique, identifiant client OPAQUE
    display_name             VARCHAR(50) NOT NULL,
    email_verified           BOOLEAN NOT NULL DEFAULT FALSE,
    locale                   VARCHAR(10) NOT NULL DEFAULT 'en',
    opaque_protocol_version  SMALLINT NOT NULL DEFAULT 1,
    registration_record      BYTEA NOT NULL,
    vxwm                     BYTEA NOT NULL,
    vxrm                     BYTEA NOT NULL,
    vxsk                     BYTEA NOT NULL,
    sharing_public_xwing     BYTEA NOT NULL,   -- 1216 octets, clé d'encapsulation X-Wing
    sharing_public_signature BYTEA NOT NULL,   -- 1952 octets, clé de vérification ML-DSA-65
    two_factor_secret        TEXT,             -- secret TOTP, NULL = 2FA désactivée
    root_collection_id       UUID REFERENCES collections(id),
    audit_log_enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    version_retention_days   INTEGER DEFAULT 7, -- voir §19.5
    reset_generation         INTEGER NOT NULL DEFAULT 0,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at               TIMESTAMPTZ,      -- compte anonymisé, voir §19.3
    purged_at                TIMESTAMPTZ       -- données du compte purgées, voir §19.3
);

CREATE UNIQUE INDEX email_unique_idx ON users (lower(email));
```

### 10.2 Tables des fichiers et collections

```sql
CREATE TABLE collections (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    parent_id       UUID REFERENCES collections(id) ON DELETE RESTRICT,
    vxcm            BYTEA NOT NULL,
    trashed_at      TIMESTAMPTZ,
    trash_root_id   UUID,
    key_rotation_pending BOOLEAN NOT NULL DEFAULT FALSE, -- rien de nouveau n'y est écrit avant la rotation de sa clé (§11.1)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX ON collections (user_id) WHERE trashed_at IS NULL;
CREATE INDEX ON collections (parent_id) WHERE trashed_at IS NULL;
CREATE INDEX ON collections (user_id) WHERE trashed_at IS NOT NULL;

CREATE TABLE files (
    id                      UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    collection_id           UUID NOT NULL REFERENCES collections(id) ON DELETE RESTRICT,
    vxfm                    BYTEA,
    storage_path            TEXT,
    storage_bytes           BIGINT,
    original_bytes          BIGINT,
    generation              INTEGER NOT NULL DEFAULT 0,
    max_generation          INTEGER NOT NULL DEFAULT 0, -- plus haute génération jamais validée, ne recule jamais
    content_id              BYTEA,
    content_id_collection_id UUID,                      -- la collection dont la contentIdKey a calculé content_id (§6.5.2)
    upload_length           BIGINT,
    crypto_version          SMALLINT NOT NULL DEFAULT 1,
    content_key_generation  INTEGER NOT NULL DEFAULT 0,
    pending_key_rotation    BOOLEAN NOT NULL DEFAULT FALSE, -- le contenu est à rechiffrer (§11.1.1)
    key_rotation_pending    BOOLEAN NOT NULL DEFAULT FALSE, -- un partage de fichier révoqué depuis sa dernière clé (§11.1)
    trashed_at              TIMESTAMPTZ,
    trash_root_id           UUID,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX ON files (user_id, collection_id) WHERE trashed_at IS NULL;
CREATE INDEX ON files (collection_id) WHERE pending_key_rotation = TRUE;
CREATE INDEX ON files (user_id, id) WHERE pending_key_rotation = TRUE AND trashed_at IS NULL;
CREATE INDEX ON files (user_id) WHERE trashed_at IS NOT NULL;
```

`content_key_generation` est la `file_keys.key_generation` sous laquelle le contenu courant et `files.vxfm` sont chiffrés ([§6.5.6.1](#6561-commit)). Une rotation de clé ne la modifie pas.

`key_rotation_pending` rend le fichier périmé ([§6.5.6.1](#6561-commit)) : sa prochaine version prend une `fileKey` neuve. Une révocation de partage de fichier et la fin d'un lien public du fichier ([§5.11](#511-vxpl---blob-de-lien-public)) le posent, une rotation de clé de fichier ou une version avec une clé neuve l'efface. `pending_key_rotation` marque le contenu à rechiffrer ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)).

`trashed_at` existe sur `files` et `collections` pour une expérience de corbeille symétrique. Voir [§19.1](#191-suppression-de-fichier) (**corbeille de fichiers**) et [§19.2](#192-suppression-de-collection) (**corbeille de collections**).

```sql
CREATE TABLE file_versions (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    file_id         UUID NOT NULL REFERENCES files(id) ON DELETE RESTRICT,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    generation      INTEGER NOT NULL,         -- génération du texte chiffré archivé
    storage_path    TEXT NOT NULL,
    storage_bytes   BIGINT NOT NULL,
    original_bytes  BIGINT,
    vxfm            BYTEA NOT NULL,           -- VXFM de cette génération
    content_id      BYTEA,                    -- restauré avec la version (§11.1.1)
    content_id_collection_id UUID,
    content_key_generation INTEGER NOT NULL DEFAULT 0, -- génération de clé de ce contenu et de ce VXFM
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ               -- NULL = conservée sans limite
);

CREATE UNIQUE INDEX file_versions_file_gen ON file_versions (file_id, generation);
CREATE INDEX file_versions_expiry ON file_versions (expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX file_versions_user ON file_versions (user_id);
```

`file_versions` contient les générations précédentes d'un fichier. Voir [§19.5](#195-versions-de-fichiers).

### 10.3 Tables des clés de fichiers et collections

```sql
CREATE TABLE collection_keys (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    collection_id   UUID NOT NULL REFERENCES collections(id) ON DELETE RESTRICT,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    vxck            BYTEA NOT NULL,
    vxcm            BYTEA,
    key_generation  INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at      TIMESTAMPTZ
);

CREATE UNIQUE INDEX collection_keys_active
    ON collection_keys (collection_id, user_id, key_generation);

CREATE INDEX collection_keys_owner_active
    ON collection_keys (collection_id, user_id, key_generation DESC);

-- VXCC des sous-collections créées par un éditeur (§5.14), une ligne par
-- génération, commune au propriétaire et aux partages
CREATE TABLE child_collection_keys (
    id                      UUID PRIMARY KEY DEFAULT uuidv7(),
    collection_id           UUID NOT NULL REFERENCES collections(id) ON DELETE RESTRICT,
    key_generation          INTEGER NOT NULL,
    parent_id               UUID NOT NULL REFERENCES collections(id) ON DELETE RESTRICT,
    parent_key_generation   INTEGER NOT NULL,
    vxcc                    BYTEA NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX child_collection_keys_active
    ON child_collection_keys (collection_id, key_generation);

CREATE INDEX child_collection_keys_parent
    ON child_collection_keys (parent_id);

CREATE TABLE file_keys (
    id                          UUID PRIMARY KEY DEFAULT uuidv7(),
    file_id                     UUID NOT NULL REFERENCES files(id) ON DELETE RESTRICT,
    collection_id               UUID NOT NULL REFERENCES collections(id) ON DELETE RESTRICT,
    vxfk                        BYTEA NOT NULL,
    key_generation              INTEGER NOT NULL DEFAULT 0,
    collection_key_generation   INTEGER NOT NULL DEFAULT 0,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at                  TIMESTAMPTZ
);

CREATE UNIQUE INDEX file_keys_active
    ON file_keys (file_id, key_generation);

CREATE INDEX file_keys_lookup
    ON file_keys (file_id, key_generation DESC);

CREATE INDEX file_keys_collection_gen
    ON file_keys (collection_key_generation, file_id);
```

> **Générations de la clé d'une collection :** `collection_keys` ne contient que des blobs `VXCK`, `child_collection_keys` les `VXCC` de chaque sous-collection. Les générations d'une collection sont celles de ses lignes `VXCK` du propriétaire et de ses lignes `VXCC` réunies : une génération est dans les deux une fois que le propriétaire a ajouté son `VXCK`. Les routes de clés de collection renvoient les deux, de la plus récente à la plus ancienne : `keys` (`VXCK`) et `childKeys` (`VXCC`, avec `parentKeyGeneration`).
>
> **Plusieurs lignes `file_keys` par fichier :** ce modèle permet à plusieurs lignes `file_keys` de coexister pour le même `file_id` pendant la fenêtre entre la rotation de clé et le rechiffrement du contenu. L'index `key_generation DESC` permet la recherche de la « clé la plus récente ». Les anciennes lignes restent : les versions de l'historique et les partages lisent encore avec elles ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)).
>
> **Aucun `VXFM` dans `file_keys` :** le `VXFM` est toujours `files.vxfm` (ou `file_versions.vxfm` pour une version), sous la clé du contenu ([§6.5.6.1](#6561-commit)).

### 10.4 Ce que le serveur sait et ne sait pas

**Sait :** adresse email, `registrationRecord` (enveloppe opaque), blobs de clés encapsulées, clés publiques de partage, existence des fichiers et taille du texte chiffré, UUIDs des fichiers et collections, hiérarchie, horodatages, locale, `vxps` (blob de session persistante chiffré) pour toutes les sessions persistantes actives uniquement.

**Ne sait pas :** mot de passe, `masterKey`, `exportKey`, `masterKeyWrapper`, `collectionKey`, `fileKey`, contenu des fichiers, noms de fichiers, types MIME, toutes les métadonnées en clair.

## 11. Partage (KEM hybride X-Wing + signatures ML-DSA-65)

> Le partage encapsule une `collectionKey` ou une `fileKey` de sorte que seul le destinataire puisse la désencapsuler, et authentifie l'invitation afin que le destinataire puisse vérifier qu'elle provient bien de l'expéditeur déclaré. Et non du serveur ou d'un attaquant.

Flux d'envoi :

1. L'expéditeur récupère la clé d'encapsulation **X-Wing** et la clé de vérification **ML-DSA-65** du destinataire depuis le serveur, et garde le SHA-256 de la clé X-Wing et de sa propre clé ML-DSA-65 pour l'étape 9.
2. L'expéditeur encapsule : `(ctXwing, sharedSecret) = X-Wing.Encaps(recipientPubXwing)`.
3. L'expéditeur dérive :

   ```rs
           shareWrapKey = HKDF-SHA-512(
           ikm  = sharedSecret,
           salt = 32 octets aléatoires (stockés dans l'enregistrement de partage),
           info = "vexahub:v1:shareWrap:" || share_uuid,
           L    = 32
       ).
   ```

4. L'expéditeur chiffre le texte en clair du `VXSH` sous `shareWrapKey` via **XChaCha20-Poly1305** -> blob `VXSH` : la permission et la cible, aucune clé ([§5.10](#510-vxsh---clé-de-partage-encapsulée)).
5. L'expéditeur construit la **charge utile signée** : une map CBOR canonique d'exactement 9 clés, dans l'ordre canonique :

   ```rs
   {
     "p":    uint,            // masque de permission (§11.6)
     "v":    uint,            // version du protocole (1)
     "ct":   bstr .size 1120, // texte chiffré X-Wing (ctXwing)
     "sh":   bstr,            // blob VXSH
     "ts":   uint,            // secondes unix, posé par l'expéditeur (§11.2)
     "rcp":  bstr .size 16,   // recipient_id
     "sid":  bstr .size 16,   // share_uuid
     "snd":  bstr .size 16,   // sender_id
     "salt": bstr .size 32,   // sel HKDF de shareWrapKey
   }
   ```

   Ordre : clés d'un caractère (`p` < `v`), puis de deux (`ct` < `sh` < `ts`), puis de trois (`rcp` < `sid` < `snd`), puis `salt`. Un décodeur **DOIT** rejeter une map avec un autre nombre de clés, un autre ordre ou toute autre clé.

6. L'expéditeur signe la charge utile avec sa clé de signature **ML-DSA-65** en utilisant la chaîne de contexte `"vexahub:v1:share"` -> `signature`. Les signatures sont **déterministes** (aucun aléa par signature).
7. L'expéditeur encapsule `shareWrapKey` sous sa propre `masterKey` -> `senderVxsw` ([§5.15](#515-vxsw---copie-de-la-clé-dencapsulation-de-partage)).
8. L'expéditeur encapsule chaque génération de la clé partagée, car l'ancien contenu reste sous les anciennes générations. Pour un partage de collection, chaque génération de la clé de la collection partagée, générations `VXCK` du propriétaire et `VXCC` comprises, sous `shareCollectionKeyWrapKey` -> `collectionKeys: [{ keyGeneration, vxck }]` ([§5.8](#58-vxck---clé-de-collection-encapsulée)). Pour un partage de fichier, chaque génération de la `fileKey` sous `shareFileKeyWrapKey` -> `fileKeys: [{ keyGeneration, vxfk }]` ([§5.9](#59-vxfk---clé-de-fichier-encapsulée)).
9. L'expéditeur envoie l'invitation à `POST /api/v1/shares` : l'id du partage (`sid`, un UUID v7 généré par le client), les champs signés, `signedPayload`, `signature`, `senderVxsw`, les copies de l'étape 8, et `recipientKeyHash` et `senderKeyHash`, le SHA-256 des deux clés de l'étape 1. Le serveur refuse un id qui existe déjà (HTTP 409), des clés qu'une rotation a remplacées entre-temps (HTTP 409, [§11.3](#113-rotation-de-la-paire-de-clés-de-partage)), des copies absentes ou de l'autre type de partage (HTTP 400), et un `ctXwing` d'une autre taille que 1120 octets, un sel HKDF d'une autre taille que 32 octets, une `signature` d'une autre taille que 3309 octets ou un `signedPayload` de plus de 2048 octets (HTTP 400). Sous le verrou de la collection ou du fichier, il **DOIT** refuser des copies qui ne couvrent pas chaque génération de la clé exactement une fois (HTTP 409, avec les générations attendues : le client relit les clés), puis stocke le partage et ses copies en une transaction : un partage n'existe jamais sans elles.

Flux de réception :

1. Le destinataire récupère l'enregistrement de partage.
2. Le destinataire récupère la clé de vérification **ML-DSA-65** de l'expéditeur **indépendamment** depuis le serveur (pas depuis l'enregistrement de partage ! Cela empêche le serveur de substituer à la fois la charge utile et la clé).
3. Le destinataire vérifie `signature` contre la clé de vérification de l'expéditeur avec le contexte `"vexahub:v1:share"`. **Rejet en cas d'échec. Ne pas procéder au déchiffrement.**
4. Le destinataire désencapsule : `sharedSecret = X-Wing.Decaps(privXwing, ctXwing)`.
5. Le destinataire dérive `shareWrapKey`, désencapsule `VXSH` et vérifie ses champs contre l'enregistrement de partage ([§5.10](#510-vxsh---clé-de-partage-encapsulée)). **Rejet en cas de différence.**
6. Le destinataire lit les clés du partage dans ses copies une fois accepté, pour un partage de collection comme pour un partage de fichier.
7. Le destinataire encapsule `shareWrapKey` sous sa propre `masterKey` -> `recipientVxsw` ([§5.15](#515-vxsw---copie-de-la-clé-dencapsulation-de-partage)), envoyé avec l'acceptation.

Une invitation qui a déjà sa copie destinataire, par une rotation de la paire de clés de partage, s'ouvre par elle ([§11.3](#113-rotation-de-la-paire-de-clés-de-partage)).

> La sécurité se dégrade uniquement si **X25519 et ML-KEM-768 sont tous deux** compromis (garantie hybride X-Wing). L'authenticité du partage se dégrade uniquement si ML-DSA-65 est compromis. La signature couvre l'intégralité de la charge utile de l'invitation, y compris `recipient_id` et `ctXwing`, empêchant le serveur de rediriger des partages vers d'autres utilisateurs ou de substituer le matériel de clé encapsulé.
>
> **Note de conception critique :** la signature ML-DSA-65 se trouve **en dehors** du blob `VXSH` chiffré, au niveau de la couche transport. Le destinataire **DOIT** vérifier la signature avant de faire confiance au texte chiffré ou de le déchiffrer. Si la signature se trouvait à l'intérieur de l'enveloppe chiffrée, un serveur malveillant pourrait substituer l'ensemble du paquet `{ctXwing, vxsh}` et la falsification ne serait découverte qu'après déchiffrement (ce qui serait trop tard).
>
> Le blob `VXSH` ne porte aucune clé. Lors du partage d'une **collection**, les copies du destinataire, une par génération, sont des copies de partage de `VXCK` ([§5.8](#58-vxck---clé-de-collection-encapsulée)) dans `share_collection_keys`, envoyées avec l'invitation (flux d'envoi, étape 8). Chaque collection en dessous s'ouvre par la chaîne de `VXCC` ([§5.14](#514-vxcc---clé-de-collection-encapsulée-par-la-collection-parente)). Lors du partage d'un **fichier**, ce sont des copies de partage de `VXFK` ([§5.9](#59-vxfk---clé-de-fichier-encapsulée)) dans `share_file_keys`, une par génération de la `fileKey`.
>
> Les parseurs **DOIVENT** rejeter les entrées **CBOR** non canoniques. Tout blob ou charge utile non conforme à l'encodage déterministe du [RFC 8949 §4.2.1][cbor_rfc] **DOIT** provoquer une erreur critique, **jamais** une acceptation silencieuse ou une recanonicalisation.

La signature ne fait pas partie du blob `VXSH`. Elle est stockée à ses côtés dans l'enregistrement de partage en base de données :

```sql
CREATE TABLE shares (
    id              UUID PRIMARY KEY DEFAULT uuidv7(), -- posé par le client : c'est sid dans la charge signée
    sender_id       UUID NOT NULL REFERENCES users(id),
    recipient_id    UUID NOT NULL REFERENCES users(id),
    collection_id   UUID REFERENCES collections(id) ON DELETE RESTRICT,
    file_id         UUID REFERENCES files(id) ON DELETE RESTRICT,
    ct_xwing        BYTEA NOT NULL,         -- texte chiffré X-Wing (1120 octets)
    vxsh            BYTEA NOT NULL,         -- blob de clé encapsulée chiffré
    hkdf_salt       BYTEA NOT NULL,         -- 32 octets, aléatoire, pour la dérivation de shareWrapKey
    sig_algorithm   SMALLINT NOT NULL,      -- 0x10 = ML-DSA-65
    signature       BYTEA NOT NULL,         -- signature ML-DSA-65 sur la charge utile canonique
    signed_payload  BYTEA NOT NULL,         -- CBOR canonique des champs signés
    permission      INTEGER NOT NULL DEFAULT 1,
    sender_vxsw     BYTEA NOT NULL,         -- VXSW, copie expéditeur de shareWrapKey (78 octets)
    recipient_vxsw  BYTEA,                  -- VXSW, copie destinataire, NULL tant qu'elle n'est pas envoyée
    accepted_at     TIMESTAMPTZ,            -- NULL = invitation en attente
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ,
    CONSTRAINT shares_permission_check CHECK (permission > 0 AND permission <= 7),
    CONSTRAINT shares_target_check CHECK (
        (file_id IS NOT NULL AND collection_id IS NULL)
        OR (file_id IS NULL AND collection_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX shares_unique_collection_active
    ON shares (sender_id, recipient_id, collection_id)
    WHERE revoked_at IS NULL AND collection_id IS NOT NULL;
CREATE UNIQUE INDEX shares_unique_file_active
    ON shares (sender_id, recipient_id, file_id)
    WHERE revoked_at IS NULL AND file_id IS NOT NULL;
CREATE INDEX shares_recipient_active ON shares (recipient_id) WHERE revoked_at IS NULL;
CREATE INDEX shares_sender_active ON shares (sender_id) WHERE revoked_at IS NULL;

-- Clés de collection mises à disposition d'un destinataire, par génération de clé
CREATE TABLE share_collection_keys (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    share_id        UUID NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    collection_id   UUID NOT NULL REFERENCES collections(id) ON DELETE RESTRICT,
    vxck            BYTEA NOT NULL,         -- VXCK sous shareCollectionKeyWrapKey, collection partagée seulement
    key_generation  INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX share_collection_keys_active
    ON share_collection_keys (share_id, collection_id, key_generation);

-- Clés de fichier mises à disposition du destinataire d'un partage de fichier, par génération
CREATE TABLE share_file_keys (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    share_id        UUID NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    file_id         UUID NOT NULL REFERENCES files(id) ON DELETE RESTRICT,
    vxfk            BYTEA NOT NULL,         -- VXFK sous shareFileKeyWrapKey
    key_generation  INTEGER NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX share_file_keys_active
    ON share_file_keys (share_id, key_generation);
```

**Acceptation et refus :** un partage commence comme invitation en attente (`accepted_at IS NULL`). Le destinataire le vérifie et le désencapsule (flux de réception ci-dessus), puis appelle `POST /api/v1/shares/{id}/accept` avec `{ vxsw }`, qui pose `accepted_at` et `recipient_vxsw` en une seule étape. Une invitation dont une rotation a déjà posé la copie destinataire s'accepte sans `vxsw`, et une copie en place est gardée ([§11.3](#113-rotation-de-la-paire-de-clés-de-partage)). Refuser appelle `POST /api/v1/shares/{id}/deny`, qui révoque le partage et supprime ses copies, sous le verrou du fichier pour un partage de fichier. Rien ne tourne : un partage ne se lit qu'une fois accepté, et son `VXSH` ne porte aucune clé. Les invitations en attente sont listées par `GET /api/v1/shares/incoming`.

**Expéditeur suspendu :** tant que le compte de l'expéditeur est suspendu, ses partages sont hors d'atteinte. Chaque lecture partagée et l'acceptation les traitent comme introuvables, la liste des invitations reçues et le compteur des invitations en attente les écartent. Une suspension ne révoque et ne supprime rien, donc une suspension levée les retrouve entiers, comme un lien suspendu ([§5.11](#511-vxpl---blob-de-lien-public)).

**Copies de la clé d'encapsulation de partage :** chaque invitation porte `senderVxsw`. La copie du destinataire vient avec l'acceptation, ou plus tôt avec une rotation de la paire de clés de partage du destinataire ([§11.3](#113-rotation-de-la-paire-de-clés-de-partage)) : un partage accepté a donc toujours les deux. Les routes de partage ne renvoient que la copie du côté de l'appelant (`vxsw`, `NULL` tant qu'elle manque).

**Accès d'un partage aux collections :** un partage de collection atteint sa collection partagée et chaque collection en dessous dans l'arbre (`collections.parent_id`), quel qu'en soit le créateur. Sortir une collection de l'arbre coupe l'accès, pour elle et tout ce qu'elle contient. Le serveur l'applique à chaque lecture partagée et à la création de sous-collection ([Addenda §21](/fr/CRYPTO_ADDENDUM.md#21-création-de-sous-collection-par-un-éditeur)). Les clés ne donnent que le moyen de lire : les copies du partage pour la collection partagée, puis le `VXCC` de chaque niveau ([§5.14](#514-vxcc---clé-de-collection-encapsulée-par-la-collection-parente)). La lecture d'une collection partagée renvoie les deux, de la plus récente à la plus ancienne (`keys`, `childKeys`), et `GET /api/v1/shares/{shareId}/collections/{collectionId}/key-chain` renvoie toute la chaîne en une lecture : les copies du partage, puis le `VXCC` de chaque niveau jusqu'à la collection. `GET /api/v1/shares/{shareId}/collections/{collectionId}/collections` liste les collections juste sous une collection que le partage atteint, chacune avec ses `VXCC` (`childKeys`), pour que le destinataire parcoure l'arbre un niveau à la fois.

**Copies d'un partage :** `VXSH` ne porte aucune clé : l'invitation porte les copies de chaque génération (flux d'envoi, étape 8), et chaque génération suivante vient avec l'écriture qui l'ajoute ([§11.1](#111-révocation-de-partage), [§11.4](#114-déplacement-de-fichier-entre-collections), [§6.5.6.1](#6561-commit)). Un partage de collection n'a de copies que pour sa collection partagée : en dessous, les `VXCC` donnent les clés. L'invitation d'un partage de collection est serializable, comme la révocation qui marque la collection ([§11.1](#111-révocation-de-partage)) : celle qui perd contre une rotation concurrente est rejouée, deux fois au plus, chaque fois avec une photo neuve, et répond avec les générations attendues. Un partage de fichier est sérialisé par le verrou de son fichier, et ses générations sont lues après lui. La lecture d'un fichier partagé renvoie les copies du partage à `content_key_generation` et à la dernière génération, comme `vxfk` et `latestVxfk` (HTTP 404 s'il en manque une).

**Sous-collections :**

- **Création :** `POST /api/v1/storage/collections` avec un `parentId` **DOIT** porter `vxcc` et `parentKeyGeneration` : la nouvelle `collectionKey` encapsulée sous la dernière clé de la parente ([§5.14](#514-vxcc---clé-de-collection-encapsulée-par-la-collection-parente)). Le serveur vérifie la génération sous le verrou de la parente (HTTP 409 si elle a changé : le client relit les clés de la parente) et stocke le `VXCC` à la `key_generation` 0 à côté du `VXCK` du propriétaire. Une collection racine n'en prend pas (HTTP 400). Les partages qui atteignent la parente atteignent aussitôt la nouvelle collection, sans copie à eux. Une parente en attente de rotation de clé ne prend pas de nouvelle sous-collection (HTTP 409, [§11.1](#111-révocation-de-partage)).
- **Déplacement :** `POST /api/v1/storage/collections/{id}/move`. Sous une parente, `{ targetParentId, parentKeyGeneration, keys: [{ keyGeneration, vxcc }] }` : un `VXCC` par génération de la collection, sous la dernière clé de la nouvelle parente. À la racine, `{ ownerKeys: [{ keyGeneration, vxck }] }` : un `VXCK` du propriétaire par génération qui n'existe qu'en `VXCC`. Le serveur vérifie les deux (HTTP 409 sinon, avec les générations attendues quand il en manque une) et remplace les `VXCC` dans la même transaction. Les partages de l'ancien arbre perdent la collection, ceux du nouveau l'atteignent. Les collections en dessous gardent leurs `VXCC`, liés à elle. Une nouvelle parente en attente de rotation de clé ne prend pas de collection (HTTP 409).
- **Restauration :** rien à envoyer. Les `VXCC` d'une collection dans la corbeille restent liés à sa parente, sous la génération de la parente sous laquelle ils sont encapsulés, qui reste lisible.

Le serveur sérialise ces opérations avec les créations de partage et les rotations, par collection. Une opération sur plusieurs collections les verrouille dans un ordre fixe : deux d'entre elles ne s'attendent jamais l'une l'autre.

### 11.1 Révocation de partage

La révocation supprime l'accès d'un destinataire et effectue une rotation des clés afin que le nouveau contenu soit cryptographiquement inaccessible à l'utilisateur révoqué.

**Révocation de partage de collection :**

La révocation ne fait tourner tout de suite que ce que le propriétaire seul peut faire tourner : la collection partagée, chaque collection en dessous qui est la collection partagée d'un autre partage, corbeille comprise, et chaque collection entre elles. Tout le reste en dessous attend sa rotation, faite par le propriétaire ou un éditeur quand il y écrit. Les fichiers gardent leur clé jusqu'à leur prochaine version.

Les destinataires restants gardent leur `shareWrapKey` : le destinataire révoqué ne l'a jamais eue, donc une rotation leur donne une génération de plus sous cette clé, sans nouvelle invitation ni encapsulation X-Wing.

1. L'expéditeur lit `GET /api/v1/shares/{share_id}/revocation-plan` : les rotations, de haut en bas, chacune avec son `collectionId`, sa `keyGeneration` actuelle, les partages restants dont c'est la collection partagée ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)) avec le `senderVxsw` de l'expéditeur, sans le partage révoqué, sa `parent` (`collectionId`, `keyGeneration`, `keyRotationPending`), `null` pour une collection racine, et ses `links` publics actifs avec leur `ownerVxlw` ([§5.11](#511-vxpl---blob-de-lien-public)). Quand la parente tourne dans la même révocation, `parent.keyGeneration` est la génération qu'elle en reçoit. Un partage de fichier n'a aucune rotation.

2. Pour chaque rotation, l'expéditeur génère une nouvelle `collectionKey` via **CSPRNG**. Sa `key_generation` vaut `keyGeneration` plus un, l'actuelle étant la plus haute parmi le `VXCK` du propriétaire et les `VXCC` de la collection.

3. L'expéditeur réencapsule la nouvelle `collectionKey` avec `collectionKeyWrapKey` -> nouveau blob `VXCK`, et rechiffre le `VXCM` sous elle.

4. Pour chaque partage de la rotation, l'expéditeur désencapsule son `senderVxsw` ([§5.15](#515-vxsw---copie-de-la-clé-dencapsulation-de-partage)), dérive `shareCollectionKeyWrapKey` et encapsule la nouvelle `collectionKey` -> copie de partage de `VXCK` à la nouvelle génération. Les copies plus anciennes restent, pour lire le contenu écrit sous elles.

5. Pour chaque lien de la rotation, l'expéditeur désencapsule son `ownerVxlw` ([§5.16](#516-vxlw---copie-de-la-clé-dencapsulation-de-lien)) et encapsule la nouvelle `collectionKey` sous sa `publicLinkWrapKey` -> `VXPL` à la nouvelle génération. Le lien continue de servir le contenu écrit sous la nouvelle clé.

6. Si la rotation a une `parent`, l'expéditeur encapsule la nouvelle `collectionKey` sous la clé de la parente à `parent.keyGeneration` (la nouvelle quand la parente tourne dans la même révocation) -> `VXCC` à la nouvelle génération. Les partages qui atteignent la parente l'ouvrent par lui, sans copie à eux.

7. L'expéditeur envoie le tout avec `POST /api/v1/shares/{share_id}/revoke` et `{ rotations: [{ collectionId, keyGeneration, vxck, vxcm, shareKeys: [{ shareId, vxck }], linkKeys: [{ linkId, vxpl }], vxcc, parentKeyGeneration }] }`, `keyGeneration` étant la nouvelle génération de l'étape 2, les deux derniers seulement avec une `parent`, `rotations` vide pour un partage de fichier. En une transaction, sous les verrous des collections et de la parente de la collection partagée, le serveur :
   - définit `revoked_at = now()` sur un partage encore actif (HTTP 404 sinon, après une révocation concurrente du même partage) et supprime les lignes du partage dans `share_collection_keys`. Le destinataire révoqué **obtient immédiatement un 403** ;
   - recalcule le plan et **DOIT** refuser la révocation (HTTP 409, avec les collections attendues) sauf si `rotations` couvre chaque collection du plan exactement une fois ;
   - marque la collection partagée et chaque collection en dessous, corbeille comprise, `key_rotation_pending = TRUE` ;
   - applique les rotations de haut en bas. Chacune **DOIT** être refusée (HTTP 409, avec la génération actuelle) si sa `keyGeneration` n'est pas la génération actuelle plus un ([§5.8](#58-vxck---clé-de-collection-encapsulée)), et (HTTP 409) si ses `shareKeys`, ses `linkKeys` ou son `VXCC` sous la parente ne correspondent pas exactement à son plan, par exemple après l'ajout d'un partage ou d'un lien, ou une rotation de la parente entre-temps : le client relit le plan. Chaque rotation efface l'indicateur de sa collection.

   Rien n'est gardé si l'une d'elles est refusée. La révocation d'un partage de collection est serializable : celle qui perd contre une transaction concurrente est rejouée, deux fois au plus, chaque fois avec une photo neuve, et répond avec ce qui a changé (un partage, un lien, une génération).

8. Rien d'autre n'est écrit : les `VXFK` des fichiers restent sous les anciennes générations, et les `VXCC` sous une collection qui a tourné restent sous l'ancienne génération de la parente. Chaque rotation marque les fichiers de sa collection `pending_key_rotation = TRUE` : leur contenu est rechiffré quand le propriétaire le renvoie ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)). Le compteur de `generation` du fichier **n'est PAS** incrémenté (il suit les modifications utilisateur, **pas les rotations de clés**).

**Collections en attente de rotation :** une collection avec `key_rotation_pending = TRUE` garde une clé qu'un destinataire révoqué, ou les visiteurs d'un lien de collection terminé ([§5.11](#511-vxpl---blob-de-lien-public)), peuvent connaître, donc le serveur **DOIT** y refuser (HTTP 409, avec les collections à faire tourner d'abord, de haut en bas) :

- un nouveau fichier ou une nouvelle version ([§6.5.6.1](#6561-commit)) ;
- une nouvelle sous-collection, par le propriétaire ou un éditeur ;
- un nouveau `VXCM` (un renommage) : il vient avec la rotation ;
- un fichier ou une collection déplacé dedans ;
- un partage sur elle ;
- un lien public sur elle ([§5.11](#511-vxpl---blob-de-lien-public)).

Le serveur le vérifie sous le verrou de la collection, avec un verrou sur sa ligne : une révocation qui la marque attend une écriture en cours, et une écriture après elle voit la marque. Une collection en attente de rotation n'est donc jamais la collection partagée d'un partage actif. Les routes de collection renvoient l'indicateur sous le nom `keyRotationPending`.

**Rotation d'une collection en attente :** la même rotation que ci-dessus, pour une collection, sans clés de fichier et sans toucher aux `VXCC` en dessous. Elle **DOIT** être refusée (HTTP 409) tant que la parente attend sa propre rotation : le client fait tourner de haut en bas. Elle efface l'indicateur.

- **Propriétaire :** `GET /api/v1/shares/collections/{collection_id}/rotation-plan` (`keyGeneration`, `shares`, `parent`, `links`), puis `POST /api/v1/shares/collections/{collection_id}/rotate` avec `{ keyGeneration, vxck, vxcm, shareKeys, linkKeys, vxcc, parentKeyGeneration }`, `keyGeneration` étant celle du plan plus un, vérifié comme une rotation de la révocation, et rejoué comme elle après avoir perdu contre une transaction concurrente. Le propriétaire peut faire tourner n'importe laquelle de ses collections, en attente ou non.
- **Éditeur :** `POST /api/v1/shares/{shareId}/collections/{collectionId}/rotate` avec `{ keyGeneration, vxcm, vxcc, parentKeyGeneration }`, `keyGeneration` étant la génération actuelle de la collection plus un, pour une collection sous la collection partagée qui attend sa rotation (HTTP 404 pour la collection partagée elle-même, HTTP 409 pour une collection qui n'attend pas). Il n'y a aucune copie de partage à écrire, ni `VXCK` du propriétaire : le propriétaire ouvre la nouvelle génération par le `VXCC` et **DEVRAIT** ajouter son `VXCK` ([Addenda §21.3](/fr/CRYPTO_ADDENDUM.md#213-accès)). La rotation **DOIT** être refusée (HTTP 409) si la collection a un lien public actif : un éditeur n'a pas de copie de sa clé d'encapsulation, et le lien manquerait la nouvelle clé. Son propriétaire la fait tourner.

**Collections avec un lien après une révocation :** juste après une révocation, d'un partage ou d'un lien public d'une collection, le client du propriétaire **DEVRAIT** faire tourner les collections en attente qui ont un lien public actif, de haut en bas, une requête par collection. Pour une marque qu'il n'a pas posée lui-même, la fin d'un autre lien de la collection par exemple, il le fait à son prochain démarrage. Un éditeur qui écrit dans l'une d'elles entre-temps est refusé (HTTP 409) jusque-là. Un client interrompu reprend à son prochain démarrage. Une collection en attente de rotation ne prend aucun nouveau lien, donc un éditeur ne rencontre jamais un lien créé après la marque.

**Clés de fichier après une rotation :** les fichiers d'une collection qui a tourné deviennent périmés ([§6.5.6.1](#6561-commit)). Leur contenu et leur `fileKey` restent tels quels, et leur prochaine version vient avec une `fileKey` neuve sous la dernière clé de collection, avec une copie pour chaque partage de fichier et chaque lien public du fichier, qui gardent leur accès.

**Révocation de partage de fichier :** paresseuse, comme les collections sous un partage de collection. Rien ne tourne tout de suite, et les partages de fichier restants du fichier gardent leur `shareWrapKey`.

1. L'expéditeur appelle `POST /api/v1/shares/{share_id}/revoke` avec `{ rotations: [] }` (HTTP 409 avec une rotation). Dans une transaction, sous le verrou du fichier, le serveur :
   - définit `revoked_at = now()` sur un partage encore actif (HTTP 404 sinon, après une révocation concurrente du même partage). Le **destinataire révoqué obtient immédiatement un 403** ;
   - supprime les lignes du partage dans `share_file_keys` ;
   - marque le fichier `key_rotation_pending = TRUE` et `pending_key_rotation = TRUE`.
2. Le fichier est alors périmé ([§6.5.6.1](#6561-commit)) : sa prochaine version **DOIT** venir avec une `fileKey` neuve et une copie pour chaque partage de fichier restant (`shareKeys`). Une version qui garde la clé est refusée (HTTP 409), y compris une version déjà en cours quand la révocation est validée. D'ici là, le contenu et `files.vxfm` restent sous la clé que connaît le destinataire révoqué.
3. Le propriétaire **PEUT** faire tourner la clé du fichier plus tôt, sans nouvelle version (rotation d'une clé de fichier, ci-dessous).
4. Le contenu écrit avant est rechiffré quand le propriétaire renvoie le fichier ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)). La révocation elle-même **n'incrémente PAS** le compteur de `generation` du fichier.

**Rotation d'une clé de fichier :** une génération de plus de la `fileKey`, sans nouvelle version et sans nouvelle invitation. Le propriétaire peut faire tourner n'importe lequel de ses fichiers, périmé ou non.

1. Le propriétaire lit `GET /api/v1/shares/files/{file_id}/rotation-plan` : la dernière `keyGeneration` du fichier, la dernière `collectionKeyGeneration` de sa collection, et `shares`, chaque partage de fichier actif du fichier, en attente ou accepté, avec son `shareId`, son `recipientId` et le `senderVxsw` de l'expéditeur, et `links`, chaque lien public actif du fichier, avec son `linkId` et son `ownerVxlw`.
2. Le propriétaire génère une nouvelle `fileKey` via **CSPRNG**. Sa `key_generation` vaut `keyGeneration` plus un.
3. Le propriétaire l'encapsule avec `fileKeyWrapKey` issue de la dernière `collectionKey` -> nouveau blob `VXFK`, et, pour chaque partage du plan, désencapsule son `senderVxsw`, dérive `shareFileKeyWrapKey` et l'encapsule -> copie de partage de `VXFK` à la nouvelle génération, et, pour chaque lien du plan, désencapsule son `ownerVxlw` et l'encapsule sous sa `publicLinkWrapKey` -> `VXPL` à la nouvelle génération.
4. Le propriétaire envoie `POST /api/v1/shares/files/{file_id}/rotate` avec `{ keyGeneration, vxfk, collectionKeyGeneration, shareKeys: [{ shareId, vxfk }], linkKeys: [{ linkId, vxpl }] }`, `keyGeneration` étant la nouvelle génération de l'étape 2. Dans une transaction, sous le verrou de la collection où se trouve le fichier, puis celui du fichier, le serveur :
   - **DOIT** refuser un fichier déplacé pendant que la requête attendait le verrou (HTTP 409), une collection en attente de rotation (HTTP 409), une `collectionKeyGeneration` qui n'est pas la dernière (HTTP 409, avec la dernière génération) et une `keyGeneration` qui n'est pas la dernière plus un (HTTP 409, avec la dernière génération, [§5.8](#58-vxck---clé-de-collection-encapsulée)) ;
   - **DOIT** refuser `shareKeys` s'il ne couvre pas chaque partage actif du fichier exactement une fois (HTTP 409, avec les partages attendus), et `linkKeys` s'il ne couvre pas chaque lien actif du fichier exactement une fois (HTTP 409, avec les liens attendus) : le client relit le plan ;
   - ajoute la ligne `file_keys` à la nouvelle `key_generation`, avec la dernière `collection_key_generation`, et les lignes `share_file_keys` et `public_link_keys` à la même génération ;
   - pose `pending_key_rotation = TRUE` et `key_rotation_pending = FALSE`.
5. `files.vxfm` et le contenu restent sous la clé du contenu jusqu'à la prochaine version ([§6.5.6.1](#6561-commit)). Les anciennes lignes `VXFK` à `key_generation` <= `M` sont conservées aux côtés de la nouvelle à `M+1`, pour le propriétaire, les partages de fichier et les liens. Le compteur de `generation` du fichier **n'est PAS** incrémenté. Le contenu est rechiffré quand le propriétaire renvoie le fichier ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)).

**Verrous d'un fichier :** chaque écriture qui ajoute une génération de `fileKey` prend le verrou de la collection où se trouve le fichier, puis celui du fichier : une version, une rotation, un déplacement (les deux collections, dans l'ordre trié, [§11.4](#114-déplacement-de-fichier-entre-collections)). Une révocation, un refus, un nouveau partage et un nouveau lien public d'un fichier ne prennent que le verrou du fichier. Ainsi aucune copie n'est écrite pour un partage révoqué ou refusé, aucun partage ni lien n'est ajouté pendant qu'une nouvelle clé est vérifiée contre eux, et ni version ni rotation ne passe contre un fichier qui s'en va.

**Verrous d'un lien de collection :** un nouveau lien public d'une collection prend le verrou de la collection, refuse une collection en attente de rotation, et écrit la ligne de la collection. Une rotation de la collection est serializable : celle qui a attendu le verrou derrière le lien lit une photo sans lui, et échoue sur sa propre mise à jour de cette ligne au lieu de laisser le lien sans la nouvelle clé. Rejouée, elle lit le lien et est refusée (HTTP 409, avec les liens attendus). Le client la renvoie avec le lien.

**Garanties et limitations :**

| Propriété                                                                                                        | Statut                                                                                                                                        |
| ---------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| L'utilisateur révoqué ne peut pas accéder au contenu via l'API                                                   | ✅ Immédiat, appliqué par le serveur                                                                                                          |
| Aucun nouveau contenu sous une clé que l'utilisateur révoqué connaît                                             | ✅ Les écritures attendent la rotation de la collection, une nouvelle version d'un fichier périmé prend une `fileKey` neuve                   |
| Les destinataires restants gardent l'accès sans nouvelle invitation                                              | ✅ Une génération de plus sous leur `shareWrapKey` inchangée, pour les partages de collection et de fichier, anciennes générations conservées |
| Le coût de la révocation ne grandit pas avec les fichiers ou les sous-collections                                | ✅ Seules la collection partagée, les racines de partage en dessous et le chemin entre elles tournent tout de suite                           |
| Les métadonnées sont rechiffrées immédiatement                                                                   | ❌ `files.vxfm` reste sous la clé du contenu jusqu'à la prochaine version                                                                     |
| Renommage d'un fichier dans une collection en attente de rotation                                                | ⚠️ Permis : le nom reste sous la clé du contenu, connue de l'utilisateur révoqué, jusqu'au rechiffrement                                      |
| Les partages de fichier survivent à la prochaine version d'un fichier périmé                                     | ✅ La version porte une copie de la `fileKey` neuve pour chaque partage de fichier                                                            |
| Les liens publics survivent à la prochaine version d'un fichier périmé                                           | ✅ La version porte une copie de la `fileKey` neuve pour chaque lien actif                                                                    |
| Les liens publics survivent à une rotation de collection                                                         | ✅ Le propriétaire donne une copie à chaque lien actif, une collection avec un lien tourne avec son propriétaire                              |
| Aucun nouveau contenu sous une clé que connaissent les visiteurs d'un lien public terminé                        | ✅ Sa cible est marquée comme après une révocation de partage, dans la minute pour une expiration                                             |
| Un lien public suspendu survit aux nouvelles clés                                                                | ✅ Il continue de recevoir des copies, une suspension ne marque rien                                                                          |
| Une suspension levée ne ramène jamais un lien révoqué par son propriétaire ou terminé                            | ✅ Rétabli seulement sans `owner_revoked_at` ni `marked_at`                                                                                   |
| Le contenu des fichiers est rechiffré après une révocation                                                       | ⚠️ Quand le propriétaire renvoie le fichier, les fichiers à renvoyer sont listés ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)) |
| Un rechiffrement ne réutilise jamais un nonce ni une clé connue                                                  | ✅ Une nouvelle génération et une `fileKey` neuve, comme une version d'un fichier périmé                                                      |
| Révocation au niveau fichier sans affecter les autres fichiers de la collection                                  | ✅ Seul le fichier est marqué, sa clé tourne avec sa prochaine version ou sa propre rotation                                                  |
| Un partage de collection refusé ne laisse aucune clé à son destinataire                                          | ✅ `VXSH` ne porte aucune clé de collection, les copies ne sont servies qu'une fois accepté et sont supprimées au refus                       |
| Un partage de fichier refusé ne laisse aucune clé à son destinataire                                             | ✅ `VXSH` ne porte aucune clé de fichier, les copies ne sont servies qu'une fois accepté et sont supprimées au refus                          |
| L'utilisateur révoqué ne peut pas déchiffrer le contenu déjà téléchargé                                          | ❌ Limitation inhérente à l'E2EE                                                                                                              |
| L'utilisateur révoqué ne peut pas déchiffrer une exfiltration en stockage froid s'il a conservé d'anciennes clés | ⚠️ Seulement pour les fichiers renvoyés, une fois leurs anciennes versions expirées. Il en va de même pour un lien public terminé             |
| Le compteur de `generation` du fichier est préservé lors de la rotation de clé                                   | ✅ La génération est un compteur de mutation, pas un compteur de rotation                                                                     |

**Mesures de protection obligatoires :**

- Le serveur **DOIT** rejeter toute demande de données d'un destinataire dont le partage a `revoked_at IS NOT NULL`.
- Le client **DOIT** supprimer les clés mises en cache pour les partages révoqués à la prochaine synchronisation.
- L'interface de l'expéditeur **DOIT** indiquer que la révocation ne peut pas annuler les accès antérieurs, et les clients **DOIVENT** montrer une collection en attente de rotation comme telle et la faire tourner avant d'y écrire.

#### 11.1.1 Rechiffrement du contenu après révocation

Une révocation protège le contenu écrit après elle. Le contenu écrit avant reste sous des clés qu'un destinataire révoqué, ou les visiteurs d'un lien public terminé, ont pu garder : seul le serveur les en tient à l'écart ([§11.1](#111-révocation-de-partage)). Un rechiffrement le place sous une clé neuve : le propriétaire renvoie le fichier. Rien n'est téléchargé : le serveur n'a jamais le clair, donc seul le client peut le chiffrer de nouveau, quand l'utilisateur lui redonne le fichier.

**Fichiers à rechiffrer :** `files.pending_key_rotation` marque un fichier dont le contenu est sous une clé qui peut être connue. Le serveur le pose :

- à la révocation d'un partage de fichier et à la fin d'un lien public du fichier, avec `key_rotation_pending` ([§11.1](#111-révocation-de-partage), [§5.11](#511-vxpl---blob-de-lien-public)) ;
- à la rotation d'une collection, pour chaque fichier de la collection : leur `fileKey` étaient encapsulées sous l'ancienne clé de collection ;
- à la rotation d'une clé de fichier : le contenu reste sous la clé précédente ;
- à la restauration d'une version, quand le contenu restauré est sous une clé plus ancienne que la dernière ou que le fichier était marqué ([§19.5](#195-versions-de-fichiers)).

Une version et un rechiffrement l'effacent, un déplacement le garde.

**Rechiffrement :** une version du contenu courant sous une `fileKey` neuve, qui ne garde aucune version. Le client envoie `reencryptContentId` avec un envoi direct, ou `reencrypt_content_id` dans les métadonnées tus : le `content_id` du contenu courant, calculé sous la `contentIdKey` de `content_id_collection_id` ([§6.5.2](#652-identifiant-de-contenu-par-utilisateur)). Sous les verrous d'une version ([§11.1](#111-révocation-de-partage)), le serveur **DOIT** refuser :

- un fichier qui n'existe pas (HTTP 404, HTTP 400 à la création tus) ;
- une `generation` qui ne dépasse pas `max_generation`, et une génération courante autre que celle attendue (HTTP 409, [§6.5.6.1](#6561-commit)) ;
- un `reencryptContentId` qui n'est pas le `content_id` du contenu courant (HTTP 409) ;
- un fichier ni marqué ni périmé (HTTP 409) ;
- un rechiffrement sans `vxfk` neuf (HTTP 400). La clé neuve suit les règles d'une version d'un fichier périmé : sous la dernière clé de collection, à sa `keyGeneration` (HTTP 409 sinon, avec la dernière génération), avec une copie pour chaque partage de fichier actif (`shareKeys`) et chaque lien actif (`linkKeys`).

Dans la même transaction, le serveur remplace le contenu sur place : la nouvelle `generation`, le nouveau texte chiffré et le nouveau `VXFM`, `content_key_generation` à la clé neuve, et le nouveau `content_id` avec `content_id_collection_id` posé à la collection courante. Il efface `pending_key_rotation` et `key_rotation_pending`, n'écrit aucune ligne dans `file_versions`, et supprime l'objet remplacé après le commit. Une restauration ou une version validée entre-temps le fait échouer (HTTP 409). Le quota ne compte que la différence de taille.

Une nouvelle génération, comme pour toute version : aucun nonce n'est réutilisé, quelle que soit la clé envoyée par le client ([§6.3](#63-compteur-de-génération-de-fichier-mutabilité)). Une clé neuve : le rechiffrement protège même quand la dernière clé est celle qui peut être connue. Le serveur apprend que les deux `content_id` de la requête appartiennent au même fichier, ce qu'il sait déjà.

**Fichiers à renvoyer :** `GET /api/v1/storage/files/reencryptable?cursor=&limit=` liste les fichiers marqués du compte hors corbeille, page par page, chacun avec son `contentId` (hex), son `contentIdCollectionId`, ses tailles, et son `VXFM` avec le `VXFK` pour le lire. La première page porte le total, `{ files, bytes }`. La liste des fichiers d'une collection porte `reencryptable`, et le détail d'un fichier `reencryptable`, `contentId` et `contentIdCollectionId`, pour le propriétaire seulement.

**Client :**

- Le client **DEVRAIT** signaler les fichiers à rechiffrer dans ses listes, et proposer un seul endroit qui les liste avec leur total, où l'utilisateur dépose des fichiers ou un dossier. Pour chaque fichier déposé dont la longueur chiffrée ([§6.5.5](#655-intégration-tus)) est l'`uploadLength` d'un fichier de la liste, il calcule `content_id` sous la `contentIdKey` du `contentIdCollectionId` de chacun de ces candidats, et rechiffre le fichier qui correspond. Un fichier déposé qui ne correspond à rien est laissé de côté.
- Quand l'utilisateur renvoie le contenu courant d'un fichier marqué, le client **DEVRAIT** le rechiffrer plutôt que créer une nouvelle version. Pour un fichier non marqué, il **DEVRAIT** sauter l'envoi. La recherche d'envoi ([§6.5.6](#656-flux-de-recherche-denvoi)) trouve le contenu d'un rechiffrement déjà validé : le client rechiffre quand même.
- Après une révocation, le client **DEVRAIT** indiquer au propriétaire combien de fichiers sont à renvoyer.
- Un fichier dans une collection en attente de rotation est refusé (HTTP 409) : la collection tourne d'abord.

**Limites :**

- Les versions de l'historique ne sont pas rechiffrées : elles gardent leurs clés jusqu'à ce que la rétention les fasse expirer ([§19.5](#195-versions-de-fichiers)).
- Un destinataire révoqué garde ce qu'il a téléchargé : une limitation inhérente au E2EE.
- Seul celui qui a envoyé un fichier peut le rechiffrer : son `content_id` dépend de son `masterKey`. Si des éditeurs envoient un jour des fichiers, ils rechiffrent les leurs, et le propriétaire peut toujours les protéger par une nouvelle version.
- Les anciennes lignes du propriétaire dans `file_keys` et `collection_keys` restent : les versions de l'historique et les partages lisent encore avec elles.

### 11.2 Horodatage du partage

Le champ `ts` dans la charge utile de partage signée est un epoch Unix en secondes (UTC), défini par l'expéditeur au moment de la signature.

`ts` est un champ signé **informatif**. Le client du destinataire l'affiche comme la date de création de l'invitation par l'expéditeur. Aucun contrôle obligatoire ne le compare à une autre horloge.

**Pourquoi il n'y a pas de contrôle obligatoire :**

- Comparer `ts` au `created_at` du serveur ne protège pas contre le serveur : `created_at` vient du serveur lui-même, donc un serveur malveillant qui rejoue une ancienne charge utile signée peut aussi choisir le `created_at` qu'il renvoie.
- Le rejeu d'une charge utile signée est déjà borné par la signature : elle couvre `sid`, `snd` et `rcp`, donc une invitation rejouée ne peut atteindre que le destinataire pour lequel elle a été signée, pour la ressource et la permission choisies par l'expéditeur.
- Un contrôle contre l'heure du serveur à l'envoi ne ferait que rejeter les expéditeurs dont l'horloge est fausse, sans ajouter de protection.

Le serveur enregistre `created_at` indépendamment. Les deux valeurs sont disponibles pour le destinataire.

### 11.3 Rotation de la paire de clés de partage

Un utilisateur authentifié **PEUT** effectuer une rotation de ses paires de clés de partage à **tout** moment, par exemple s'il suspecte que sa clé de signature a été **observée**. Une rotation garde tous les partages : rien n'est révoqué et aucune copie de partage ne change. La route de rotation exige une réauthentification récente de la session ([§9.9](#99-réauthentification)).

Un partage ne dépend des paires de clés que tant que son destinataire n'a pas sa copie de `shareWrapKey` (`recipient_vxsw`, [§5.15](#515-vxsw---copie-de-la-clé-dencapsulation-de-partage)) : avant, le destinataire ouvre l'invitation avec sa clé X-Wing et la vérifie avec la clé ML-DSA-65 de l'expéditeur ([§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65)). Une fois la copie là, le partage se lit par elle, sous la `masterKey` de chaque côté, qui ne tourne jamais. Une rotation ne traite que les partages actifs de l'utilisateur sans copie destinataire, dans les deux sens.

1. Le client lit `GET /api/v1/account/sharing-keys/rotation-plan` : `outgoing`, les partages actifs envoyés par l'utilisateur sans copie destinataire, chacun avec son `shareId`, son `recipientId`, sa `signature` et son `signedPayload`, et `incoming`, les partages actifs reçus par l'utilisateur sans copie, chacun avec ce dont le flux de réception a besoin (`senderId`, `ctXwing`, `vxsh`, `hkdfSalt`, `signature`, `signedPayload`).
2. Le client génère une nouvelle paire de clés **X-Wing** et une nouvelle paire de clés **ML-DSA-65**, et encapsule les nouvelles clés privées sous `masterKey` -> nouveau blob `VXSK`.
3. Pour chaque partage sortant, le client **DOIT** vérifier l'ancienne `signature` sur `signedPayload` avec son ancienne clé de vérification, et que la charge utile désigne ce partage (`sid`) et l'utilisateur comme expéditeur (`snd`). Puis il signe la même charge utile avec la nouvelle clé de signature, contexte `"vexahub:v1:share"`. Il ne signe jamais une charge utile qu'il n'avait pas déjà signée : le plan vient du serveur. Un partage sortant qui échoue n'est pas signé : le client le révoque ([§11.1](#111-révocation-de-partage)), ce qui le retire du plan, puis relit le plan.
4. Pour chaque partage entrant, le client **DOIT** dérouler le flux de réception avec ses anciennes clés, étapes 2 à 5 : la signature vérifiée avec la clé de l'expéditeur récupérée de façon indépendante, puis la désencapsulation et le `VXSH`. Puis il encapsule `shareWrapKey` sous sa `masterKey` -> copie destinataire (`VXSW`). Une invitation qui échoue n'a pas de copie : le client la refuse d'abord (`POST /api/v1/shares/{id}/deny`), ce qui la retire du plan, puis relit le plan.
5. Le client envoie `POST /api/v1/account/sharing-keys/rotate` avec `{ vxsk, sharingPublicXwing, sharingPublicSignature, signatures: [{ shareId, signature }], recipientCopies: [{ shareId, vxsw }] }`. Dans une seule transaction, sous le verrou de la ligne de l'utilisateur, le serveur :
   - remplace `vxsk`, `sharing_public_xwing` et `sharing_public_signature` ;
   - **DOIT** refuser `signatures` s'il ne couvre pas chaque partage sortant du plan exactement une fois, et `recipientCopies` s'il ne couvre pas chaque partage entrant du plan exactement une fois (HTTP 409, avec les partages attendus) : le client relit le plan ;
   - **DOIT** refuser un `sharingPublicXwing` d'une autre taille que 1216 octets, un `sharingPublicSignature` d'une autre taille que 1952 octets et une signature d'une autre taille que 3309 octets (HTTP 400) ;
   - pose la nouvelle `signature` de chaque partage sortant, même `signed_payload`, même `ct_xwing` et même `shareWrapKey` : ses copies de partage restent valables ;
   - pose la `recipient_vxsw` de chaque partage entrant. Une invitation en attente reste en attente : la copie ne vaut pas acceptation.

   Un partage accepté ou révoqué entre-temps est laissé tel quel.
6. Le serveur notifie les contacts de l'utilisateur que ses clés ont changé.

**Invitations pendant une rotation :** une invitation est encapsulée pour la clé X-Wing du destinataire et signée avec la clé ML-DSA-65 de l'expéditeur, lues avant son envoi. `POST /api/v1/shares` porte `recipientKeyHash` et `senderKeyHash`, le SHA-256 de ces deux clés publiques (base64url). Le serveur les compare aux clés actuelles sous un verrou partagé des deux lignes d'utilisateur, celui que prend une rotation, et **DOIT** refuser une différence (HTTP 409, en nommant la clé `recipient` ou `sender`) : le client relit les clés, puis encapsule ou signe de nouveau. Aucune invitation ne part donc vers une clé qu'une rotation a remplacée, et une invitation envoyée entre le plan et la rotation fait échouer la rotation à la place.

**Acceptation après une rotation :** une invitation qui a reçu sa copie destinataire d'une rotation s'accepte sans `vxsw`. Le client lit `shareWrapKey` dans sa copie au lieu de désencapsuler, et ouvre le `VXSH` (flux de réception, étape 5). Sa signature a été vérifiée quand la copie a été faite (étape 4 ci-dessus), donc elle n'est pas vérifiée de nouveau : la copie, sous la `masterKey` et liée au partage et au destinataire par son AAD, en fait foi. Les rotations ultérieures de l'expéditeur la laissent donc de côté. Un `vxsw` envoyé quand même laisse la copie en place.

> **Journal d'audit :** les entrées du journal d'audit scellé sont chiffrées pour la clé publique X-Wing ([Addenda §20.9](/fr/CRYPTO_ADDENDUM.md#209-entrées-scellées)). Après une rotation, les entrées écrites avant elle deviennent indéchiffrables. Avant de lancer une rotation, le client **DOIT** déchiffrer les entrées existantes et proposer un export à l'utilisateur.
>
> Un changement de mot de passe ne **déclenche PAS** automatiquement une rotation de la paire de clés de partage.
>
> La rotation est une action utilisateur explicite disponible depuis les paramètres de sécurité.

### 11.4 Déplacement de fichier entre collections

Déplacer un fichier entre collections nécessite de réencapsuler la `fileKey` sous la hiérarchie de clés de la collection de destination. Une simple mise à jour de `collection_id` sur la ligne du fichier **n'est pas suffisante**.

Le blob `VXFK` reste encapsulé sous la `collectionKey` source et serait inaccessible aux destinataires de la collection de destination, tout en restant accessible aux destinataires révoqués de la collection source.

**Flux de déplacement :**

1. Le client récupère le blob `VXFK` source, désencapsule `fileKey` en utilisant `fileKeyWrapKey` dérivée de la `collectionKey` source.
2. Le client dérive `fileKeyWrapKey` depuis la `collectionKey` de destination :

   ```rust
   fileKeyWrapKey = HKDF-SHA-512(
       ikm  = destinationCollectionKey,
       salt = 32 octets zéro,
       info = "vexahub:v1:fileKeyWrap:" || file_uuid,
       L    = 32
   )
   ```

3. Le client encapsule la même `fileKey` sous le nouveau `fileKeyWrapKey` -> nouveau blob `VXFK`, sous la `shareFileKeyWrapKey` de chaque partage de fichier actif du fichier -> `shareKeys`, et sous la `publicLinkWrapKey` de chaque lien public actif du fichier -> `linkKeys` ([§11.1](#111-révocation-de-partage), plan de rotation du fichier).
4. Client -> Serveur : `POST /api/v1/storage/files/{file_id}/move` :

   ```json
   {
     "targetCollectionId": "...",
     "vxfk": "<nouveau blob VXFK>",
     "collectionKeyGeneration": 0,
     "keyGeneration": 1,
     "shareKeys": [{ "shareId": "...", "vxfk": "<copie de partage>" }],
     "linkKeys": [{ "linkId": "...", "vxpl": "<copie de lien>" }]
   }
   ```

   `vxfk` est encapsulé sous la **dernière** `collectionKey` de destination, et `collectionKeyGeneration` est sa génération. `keyGeneration` est la génération du nouveau `VXFK` et de ses copies : la dernière `key_generation` du fichier plus un. `shareKeys` est vide pour un fichier sans partage de fichier, `linkKeys` pour un fichier sans lien public.

5. Le serveur procède atomiquement, sous les verrous des collections source et destination, pris dans l'ordre trié, puis celui du fichier :
   - Relit le fichier et refuse le déplacement s'il a quitté la collection source entre-temps (HTTP 409) : le client le relit.
   - Vérifie `collectionKeyGeneration` contre la dernière génération de la clé de destination (HTTP 409 sinon, avec la dernière génération).
   - Vérifie `keyGeneration` contre la dernière génération de la clé du fichier plus un (HTTP 409 sinon, avec la dernière génération, [§5.8](#58-vxck---clé-de-collection-encapsulée)).
   - Refuse une destination en attente de rotation de clé (HTTP 409, [§11.1](#111-révocation-de-partage)).
   - Met à jour `files.collection_id` vers `targetCollectionId`.
   - Ajoute une ligne `file_keys` avec le nouveau blob `VXFK` à la `key_generation` suivante, avec la dernière `collection_key_generation`, et y pose `content_key_generation`.
   - Ajoute les lignes `share_file_keys` de `shareKeys` et les lignes `public_link_keys` de `linkKeys` à la même génération. Il **DOIT** refuser `shareKeys` s'il ne couvre pas chaque partage actif du fichier exactement une fois (HTTP 409, avec les partages attendus), et `linkKeys` s'il ne couvre pas chaque lien actif du fichier exactement une fois (HTTP 409, avec les liens attendus).
   - Définit `files.updated_at = now()`.

**Le serveur DOIT vérifier avant de valider :**

- L'utilisateur authentifié possède les deux collections, source et destination.
- La collection de destination existe et n'est pas la même que la collection source.
- Le nouveau blob `VXFK` est bien formé (octets magiques, version de format et identifiant d'algorithme corrects).

**Implications pour le partage :**

Les partages de fichier et les liens publics du fichier le suivent : le déplacement donne à chacun une copie de la même `fileKey` à la nouvelle génération. La marque `key_rotation_pending` du fichier reste : la clé est la même.

Déplacer un fichier ne le repartage pas automatiquement avec les destinataires de la collection de destination. Le fichier existe dans la collection de destination mais seul le propriétaire peut le déchiffrer jusqu'à un partage explicite. C'est le comportement correct. Hériter automatiquement des partages de la collection de destination serait une surprise pour le propriétaire comme pour les destinataires existants.

Si le fichier était précédemment partagé avec des destinataires de la collection source, ces partages restent dans la table `shares` mais la `fileKey` qu'ils ont pu garder reste valide.

La `fileKey` elle-même n'a pas changé, seulement son encapsulation. Les destinataires ayant déjà accepté le partage conservent l'accès au contenu qu'ils ont déjà. C'est cohérent avec la limitation E2EE reconnue au [§11.1](#111-révocation-de-partage).

Si le propriétaire souhaite révoquer l'accès des destinataires de la collection source après un déplacement, il doit explicitement effectuer une rotation de la `fileKey` conformément au [§11.1](#111-révocation-de-partage).

**Garanties :**

| Propriété                                                                                               | Statut                                                                                 |
| ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| Les destinataires de la collection de destination peuvent accéder au fichier après le déplacement       | ❌ Pas automatique (partage **explicite** requis)                                      |
| Les destinataires de la collection source perdent l'accès API après le déplacement                      | ✅ Le serveur applique le périmètre `collection_id` sur toutes les requêtes de fichier |
| Les destinataires de la collection source ayant déjà accepté le partage conservent la clé               | ⚠️ Limitation inhérente à l'E2EE, cohérent avec [§11.1](#111-révocation-de-partage)    |
| `VXFK` est correctement encapsulé sous la `collectionKey` de destination                                | ✅ Le client réencapsule avant la validation du déplacement                            |
| Le déplacement est atomique. Aucune fenêtre où le fichier est accessible sous la mauvaise encapsulation | ✅ Le serveur valide `collection_id` et le nouveau `VXFK` en une seule transaction     |

**Schéma :** Aucun changement de schéma requis. La table `file_keys` existante avec `key_generation` gère naturellement le nouveau blob `VXFK`.

#### 11.4.1 Sémantique de `content_id` lors des déplacements

Lorsqu'un fichier est déplacé entre collections, son `content_id` stocké **n'est pas** recalculé. Le `content_id` a été dérivé en utilisant le `contentIdKey` de la collection source et reste lié à cette dérivation. Le serveur **DOIT** conserver la valeur `content_id` existante sur la ligne du fichier lors d'un déplacement ; le client **NE DOIT PAS** tenter de la recalculer.

#### Conséquences

- **La reprise d'un téléversement en cours ciblant le fichier déplacé** fonctionne normalement. Le téléversement a été créé avec le `content_id` de la collection source et l'utilise comme clé de recherche tout au long de la durée de vie du téléversement, quel que soit le collection dans laquelle se trouve actuellement le fichier.
- **La détection future de doublons dans la collection de destination ne correspond pas à ce fichier.** Si l'utilisateur téléverse le même contenu en clair dans la collection de destination ultérieurement, le point d'accès de recherche ([§6.5.6](#656-flux-de-recherche-denvoi)) ne trouve aucune correspondance (`upload: null`) et le client le traite comme un nouveau fichier. L'utilisateur se retrouve avec deux copies. Dégradation de fonctionnalité, pas un problème de sécurité.
- **La reprise d'un futur re-téléversement du contenu en clair du fichier déplacé dans la collection de destination** ne correspond pas non plus, pour la même raison.
- **Le rechiffrement reconnaît toujours le fichier :** `content_id_collection_id` désigne la collection source, donc le client calcule le `content_id` à comparer avec la `contentIdKey` source. Le rechiffrement enregistre ensuite le `content_id` de la collection de destination, et la détection de doublons fonctionne de nouveau pour ce fichier ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)).

#### Pourquoi ne pas recalculer

Recalculer `content_id` lors d'un déplacement nécessite que le client lise l'intégralité du contenu en clair via `BLAKE3_keyed` sous le `contentIdKey` de la collection de destination. Pour un fichier de **5 Go**, cela implique de télécharger l'intégralité du texte chiffré, de le déchiffrer, de le rehasher, puis de téléverser le nouveau `content_id`, et cela uniquement pour mettre à jour une colonne de base de données qui contrôle la déduplication. Le coût **n'est pas** justifié.

#### Exigence d'interface

Les clients **DEVRAIENT** avertir l'utilisateur au moment du déplacement si le fichier est volumineux (seuil recommandé : **100 Mio**) :

> Déplacer des fichiers volumineux entre dossiers peut empêcher la détection de doublons pour ce fichier à l'avenir. Si vous téléversez à nouveau le même fichier dans le nouveau dossier, il sera traité comme une copie séparée.

Informatif uniquement. Aucune action technique requise.

### 11.5 Modification concurrente depuis deux appareils

Le [§6.5.8](#658-transitions-de-génération-pendant-les-envois-en-cours) couvre le cas où un utilisateur modifie un fichier pendant qu'un téléversement est en cours sur le **même appareil**. Cette section couvre la modification **concurrente** depuis **deux appareils distincts**.

L'application de la `generation` monotone par le serveur ([§6.3](#63-compteur-de-génération-de-fichier-mutabilité)) **empêche** déjà la réutilisation de nonce : si **deux** appareils partent tous deux de `generation = N` et **tentent tous deux** de téléverser `generation = N+1`, celui qui arrive en second est **rejeté** avec `HTTP 409 Conflict`. Aucune **corruption** de texte chiffré ni **réutilisation** de nonce n'est possible. La seule question est ce que fait l'appareil rejeté ensuite.

#### 11.5.1 Détection

Lorsqu'un **client** reçoit `HTTP 409` lors d'un téléversement de génération, il **DOIT** traiter cela comme un signal de modification concurrente et entrer dans le flux de résolution de conflit ci-dessous.

Le client **NE DOIT PAS** réessayer silencieusement avec une génération incrémentée. Car le faire **écraserait** les modifications de l'appareil gagnant à l'insu de l'utilisateur.

#### 11.5.2 Flux de résolution

Le client ne peut pas déterminer cryptographiquement si sa version locale est plus récente que la version validée par le serveur (les deux sont des générations valides du point de vue du serveur).

**Tous les clients DOIVENT** présenter le conflit à l'utilisateur et **NE DOIVENT PAS** réessayer en silence avec une génération plus haute.

**Tous les clients DOIVENT** envoyer la génération sur laquelle se base leur modification (`expected_generation` / `expectedGeneration`, voir [§6.5.6.1](#6561-commit)) à chaque mise à jour d'un fichier existant. Un contrôle local avant l'envoi n'est qu'un raccourci : un autre appareil peut valider entre ce contrôle et le commit, et seul le serveur peut trancher dans la transaction d'écriture. Le client web affiche une erreur de conflit et laisse l'utilisateur renvoyer le fichier.

**Les clients de synchronisation DEVRAIENT** proposer le dialogue à trois choix ci-dessous.

**Procédure de résolution de conflit (clients de synchronisation) :**

1. Le client reçoit HTTP 409 lors du téléversement de `generation = N+1`.
2. Le client récupère les métadonnées actuelles du fichier depuis le serveur : `GET /api/v1/storage/files/{file_id}` -> `{ generation: N+1, ... }` (la génération validée par l'appareil gagnant).
3. Le client récupère et déchiffre le `VXFM` gagnant pour obtenir le nom de fichier validé.
4. Le client présente à l'utilisateur une boîte de dialogue de conflit :

   ```sh
   Ce fichier a été modifié sur un autre appareil.

   Version du serveur : "rapport.pdf"  - enregistré à l'instant
   Votre version :      "rapport.pdf"  - modifications locales non enregistrées

   [ Conserver la version du serveur ]   [ Conserver ma version ]   [ Conserver les deux ]
   ```

5. L'utilisateur choisit l'un des trois résultats :

   **Conserver la version du serveur :**
   1. Le client abandonne les modifications locales.
   2. Le client envoie `DELETE {tus_url}` pour annuler le téléversement en cours.
   3. Aucune opération cryptographique requise.

   **Conserver ma version (écraser) :**
   1. Le client envoie `DELETE {tus_url}` pour annuler le téléversement échoué.
   2. Le client récupère la `generation` actuelle du fichier depuis le serveur, valeur `M`.
   3. Le client rechiffre le contenu local sous l'espace de nonces de génération `M+1`.
   4. Le client crée un nouveau téléversement tus via `POST /api/v1/cloud` avec les champs de métadonnées `generation = M+1` ET `expected_current_generation = M`. Le serveur **DOIT** persister `expected_current_generation = M` sur la ligne `tus_uploads` résultante.
   5. Le client téléverse le texte chiffré via des requêtes `PATCH` comme d'habitude. La valeur `expected_current_generation` **n'est PAS** revérifiée à chaque PATCH (ce qui serait sujet aux courses et inutile) ; elle est vérifiée exactement une fois, à la validation.
   6. Le client désencapsule `latestVxfk`, la `fileKey` à la dernière
      `key_generation` (ou utilise celle en cache si encore en mémoire), et
      chiffre sous elle le contenu et un nouveau blob `VXFM` avec la génération
      `M+1`. Aucun `VXFK` n'est envoyé et aucune ligne `file_keys` n'est créée.
      Il s'agit d'une mise à jour de contenu, pas d'une rotation de clé.
   7. Au commit (`POST /api/v1/uploads/{tus_id}/commit` avec `{ vxfm }`, voir [§6.5.6.1](#6561-commit)), le serveur vérifie : si `files.generation != tus_uploads.expected_current_generation`, le serveur retourne HTTP 409 avec la génération actuelle réelle dans le corps de la réponse et abandonne le téléversement. Le client **DOIT** réentrer dans la résolution de conflit depuis l'étape 1, ET l'utilisateur **DOIT** être reinvité car sa décision précédente était basée sur un état périmé.
   8. Après validation réussie, le serveur valide atomiquement : incrémente `files.generation` à `M+1`, remplace le texte chiffré et `files.vxfm`, pose `content_key_generation` à la dernière `key_generation`, retourne 204.

   **Conserver les deux (copie en conflit) :**
   1. Le client envoie `DELETE {tus_url}` pour annuler le téléversement échoué.
   2. Le client crée un **nouveau fichier** à partir de la version locale via le flux normal d'upload :

      - Le client génère une nouvelle `fileKey` via CSPRNG.
      - Le client enveloppe la nouvelle `fileKey` -> nouveau blob `VXFK` sous la `collectionKey` de destination.
      - Le client construit `VXFM` pour la copie en conflit avec un nom de fichier modifié :

        ```sh
        "{nom_original} (copie en conflit - {label_appareil} - {date})"
        ```

        Le nom de fichier est chiffré dans `VXFM` et le serveur ne le voit jamais.

      - Le client crée un nouveau téléversement tus via `POST /api/v1/cloud` avec `generation = 0` et un **nouveau** `file_id` dans les métadonnées, un UUID v7 que génère le client et sous lequel il chiffre le contenu ([§6.5.5](#655-intégration-tus)) : un nouveau fichier, pas une mise à jour.
      - Le client téléverse le texte chiffré via des requêtes `PATCH`.
      - Le client finalise via `POST /api/v1/uploads/{tus_id}/commit` avec les nouveaux `{ vxfk, collectionKeyGeneration, vxfm }` ([§6.5.6.1](#6561-commit)). Le serveur crée une nouvelle ligne `files` et une nouvelle ligne `file_keys` de manière atomique.

   3. L'utilisateur dispose désormais de deux fichiers : la version validée par le serveur et sa version locale comme nouveau fichier. Les deux sont entièrement accessibles et indépendamment modifiables à l'avenir.

#### 11.5.3 Propriétés cryptographiques de la copie en conflit

Une copie en conflit est un nouveau fichier à part entière. Elle possède :

- Son propre `file_id` (nouvel UUID).
- Sa propre `fileKey` (CSPRNG, indépendante de la clé du fichier original).
- Son propre blob `VXFK` encapsulé sous la `collectionKey` de la collection.
- `generation = 0`.
- Son propre `content_id` calculé avec le `contentIdKey` à portée de collection.

Aucun matériel de clés n'est partagé entre le fichier original et la copie en conflit. Ils sont cryptographiquement indépendants dès leur création.

#### 11.5.4 Application côté serveur

Le serveur **DOIT** :

- Retourner `HTTP 409 Conflict` lorsqu'un client téléverse une génération <= `files.max_generation`, ou lorsque l'`expected_generation` envoyé ne correspond plus à `files.generation`, avec les générations actuelles, `generation` et `maxGeneration` : le client réessaie au-dessus de `maxGeneration`, à partir du contenu de `generation`. La création tus répond avec `maxGeneration` seulement, tout ce qu'il lui faut avant l'envoi.
- **Ne jamais** accepter silencieusement une génération **hors ordre**. L'invariant monotone du [§6.3](#63-compteur-de-génération-de-fichier-mutabilité) est absolu.
- Permettre au client de créer un nouveau fichier dans la même collection sans indicateur de conflit particulier. Une copie en conflit n'est qu'un nouveau fichier du point de vue du serveur.

#### 11.5.5 Garanties

| Propriété                                                            | Statut                                                                 |
| -------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Réutilisation de nonce impossible lors de modifications concurrentes | ✅ L'application de la génération monotone rejette la seconde écriture |
| L'appareil perdant est notifié du conflit                            | ✅ HTTP 409 avec la génération actuelle retournée                      |
| Les données utilisateur ne sont jamais silencieusement écrasées      | ✅ Boîte de dialogue de conflit requise avant tout choix destructif    |
| La copie en conflit est cryptographiquement indépendante             | ✅ Nouveau `file_id`, nouvelle `fileKey`, nouveau `VXFK`               |
| Le serveur apprend le nom de fichier en conflit                      | ❌ Jamais (le nom de fichier est à l'intérieur du `VXFM` chiffré)      |
| Dernière écriture gagnante automatique                               | ❌ Explicitement interdit (toujours présenté à l'utilisateur)          |

### 11.6 Permissions de partage

Le **CBOR** interne de `VXSH` inclut un champ `"p"` encodant les permissions de partage sous forme de masque de bits. Le champ est couvert par la signature **ML-DSA-65** et sert de liaison inviolable sur l'intention de l'expéditeur.

| Bit  | Masque | Capacité                                                   | Version du protocole |
| ---- | ------ | ---------------------------------------------------------- | -------------------- |
| 0    | `0x01` | `view` (déchiffrer et lire le contenu partagé)             | 1                    |
| 1    | `0x02` | `edit` (téléverser et modifier le contenu du fichier)      | 1                    |
| 2    | `0x04` | `reshare` (inviter d'autres utilisateurs sur la ressource) | Pas encore actif     |
| 3-31 | -      | **Réservé**                                                | 1                    |

À la **version 1 du protocole**, un partage porte `view` (`0x01`), et `edit` (`0x02`) en plus : un éditeur crée des sous-collections et les fait tourner ([Addenda §21](/fr/CRYPTO_ADDENDUM.md#21-création-de-sous-collection-par-un-éditeur)). `reshare` (`0x04`) est défini mais **pas encore actif**. Les bits `3-31` sont réservés. Le serveur **DOIT** refuser un partage sans `view` ou avec `reshare` (HTTP 400). Les parseurs **DOIVENT** rejeter les partages où `"p"` est absent, zéro, ou a un bit au-delà du bit 2 défini.

Le destinataire **DOIT** vérifier que la valeur `"p"` déchiffrée correspond à la colonne `permission` visible par le serveur. Une discordance indique une falsification par le serveur et le partage **DOIT** être rejeté.

Les permissions sont appliquées **uniquement au niveau de la couche serveur**. Détenir une `collectionKey` ou une `fileKey` **n'accorde pas** de capacités au-delà de ce que le serveur autorise. Le serveur rejette les requêtes `PATCH` des destinataires en lecture seule (`view`) indépendamment de leur matériel de clés.

La liaison cryptographique de `"p"` dans `VXSH` sert de preuve d'inviolabilité sur l'intention de l'expéditeur, pas de porte de capacité cryptographique.

Les futurs bits de permission sont définis en incrémentant la version du protocole. Les bits inconnus dans un partage reçu **DOIVENT** être traités comme une erreur, jamais silencieusement ignorés.

**Schéma :** `permission` et la contrainte nommée `shares_permission_check` font partie de la table `shares` en [§11](#11-partage-kem-hybride-x-wing--signatures-ml-dsa-65). La contrainte nommée permet une future migration via `DROP CONSTRAINT shares_permission_check` et l'ajout d'un remplacement sans toucher à la définition de la colonne.

## 12. Récupération de compte

### 12.1 Phrase de récupération (non destructive)

À l'inscription, le client génère une phrase BIP39 de 24 mots (256 bits d'entropie) et dérive une `recoveryKey` pour encapsuler une copie de `masterKey`.

```rs
// Dérivation de graine BIP-39 standard. Les implémentations DOIVENT utiliser
// la dérivation standard ; ne pas réimplémenter.
seed = PBKDF2-HMAC-SHA512(
    password   = utf8(NFKD(phrase)),
    salt       = utf8("mnemonic"),       // phrase secrète BIP-39 vide
    iterations = 2048,
    L          = 64
)

recoveryKey  = HKDF-SHA-512(
    ikm  = seed,
    salt = 32 octets zéro,
    info = "vexahub:v1:recoveryKey:" || user_uuid,
    L    = 32
)
```

Notes :

- La phrase mnémotechnique **DOIT** être **normalisée NFKD** avant d'être passée à **PBKDF2** en tant qu'**octets UTF-8**. Il s'agit du standard **BIP-39**, pas d'une spécificité VexaHub.
- Le sel est la chaîne **ASCII** littérale `"mnemonic"` (sans suffixe de phrase secrète, puisque la **phrase secrète BIP-39** est vide).
- Le nombre d'itérations est 2048 (standard **BIP-39**, non ajustable).
- La sortie est de **64 octets** ; **HKDF** dérive ensuite la `recoveryKey` de **32 octets**.

Les implémentations **DOIVENT** utiliser une bibliothèque **BIP-39** standard et vérifier qu'elle produit une sortie de graine identique octet par octet pour les vecteurs de test au [§14](#14-vecteurs-de-test).

**HKDF** (et non **Argon2id**) est utilisé ici car la phrase **BIP39** fournit déjà **256 bits** d'entropie. Une fonction à mémoire intensive ajouterait de la latence sans améliorer sensiblement la marge de sécurité contre tout attaquant réaliste.

La phrase est montrée une fois, **jamais persistée** côté client, **jamais transmise** au serveur. L'utilisateur **doit** confirmer des positions de mots spécifiques avant la fin de l'inscription.

Flux de récupération (mot de passe oublié, phrase disponible) :

1. L'utilisateur saisit son email. Client -> Serveur : `POST /api/v1/auth/recovery/start { email }`. La réponse est identique que le compte existe ou non. S'il existe, le serveur envoie un code à usage unique à cet email. Une adresse reçoit au plus 3 codes par heure, avec la même réponse au-delà.
2. L'utilisateur saisit le code. Client -> Serveur : `POST /api/v1/auth/recovery/verify { email, code }` -> `{ recoveryToken, userId, vxrm, requires2FA }`. `recoveryToken` est valable 15 minutes. Un code faux et un email inconnu renvoient la même erreur.

   > **Le code :** valable 15 minutes, pour un seul usage, et seulement pour le flux pour lequel il a été envoyé : un code de récupération n'ouvre jamais une réinitialisation destructive ([§12.2](#122-réinitialisation-destructive)), et inversement. Il accepte 5 essais, puis il disparaît. Le serveur n'en garde qu'une empreinte à clé.
   >
   > **Second facteur :** `requires2FA` vaut vrai quand le compte a la 2FA. Le client envoie alors `POST /api/v1/auth/recovery/2fa { recoveryToken, code }` avec un code TOTP ou un code de secours avant l'étape 4. Une récupération ne contourne jamais le second facteur : les étapes 4 et 6 sont refusées sans lui.
3. L'utilisateur saisit sa phrase de récupération. Le client redérive `recoveryKey` et désencapsule `masterKey` depuis `VXRM` avec `userId` en AAD.

   > **En cas d'échec d'authentification AEAD :** le client **DOIT** afficher un message générique unique tel que « Phrase de récupération incorrecte ».

4. L'utilisateur choisit un nouveau mot de passe. Le client démarre une nouvelle inscription **OPAQUE** : `POST /api/v1/auth/recovery/opaque { recoveryToken, registrationRequest }` -> `{ registrationResponse }`.
5. Le client termine l'inscription et réencapsule la même `masterKey` avec le nouveau `masterKeyWrapper` -> nouveau `VXWM`.
6. Client -> Serveur : `POST /api/v1/auth/recovery/finish { recoveryToken, registrationRecord, vxwm }`.
7. Le serveur remplace uniquement `registration_record` et `vxwm` atomiquement, puis révoque toutes les sessions et sessions persistantes. `VXRM` et `VXSK` ne changent pas. Une réinitialisation destructive en attente pour le compte est annulée ([§12.2](#122-réinitialisation-destructive)).
8. Tous les fichiers, collections et partages existants restent valides.

> La phrase secrète BIP39 est intentionnellement laissée vide (`""`). Dans les portefeuilles de cryptomonnaies, la phrase secrète sert de « 25ème mot » pour créer des portefeuilles cachés.
>
> **VexaHub** n'a pas cette exigence. La phrase de 24 mots fournit déjà 256 bits d'entropie, et ajouter une phrase secrète créerait un second secret que l'utilisateur devrait mémoriser en plus de la phrase elle-même, ce qui annulerait l'intérêt d'un mécanisme de récupération.
>
> Une phrase secrète oubliée rendrait la récupération impossible même avec les 24 mots corrects.

### 12.2 Réinitialisation destructive

> Disponible lorsque le **mot de passe et la phrase sont tous deux perdus**. Confirmée par un code envoyé par email, affiche un **avertissement** de perte de données non ambigu, puis de manière atomique, en une transaction :
>
> 1. Supprime **tous** les fichiers, versions de fichier, collections, clés de collection, clés de fichier, partages, liens publics et envois de l'utilisateur. Leurs objets de stockage sont supprimés une fois la transaction validée.
> 2. Incrémente `reset_generation` sur la ligne utilisateur. Cette valeur est retournée aux clients à la connexion et **DOIT** être vérifiée contre la valeur mise en cache localement par les clients avec un état local persistant (bureau, mobile, web avec « Se souvenir de moi »). Une discordance indique qu'une réinitialisation **destructive** a eu lieu sur un autre appareil et le client **DOIT** effacer tous les caches locaux et le matériel de clés. Les clients web sans sessions persistantes ne sont pas affectés. Ils repartent **de zéro** à chaque connexion.
>
> 3. Génère une nouvelle `masterKey`, de nouvelles paires de clés de partage, de nouveaux `VXWM`, `VXSK`, `VXRM` sous une nouvelle inscription **OPAQUE**.
> 4. Crée une nouvelle collection racine, comme à l'inscription ([§8.1](#81-inscription)) : son `VXCK` sous la nouvelle `masterKey` à la `key_generation` 0, et son `VXCM`.
>
> L'utilisateur repart de zéro avec un compte **vide**. Si une étape échoue, rien ne change.

**Quand elle s'exécute.** Avec le second facteur d'un compte qui a la 2FA, donné sur le jeton de récupération, la réinitialisation s'exécute tout de suite. Sans lui (pas de 2FA, ou 2FA non donnée), elle attend 72 heures : la route répond `scheduledAt`, rien ne change entre-temps, et le propriétaire reçoit un email avec un lien pour l'annuler. Une fois l'échéance atteinte, le serveur l'exécute en une transaction, seulement si elle est toujours en attente. Une boîte mail seule n'efface jamais un compte sur-le-champ.

- Le lien l'annule avec `POST /api/v1/auth/recovery/destructive-reset/cancel { token }`. Le serveur ne garde qu'une empreinte du jeton.
- Un nouveau mot de passe du propriétaire, par un changement de mot de passe ou une récupération ([§12.1](#121-phrase-de-récupération-non-destructive)), l'annule.
- Une réinitialisation ultérieure du même compte la remplace.
- Un compte suspendu n'est pas réinitialisé : la demande est refusée, et une réinitialisation déjà en attente est retenue tant que la suspension dure.

Le code suit les règles de [§12.1](#121-phrase-de-récupération-non-destructive), pour ce flux seulement.

Routes, dans l'ordre :

1. `POST /api/v1/auth/recovery/destructive-reset/request { email }` : envoie le code (même réponse que le compte existe ou non).
2. `POST /api/v1/auth/recovery/destructive-reset/verify { email, code }` -> `{ recoveryToken, userId, vxrm, requires2FA }`.
3. `POST /api/v1/auth/recovery/2fa { recoveryToken, code }`, quand `requires2FA` vaut vrai et que le second facteur est disponible : la réinitialisation s'exécutera tout de suite.
4. `POST /api/v1/auth/recovery/destructive-reset/start { recoveryToken, registrationRequest }` -> `{ registrationResponse }`.
5. `POST /api/v1/auth/recovery/destructive-reset { recoveryToken, registrationRecord, vxwm, vxrm, vxsk, sharingPublicXwing, sharingPublicSignature, rootCollectionId, rootVxck, rootVxcm }` -> `{ scheduledAt }`, null quand la réinitialisation s'est exécutée tout de suite.
6. `POST /api/v1/auth/recovery/destructive-reset/cancel { token }`, depuis le lien de l'email.

### 12.3 Rotation de la phrase

Les utilisateurs authentifiés peuvent régénérer leur phrase de récupération depuis les paramètres avec `POST /api/v1/account/recovery-phrase/rotate`. La nouvelle phrase encapsule la `masterKey` existante ; l'ancien `vxrm` est remplacé atomiquement. La route exige une réauthentification récente de la session ([§9.9](#99-réauthentification)).

### 12.4 Mesures de protection

- L'étape de confirmation de la phrase à l'inscription est obligatoire. Aucune option pour passer cette étape.
- La phrase est affichée une fois, jamais journalisée, jamais persistée.
- Codes de récupération : un seul usage, liés à leur flux, 5 essais, 15 minutes, au plus 3 par heure et par adresse, stockés sous forme d'empreinte à clé ([§12.1](#121-phrase-de-récupération-non-destructive)).
- Une récupération exige le second facteur d'un compte qui a la 2FA. Une réinitialisation destructive sans lui attend 72 heures et peut être annulée ([§12.2](#122-réinitialisation-destructive)).
- Le changement de mot de passe, la rotation de la phrase et la rotation des paires de clés de partage exigent une réauthentification récente de la session ([§9.9](#99-réauthentification)).

## 13. Versionnage du protocole et migration

Chaque ligne utilisateur porte `opaque_protocol_version`. Chaque blob porte un octet de version de format. Version actuelle du protocole : **1**.

Les changements incompatibles (l'un quelconque des suivants) nécessitent un incrément de version :

- Paramètres **Argon2id**
- Suite cryptographique **OPAQUE**
- Chaînes `info` **HKDF**
- Formats binaires des blobs
- Algorithme d'encapsulation

**Modèle de migration** : les nouvelles et anciennes versions du protocole coexistent dans le code. À la prochaine connexion sous l'ancienne version, le client invite l'utilisateur, effectue une nouvelle inscription **OPAQUE** sous les nouveaux paramètres, réencapsule `masterKey`, et met à jour la ligne utilisateur atomiquement. Les utilisateurs qui ne se reconnectent jamais restent sur l'ancienne version **jusqu'à l'annonce d'une fenêtre de migration forcée**.

> **Gestion des blobs entre versions :**
>
> Un client **v1** **NE DOIT PAS** rechiffrer un blob dont l'octet de `format version` indique une version supérieure à celle qu'il implémente. Dans ce cas, le client **DOIT** refuser l'opération et inviter l'utilisateur à mettre à jour avant de continuer.
>
> La règle de préservation des clés **CBOR** inconnues du [§5.4](#54-vxfm---métadonnées-de-fichier) s'applique entre versions de protocole : lorsqu'un client de version inférieure rechiffre un blob qu'il peut analyser, il **DOIT** préserver verbatim toutes les clés **CBOR** inconnues dans la sortie rechiffrée.
>
> **La rotation de clés ne fait PAS incrémenter `crypto_version`.**
>
> `crypto_version` suit quel **schéma de dérivation de clés et paramètres de version de protocole** a produit les clés du fichier. Il change **uniquement lors d'une migration de protocole** (ex. **v1** -> **v2** si les **paramètres Argon2id changent**, ou si le **format wire X-Wing change**).
>
> La rotation de clés lors du [§11.1](#111-révocation-de-partage) (**révocation de partage**) génère de nouvelles clés sous la **même** version de protocole. Le compteur `key_generation` sur `collection_keys` / `file_keys` s'incrémente ; `crypto_version` sur la ligne `files` ne change pas.
>
> Exemples :
>
> - Fichier créé sous le protocole **v1** -> `files.crypto_version = 1`, `key_generation = 0`.
> - Le propriétaire révoque un partage, effectue une rotation de clés -> `key_generation = 1`, `crypto_version` inchangé.
> - Le protocole migre de **v1** à **v2**, le propriétaire rechiffre -> `crypto_version = 2`, `key_generation` peut également s'incrémenter mais pour des raisons indépendantes.
>
> En conséquence : pour un fichier donné, la paire `(crypto_version, key_generation)`
> identifie de manière unique quel schéma de dérivation de clé et quelle génération
> d'encapsulation sont actuellement en vigueur.

Ce qui **NE PEUT PAS** être modifié sans rechiffrer les données utilisateur : la `masterKey` elle-même, les chemins de dérivation de génération de fichier, la dérivation de nonce de segment. La rotation de `serverSetup` invalide tous les comptes.

> Le champ `crypto_version` sur la table `files` suit quelle **version** du protocole a été utilisée pour chiffrer chaque fichier.
>
> Cela permet aux fichiers chiffrés sous différentes **versions** du protocole de coexister pendant une **fenêtre de migration**. L'octet de `format version` du blob décrit la disposition binaire ; `crypto_version` décrit quel schéma de dérivation de clés et quels paramètres ont été utilisés.
>
> Pour la **version 1** du protocole, ces deux notions sont effectivement identiques. Elles divergent uniquement lors d'une **migration** de la **version N** vers la **version N+1**, où les anciens fichiers conservent `crypto_version = N` jusqu'à leur rechiffrement.

## 14. Vecteurs de test

La cohérence inter-cibles est vérifiée par des vecteurs de test **JSON**. Ils sont à produire depuis l'implémentation du protocole du client web (`engine.ts`), aujourd'hui la seule implémentation complète, et publiés avec cette spécification. Tout futur client (bureau, **Android**, **iOS**, crate Rust unifié) **DOIT** les passer.

Catégories de vecteurs :

1. Dérivations **HKDF** (chaque chemin à séparation de domaine du [§4](#4-séparation-de-domaine-hkdf))
2. Allers-retours de `VXWM`, `VXRM`, `VXFC`, `VXFM`, `VXSK`, `VXPS`, `VXSH`, `VXCM`, `VXCK`, `VXCC`, `VXSI`, `VXFK`, `VXPL`, `VXMC`, `VXSW`, `VXLW` avec des clés et nonces fixes
3. Dérivation de nonce de segment sur plusieurs générations et indices
4. Inscription et connexion **OPAQUE** avec des graines de générateur aléatoire déterministes de test uniquement
5. Encapsulation/désencapsulation **ML-KEM-768** contre les tests de réponse connue **FIPS 203**
6. Vecteurs de construction **AAD** pour `VXFC` (avec `file_id`) et `VXFM` (avec `file_id`)
7. Vecteurs de construction **AAD** pour les blobs d'encapsulation de clés :

   - `VXWM`, `VXRM`, `VXSK` - `user_id` (16 octets)
   - `VXPS` - `user_id ‖ session_id` (32 octets)
   - `VXCK` copie du propriétaire - `user_id ‖ collection_id ‖ key_generation` (36 octets)
   - `VXCK` copie d'un partage - `share_id ‖ collection_id ‖ key_generation` (36 octets)
   - `VXCC` - `parent_id ‖ collection_id ‖ parent_key_generation` (36 octets)
   - `VXSI` - en-tête ‖ `user_id` ‖ indice du bloc (27 octets)
   - `VXFK` copie du propriétaire - `collection_id ‖ file_id ‖ key_generation` (36 octets)
   - `VXFK` copie d'un partage - `share_id ‖ file_id ‖ key_generation` (36 octets)
   - `VXSW` - `share_id ‖ user_id ‖ role` (33 octets)
   - `VXPL` - `link_id ‖ key_generation` (20 octets)
   - `VXLW` - `link_id ‖ user_id` (32 octets)

8. Vecteurs de dérivation de `content_id` avec `collection_uuid` lié dans l'info **HKDF**
9. Vecteurs de **vérification du nombre de segments** (champ `sc` de `VXFM` vs nombre réel de segments), y compris le cas du fichier de zéro octet (`sc = 0`, zéro segments, hash **BLAKE3** sur une entrée vide).
10. Vecteurs de signature déterministe **ML-DSA-65** : tuple fixe `(signing_seed, message, chaîne de contexte "vexahub:v1:share")` avec la sortie de signature attendue. Vérifie à la fois le déterminisme et l'utilisation correcte de la chaîne de contexte. Une discordance indique que l'implémentation utilise une **API** de signature aléatoire ou une liaison de contexte incorrecte.

> Les vecteurs de test pour `VXSH` **DOIVENT** être mis à jour pour inclure `"p": 0x01` dans le texte en clair CBOR. Les vecteurs existants sans `"p"` sont invalides à la **version 1 du protocole** et **DOIVENT** être rejetés par les parseurs conformes.
>
> Ils **DOIVENT** couvrir les deux variantes, un partage de fichier (80 octets) et un partage de collection (86 octets), tous deux sans `"k"`, ainsi que le rejet de l'un ou l'autre avec un `"k"`.

Une **discordance** de vecteur est un **bloqueur** de version.

## 15. Zéroïsation des clés

Sur le web, le matériel de clés est **explicitement** écrasé après utilisation avec `sodium.memzero`, avec repli sur `Uint8Array.fill(0)`. Dans le code Rust, le matériel de clés est encapsulé dans `Zeroizing<T>`. Les environnements d'exécution gérés par GC (JS, Kotlin, Swift) **ne peuvent pas** garantir un effacement complet ; il s'agit d'une limitation reconnue documentée dans le modèle de menace.

Points de zéroïsation **obligatoires** : après chaque flux **OPAQUE** (`password`, `exportKey`, `masterKeyWrapper`), à l'expiration de session, à la déconnexion, lors d'un changement de mot de passe.

> `collectionKeyWrapKey` et `fileKeyWrapKey` sont éphémères.
>
> Dérivés en ligne pour une seule opération d'**encapsulation** ou de **désencapsulation** et **jamais** stockés. `Zeroizing<T>` gère l'effacement **automatiquement** lorsqu'ils sortent de portée en **Rust**.
>
> Les **clés épinglées pour téléchargement** (`fileKey` et `collectionKey` parente, voir [§9.8.6](#986-interaction-avec-léviction-en-inactivité-durant-les-téléchargements)) ne sont pas zéroïsées immédiatement à la fin du téléchargement.
>
> La suppression de l'épingle les ramène à l'éviction LRU normale ; la zéroïsation se produit au moment de l'éviction conformément à la politique ci-dessus. Le délai d'inactivité de session de 30 minutes zéroïse toutes les clés mises en cache indépendamment de l'état d'épinglage.

## 16. En-têtes de sécurité web

### 16.1 Politique de sécurité du contenu

La **CSP** est définie au niveau du **serveur HTTP** pour la webapp compilée en statique, et la même politique est liée au build. La configuration se trouve dans `vite.config.ts`, pas dans `svelte.config.js` :

```r
Content-Security-Policy:
    default-src 'none';
    script-src 'self' 'wasm-unsafe-eval' 'sha256-<theme-init>';
    style-src 'self';
    style-src-attr 'unsafe-hashes' 'sha256-<svelte-runtime>' 'sha256-<splash>';
    img-src 'self' data: blob:;
    media-src 'self' blob:;
    font-src 'self';
    connect-src 'self';
    worker-src 'self';
    frame-ancestors 'none';
    frame-src 'none';
    object-src 'none';
    form-action 'self';
    base-uri 'none';
    manifest-src 'self';
    upgrade-insecure-requests;
    report-uri https://reports.vexahub.com/csp;
    report-to csp-endpoint;
```

Les marqueurs `sha256-<...>` désignent les hashs calculés au build.

`connect-src 'self'` couvre toutes les requêtes **API** incluant les flux **OPAQUE**, les métadonnées de fichiers, les points d'accès de partage, et le **protocole de téléversement tus**. L'API est servie en same-origin derrière le proxy `/api` (`/api/v1/...`) : la webapp ne se connecte à aucune autre origine.

`'unsafe-inline'` est exclu de `script-src` comme de `style-src`. Le build de production contient exactement :

- un script en ligne, l'initialisation du thème, autorisé par son hash dans `script-src` ;
- deux attributs `style` en ligne (un du runtime Svelte, un sur l'écran de démarrage), autorisés par leurs hashs via `'unsafe-hashes'` dans `style-src-attr`.

Tout autre script en ligne, élément `<style>` ou attribut `style` est interdit dans les builds de production. Un nouveau doit voir son hash ajouté à la politique, ce qui en fait un changement relu.

#### Mise en garde sur le mode développement

`vite dev` injecte des styles via des blocs `<style>` en ligne et le runtime HMR. **Les compilations de développement NE correspondent PAS à la CSP de production et NE DOIVENT PAS être utilisées pour des tests externes.** L'application de la CSP ne concerne que les compilations de staging et de production. Le pipeline CI **DOIT** vérifier que le bundle de production (`build/`) ne contient pas d'éléments `<style>` en ligne avant chaque version :

```bash
# Faire échouer la compilation si des éléments <style> en ligne apparaissent dans la sortie de production.
if grep -rEln '<style[^>]*>' build/ | grep -v '\.css$'; then
    echo "Violation CSP : <style> en ligne trouvé dans la compilation de production"
    exit 1
fi
```

#### Pourquoi `style-src-attr` est séparé de `style-src`

`style-src` sans `style-src-elem` explicite s'applique aux éléments `<style>` et à `<link rel="stylesheet">` : seules les feuilles de style de même origine sont autorisées. `style-src-attr` est défini à part pour que les deux attributs `style` hashés puissent être autorisés via `'unsafe-hashes'` sans ouvrir les éléments `<style>`. Tout autre attribut `style="..."` en ligne est bloqué.

`'wasm-unsafe-eval'` autorise la compilation **WebAssembly** uniquement, **PAS** JavaScript `eval()`.

### 16.2 Autres en-têtes

```r
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Resource-Policy: same-origin
X-Frame-Options: DENY
```

`COOP: same-origin` + `COEP: require-corp` activent l'isolation inter-origines, qui est **REQUISE** pour la mitigation des canaux auxiliaires de type Spectre. Sans isolation inter-origines, une page d'une autre origine partageant le même processus de rendu peut utiliser des minuteurs haute résolution pour lire le tas WASM du Crypto Worker, qui contient `masterKey`, `collectionKey` et `fileKey` en direct lors des opérations actives. Voir [§9.8.3](#983-relation-avec-coopcoep) pour le modèle de menace complet.

`SharedArrayBuffer` n'est utilisé nulle part dans ce code (voir [§16.7](#167-restrictions-dutilisation-de-sharedarraybuffer)). `COOP`/`COEP` sont conservés exclusivement pour l'isolation de processus. La vérification de l'état d'isolation inter-origines (`crossOriginIsolated === true`) **DOIT** être effectuée au démarrage de l'application et présentée comme une erreur si elle est fausse. Le message d'erreur **DOIT** faire référence à l'isolation de la mémoire WASM, pas à la dégradation du parallélisme Argon2id.

Si `crossOriginIsolated === false`, l'application **DOIT** se bloquer entièrement et refuser de continuer. La dégradation silencieuse n'est pas acceptable.

La directive `report-to csp-endpoint` de [§16.1](#161-politique-de-sécurité-du-contenu) demande un en-tête de réponse `Reporting-Endpoints` qui définit `csp-endpoint` :

```r
Reporting-Endpoints: csp-endpoint="https://reports.vexahub.com/csp"
```

> `Cross-Origin-Embedder-Policy: require-corp` bloque les futurs intégrations tierces. Acceptable pour l'instant. À réévaluer avant l'ajout de tout intégration externe.

### 16.3 Cookies

Tous les cookies d'authentification : `HttpOnly; Secure; SameSite=Strict; Path=/`. En production, ils portent `Domain=.vexahub.com`, ce qui les partage avec `checkout.vexahub.com`.

| Cookie             | Contenu                                                                                     | `HttpOnly` |
| ------------------ | ------------------------------------------------------------------------------------------- | ---------- |
| `APPSESSID`        | Cookie de session, `{session_id}.{jeton}`                                                   | Oui        |
| `PS-AUTH`          | Cookie de session persistante ([§9.2](#92-sessions-persistantes-se-souvenir-de-moi-opt-in)) | Oui        |
| `APPAUTHENTICATED` | Cookie témoin lu par la webapp pour savoir qu'une session existe. Ne porte aucun secret     | Non        |

### 16.4 Type de média API

```r
Content-Type: application/vnd.vexahub.v1+json
Accept:       application/vnd.vexahub.v1+json
```

Les types de médias inconnus ou incompatibles donnent HTTP 406. Permet une future migration vers `vnd.vexahub.v2+json`.

### 16.5 Scripts tiers

Aucun. Auto-hébergement de tous les assets incluant polices, icônes et analytique (Umami).

### 16.6 Rapport de violations CSP

Les violations sont envoyées par POST à `https://reports.vexahub.com/csp`, limitées en débit par IP, stockées dans Bugsink, jamais exposées à des lectures non authentifiées.

### 16.7 Restrictions d'utilisation de SharedArrayBuffer

`SharedArrayBuffer` **N'EST PAS utilisé** dans ce code. `COOP`/`COEP` sont conservés exclusivement pour l'isolation Spectre du **tas WASM du Crypto Worker** (voir [§9.8.3](#983-relation-avec-coopcoep) et [§16.2](#162-autres-en-têtes)).

`SharedArrayBuffer` **NE DOIT PAS** être introduit pour le transport de matériel de clés entre Workers ou entre un Worker et le thread principal.

Le matériel de clés traverse les frontières de threads exclusivement via `postMessage` avec transfert de propriété `Transferable`, qui fournit une sémantique de propriétaire unique strict : l'expéditeur perd l'accès au moment du transfert, et un seul thread détient le buffer à tout moment. `SharedArrayBuffer` ne fournit aucune telle garantie et est incompatible avec le modèle d'isolation du **Crypto Worker**.

### 16.8 Journaux et rapports d'erreur

Les journaux, les breadcrumbs et les rapports d'erreur, côté client comme côté serveur, **DOIVENT** ne contenir que des identifiants (UUID, codes, compteurs). Une réponse d'erreur de l'API porte son code, ses `params` et les champs d'une erreur de validation, jamais un message interne. Ils **NE DOIVENT PAS** contenir de nom de fichier ou de collection, de chemin, de clé ou de blob, de mot de passe, de token de lien ni de fragment d'URL. Un message d'erreur qui peut en contenir un **DOIT** être filtré avant d'arriver au suivi d'erreurs. Un journal qui quitte l'appareil est une donnée que le serveur ou un tiers conserve.

Côté serveur, un journal de requêtes ne garde que la méthode, le chemin et le statut. Il écarte les en-têtes, les cookies et la query string, et masque un segment de chemin qui est un token, comme le token d'un lien public.

## 17. Résumé du modèle de menace

| Capacité de l'attaquant                                                            | Réponse de VexaHub                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Capture instantanée de la base de données                                          | Aucun déchiffrement possible ; l'OPRF bloque les attaques hors-ligne sur les mots de passe                                                                                                                                                                                                                                                                                                      |
| Compromission complète du serveur, sans interception de sessions actives           | Impossible de déchiffrer les données existantes ; peut observer les futurs textes chiffrés                                                                                                                                                                                                                                                                                                      |
| Compromission du serveur + cookie de session actif volé                            | Peut déchiffrer le blob persistant de cette session si l'utilisateur a opté pour cette option (compromis documenté [§9.2](#92-sessions-persistantes-se-souvenir-de-moi-opt-in))                                                                                                                                                                                                                 |
| MITM réseau avec TLS valide                                                        | Bloqué par l'épinglage de clé publique statique                                                                                                                                                                                                                                                                                                                                                 |
| Mise à jour client malveillante                                                    | Non défendu ; builds reproductibles prévus au [§18](#18-questions-ouvertes-et-travaux-futurs)                                                                                                                                                                                                                                                                                                   |
| Compromission physique de l'appareil (déverrouillé)                                | Non défendu au-delà des protections au niveau du système d'exploitation                                                                                                                                                                                                                                                                                                                         |
| XSS dans la webapp                                                                 | CSP stricte (pas d'`unsafe-inline`), isolation du Worker, pas d'eval au-delà de WASM                                                                                                                                                                                                                                                                                                            |
| `serverSetup` compromis                                                            | Argon2id 128 Mio impose toujours un coût significatif aux attaques par dictionnaire hors-ligne                                                                                                                                                                                                                                                                                                  |
| Retour arrière de fichier / réordonnancement de segment par un serveur malveillant | Bloqué par le compteur `generation` et la liaison AAD par segment                                                                                                                                                                                                                                                                                                                               |
| CRQC (adversaire post-quantique)                                                   | Échange de clés de partage protégé par X-Wing (hybride ML-KEM-768 + X25519) ; authenticité des partages protégée par ML-DSA-65 ; clés de session de connexion protégées par TripleDhKem (hybride 3DH + ML-KEM-768) ; l'OPRF reste en Ristretto255 classique (CRQC + base de données + vol de `serverSetup` permet des attaques hors-ligne sur les mots de passe, mitigées par Argon2id 128 Mio) |
| Le serveur substitue le blob de métadonnées VXFM entre fichiers                    | Bloqué par la liaison AAD `file_id` sur VXFM                                                                                                                                                                                                                                                                                                                                                    |
| Le serveur substitue les blobs d'encapsulation entre utilisateurs                  | Bloqué par la liaison **AAD** sur `VXWM`, `VXRM`, `VXSK` (`user_id`) et `VXPS` (`user_id ‖ session_id`)                                                                                                                                                                                                                                                                                         |
| Le serveur sert une ancienne génération de clé comme la dernière                   | Bloqué par `key_generation` dans l'AAD de `VXCK`, `VXFK` et `VXCC`. Cacher une génération plus récente n'est pas bloqué (§5.8)                                                                                                                                                                                                                                                                  |
| Le serveur sert un VXFM périmé d'une génération précédente                         | Détecté par le client vérifiant que la génération VXFM correspond à la génération de la ligne du fichier                                                                                                                                                                                                                                                                                        |
| Le serveur tronque le téléchargement (supprime les segments de fin)                | Détecté par le nombre de segments dans VXFM avant le téléchargement complet                                                                                                                                                                                                                                                                                                                     |
| Énumération d'emails                                                               | Réponse uniforme à l'inscription et au démarrage de la récupération, et au démarrage de la connexion (`signin/start` renvoie la même forme de réponse que le compte existe ou non ; `vxwm` et `vxsk` seulement après preuve du mot de passe)                                                                                                                                                    |
| Révocation de partage par le propriétaire de collection/fichier                    | Le nouveau contenu est protégé par des clés renouvelées ; le contenu et les métadonnées existants restent sous l'ancienne clé jusqu'à la prochaine version ou un rechiffrement ; l'ancien texte chiffré est inaccessible via l'API ; le contenu déjà téléchargé ne peut pas être récupéré (limitation E2EE)                                                                                     |
| Fin d'un lien public (révoqué, expiré, épuisé)                                     | Nouveau contenu sous une clé neuve dès que le serveur marque la cible, tout de suite ou dans la minute pour une expiration ; contenu déjà téléchargé non récupérable (limitation E2EE). Un serveur qui saute la marque n'est pas couvert, comme les rotations paresseuses du [§11.1](#111-révocation-de-partage)                                                                                |
| Clé de signature ML-DSA-65 observée par un attaquant                               | Mitigé par la rotation explicite de la paire de clés de partage ([§11.3](#113-rotation-de-la-paire-de-clés-de-partage)), qui remplace les clés publiques côté serveur et garde tous les partages : les invitations encore ouvertes avec les anciennes clés sont signées de nouveau ou copiées sur place                                                                                         |

## 18. Questions ouvertes et travaux futurs

- **Migration vers un OPRF résistant aux attaques quantiques** lorsque des variantes standardisées seront disponibles (suivi de [draft-vos-cfrg-pqpake][pqpake_draft]). Note : **TripleDhKem** protège déjà les clés de session ; la lacune restante est l'**OPRF** classique qui expose les mots de passe aux attaques hors-ligne uniquement sous compromission **CRQC** + _base de données_ + `serverSetup`, mitigée par **Argon2id 128 Mio**.
- **WebAuthn PRF pour sessions persistantes à zéro connaissance et déverrouillage biométrique :** les authentificateurs de plateforme (**Windows Hello**, **Touch ID**, **clés de sécurité matérielles**) exposent une extension `PRF` qui dérive une `localKey = PRF(credentialId, salt)` liée à l'appareil sans jamais la stocker côté serveur. Cela ferait passer « Se souvenir de moi » du modèle à deux parties actuel ([§9.2](#92-sessions-persistantes-se-souvenir-de-moi-opt-in)) à un ZK complet : le serveur détient `VXPS` mais ne voit jamais `localKey`. Nécessite que `isUserVerifyingPlatformAuthenticatorAvailable()` retourne `true` ; repli silencieux vers le flux actuel sinon. Les utilisateurs Linux sans clés de sécurité matérielles peuvent utiliser des authentificateurs de plateforme logiciels. Ne modifierait aucun format de blob ni version de protocole existant.
- **Crate Rust unifié** pour le protocole, compilé vers les cibles WASM, native et UniFFI, pour servir d'implémentation commune au client web et au second client (bureau ou mobile). Aujourd'hui, le protocole est composé en TypeScript (`engine.ts`) au-dessus de paquets distincts : `@vexahub/opaque-client` et `@vexahub/opaque-server` (OPAQUE), des paquets Rust/WASM pour X-Wing, ML-DSA-65 et BLAKE3, libsodium (XChaCha20-Poly1305) et WebCrypto (HKDF).
- Builds reproductibles pour les paquets du protocole et le bundle de la webapp, publiés dans un journal de transparence.
- Télémétrie des paramètres `Argon2id` sur les distributions réelles d'appareils pour valider le choix de 128 Mio.
- Personnalisation des paramètres `Argon2id` **pour les utilisateurs avancés :** paramètres stockés côté serveur par utilisateur, retournés avant le début d'**OPAQUE**. Introduit un oracle mineur d'énumération de comptes (l'existence d'un nom d'utilisateur est déductible si un compte inexistant retourne des paramètres par défaut vs un vrai compte retournant des paramètres personnalisés), mitigeable en retournant toujours des paramètres quel que soit l'existence du compte. Aucun incrément de version de protocole requis, aucun changement de format de blob.
- Manuel de réponse aux incidents de compromission de `serverSetup`.
- **Analyse isolée des fichiers non fiables :** aucun client n'analyse le contenu des fichiers aujourd'hui. Tout futur aperçu ou toute future miniature (images, PDF, vidéo, documents) **DOIT** exécuter son analyseur dans une iframe isolée, d'origine opaque, sans cookies, sans stockage et sans réseau (`sandbox` sans `allow-same-origin`, et une CSP avec `connect-src 'none'`), et ne recevoir que les octets à analyser. Un fichier malveillant qui exploite l'analyseur n'atteint alors ni la session, ni le Crypto Worker ([§9.4](#94-mise-en-cache-des-clés-côté-client-dans-le-crypto-worker)), ni les autres fichiers déchiffrés.
- Possible audit indépendant **tiers** de l'implémentation du protocole lorsque le financement le permettra.
- Suivi de la finalisation RFC de `X-Wing` ([draft-connolly-cfrg-xwing-kem][xwing_draft]). Si le format wire change **avant** la RFC, incrémenter la version du format `VXSH` et l'identifiant d'algorithme KEM.
- Évaluation des signatures hybrides (`Ed25519` + `ML-DSA-65`) pour la conformité **ANSSI/BSI** si les exigences réglementaires se durcissent **avant 2030**.
- Flux UX pour la notification de rotation de paire de clés de partage aux destinataires dont les partages en attente ont été invalidés.
- **Récupération sociale via le Partage de Secret Vérifiable (Pedersen VSS, seuil k-parmi-n) :** diviser la `recoveryPhrase` (ou directement la `masterKey`) entre des contacts de confiance en utilisant **Pedersen VSS**, chaque part chiffrée via **X-Wing** pour le contact correspondant. Chaque contact peut **vérifier que sa part est valide** sans reconstruire le secret ni divulguer d'information à son sujet, **détectant la corruption avant qu'une récupération soit nécessaire**. La reconstruction nécessite la coopération de _k_ contacts. S'intègre naturellement avec l'infrastructure **X-Wing** existante et le groupe **Ristretto255** déjà utilisé dans la suite cryptographique **OPAQUE**. Les compromis (**sélection du seuil**, **rotation des clés de contacts**, **perte de compte d'un contact**) nécessitent une conception UX avant les travaux de spécification. Introduirait un nouveau type de blob (`VXSR`) et des points d'accès sans modifier aucune primitive ni format existant. **Aucun incrément de version de protocole requis**. Implémentation candidate : crate `vsss-rs` (variante Pedersen avec `RistrettoPoint`).

## 19. Suppression

### 19.1 Suppression de fichier

Les fichiers sont déplacés vers une corbeille par utilisateur avant la suppression définitive. Cela donne aux utilisateurs une période de grâce pour récupérer les fichiers accidentellement supprimés.

**Flux de mise à la corbeille :**

1. Le client envoie `POST /api/v1/storage/files/{file_id}/trash`.
2. Le serveur définit `files.trashed_at = now()`. Le fichier n'est plus visible dans les listings normaux de collection, mais tous les textes chiffrés, les lignes `VXFM`, `VXFK` et `shares` restent intacts. Les envois en cours d'une nouvelle version du fichier sont annulés avec lui, comme pour une collection mise à la corbeille : ils ne peuvent plus être validés.
3. Le serveur répond 204.

**Restauration :** `POST /api/v1/storage/files/{file_id}/restore` efface `trashed_at`. Les fichiers mis à la corbeille sont listés par `GET /api/v1/storage/files/trash`.

Une restauration et une suppression définitive du même fichier ne se chevauchent jamais. Un fichier supprimé avant sa restauration est introuvable (HTTP 404), un fichier restauré avant sa suppression n'est plus dans la corbeille (HTTP 409).

**Suppression définitive (suppression physique) :**

Déclenchée soit par l'utilisateur vidant explicitement la corbeille, soit automatiquement après le TTL de la corbeille (recommandé : 30 jours).

1. Le client envoie `DELETE /api/v1/storage/files/{file_id}` (ou le job planifié du serveur se déclenche pour les éléments de corbeille expirés).
2. Le serveur procède atomiquement :
   - Supprime la ligne `files`.
   - Supprime toutes les lignes `file_keys` pour ce `file_id`.
   - Supprime toutes les lignes `file_versions` pour ce `file_id`.
   - Supprime toutes les lignes `shares` où la ressource partagée est ce `file_id`.
   - Annule toutes les lignes `tus_uploads` en cours pour ce `file_id` et planifie la suppression de leurs objets de stockage.
   - Planifie la suppression de tous les blobs de stockage aux chemins de stockage du fichier. La suppression des blobs **PEUT** être asynchrone tant que la ligne du fichier est supprimée atomiquement et que les blobs deviennent immédiatement inaccessibles à toute requête API.
3. Le serveur répond 204.

`trashed_at` et son index font partie du schéma `files` en [§10.2](#102-tables-des-fichiers-et-collections).

Le client **DOIT** évincer la `fileKey` de son cache Worker après une réponse de suppression définitive réussie. La mise à la corbeille seule ne nécessite pas d'éviction du cache.

Le serveur **NE DOIT PAS** servir les fichiers mis à la corbeille dans les réponses normales de listing de collection. Un fichier mis à la corbeille n'est accessible que via un point d'accès de listing de corbeille explicite.

**Sur la question d'un serveur malveillant conservant le contenu supprimé :**

Un serveur qui conserve le texte chiffré après suppression ne peut pas l'utiliser utilement sans conserver également le blob `VXFK`. Le serveur ne détient pas la `fileKey` en clair. Si le serveur réinsérait une ligne de fichier supprimée et servait le `VXFK` conservé, le client le récupérerait et le désencapsulerait, rendant le contenu à nouveau accessible.

Il s'agit d'une limitation inhérente d'un système où le serveur stocke des blobs de clés encapsulées : la suppression du blob de clé est ce qui rend la suppression significative au niveau cryptographique, et le serveur contrôle la persistance de ce blob.

La spécification exige que le serveur supprime les lignes `file_keys` atomiquement avec la ligne `files` lors d'une suppression définitive. Les fichiers mis à la corbeille conservent leurs blobs `VXFK` par conception jusqu'à la suppression définitive.

Un serveur conforme **ne peut pas** faire resurgir un contenu supprimé. Un serveur adversarial qui conserve à la fois les blobs et le texte chiffré peut le faire resurgir. Cette menace appartient à la même catégorie qu'un serveur entièrement compromis et est reconnue au [§17](#17-résumé-du-modèle-de-menace).

### 19.2 Suppression de collection

Les collections sont déplacées vers la corbeille avant la suppression définitive, en miroir de la sémantique de corbeille des fichiers ([§19.1](#191-suppression-de-fichier)).

Chaque élément mis à la corbeille porte une colonne `trash_root_id` pointant
vers la collection ayant initié la cascade de mise à la corbeille. Les fichiers
mis à la corbeille individuellement ont `trash_root_id = NULL`. Les collections
mises à la corbeille individuellement ont `trash_root_id = leur propre id`.
Les éléments mis à la corbeille via une cascade de collection ont
`trash_root_id` = l'id de la collection ancêtre.

#### Flux de mise à la corbeille

1. Le client envoie `POST /api/v1/storage/collections/{collection_id}/trash`.
2. Le serveur définit atomiquement `trashed_at = now()` sur la collection cible ET sur chaque collection descendante (parcours récursif via `parent_id`) ET sur chaque fichier (`files.trashed_at`) dans ces collections.
3. Les collections mises à la corbeille et leur contenu ne sont plus visibles dans les listings normaux. Tous les textes chiffrés, `VXCM`, `VXCK`, `VXFM`, `VXFK` et lignes `shares` restent intacts.
4. Le serveur répond 204.

La mise à jour anticipée (écriture de `trashed_at` sur chaque descendant) est acceptable car la mise à la corbeille est rare et les requêtes de listing sont fréquentes ; une corbeille paresseuse/héritée forcerait chaque requête de listing à parcourir les ancêtres via un CTE récursif.

#### Flux de restauration

1. Le client envoie `POST /api/v1/storage/collections/{id}/restore`.
2. Le serveur vérifie que le `trash_root_id` de la collection est égal
   à son propre `id` (elle est la racine de sa cascade de mise à la
   corbeille). Sinon, retourne 409 « Restaurez plutôt la collection parente ».
3. Le serveur vérifie que la collection parente n'est pas dans la corbeille.
   Retourne 409 si c'est le cas.
4. Le serveur efface atomiquement `trashed_at` et `trash_root_id` sur
   TOUTES les collections et fichiers partageant ce `trash_root_id`. Une collection
   supprimée avant la restauration est introuvable (HTTP 404).
5. Le serveur répond 204.

Cela signifie : si l'utilisateur met à la corbeille le dossier `A`, puis met indépendamment à la corbeille le sous-dossier `A/B`, puis restaure `A`, seul `A` revient. `A/B` et son contenu restent dans la corbeille car ils ont été mis à la corbeille par une action utilisateur séparée. C'est le comportement attendu : les actions utilisateur indépendantes ne sont pas annulées par la restauration d'un ancêtre.

Si l'utilisateur veut tout restaurer, le client itère : restaure la racine, puis restaure chaque descendant encore dans la corbeille dans l'ordre.

> **Note d'interface :** le client DEVRAIT proposer une option « Restaurer le dossier et tout son contenu » qui effectue la restauration itérative côté client. Le point d'accès de restauration côté serveur opère sur une seule collection à la fois pour maintenir l'API sans état et garder les transactions petites.

#### Suppression définitive

Déclenchée soit par l'utilisateur vidant explicitement la corbeille,
soit automatiquement après le TTL de la corbeille (recommandé : 30 jours
à partir de `trashed_at`).

1. Le client envoie `DELETE /api/v1/storage/collections/{id}`.
2. Le serveur vérifie que la collection est dans la corbeille.
   Retourne **409** si non.
3. Le serveur vérifie à nouveau que la collection est dans la corbeille
   (**409** si elle a été restaurée entre-temps) et collecte récursivement
   tous les IDs de collections descendantes, leurs fichiers et leurs
   envois en cours.
4. Le serveur procède atomiquement en une seule transaction :
   - Supprime tous les `shares`, `file_keys`, `file_versions`, `files`
     dans ces collections.
   - Supprime tous les `collection_keys`, `public_links`, `tus_uploads`
     pour ces collections.
   - Supprime toutes les lignes de collections (avec contrainte FK différée).
5. Le serveur planifie la suppression des blobs de manière asynchrone.
6. Le serveur répond **204**.

Validation côté serveur :

- La collection **DOIT** être dans la corbeille (`trashed_at IS NOT NULL`).
  La suppression définitive d'une collection non mise à la corbeille est
  rejetée avec **HTTP 409**.
- Les restaurations, déplacements et suppressions définitives des
  collections d'un compte ne se chevauchent jamais.
- La collection racine du compte ([§8.1](#81-inscription)) contient
  toutes les autres : elle **NE DOIT PAS** être mise à la corbeille,
  déplacée ou supprimée (**HTTP 409**), seule ou dans un lot.

#### Purge planifiée de la corbeille

Un job planifié (recommandé : quotidien) trouve les collections avec `trashed_at < now() - INTERVAL '30 days'` et effectue la même suppression définitive en profondeur d'abord côté serveur, parcourant l'arbre pour supprimer d'abord les fichiers et collections enfants. Le TTL est configurable par l'opérateur.

#### Éviction du cache

Le client **DOIT** évincer la `collectionKey` de son cache Worker après une réponse de suppression définitive réussie. La mise à la corbeille seule ne nécessite pas d'éviction du cache (les clés peuvent encore être nécessaires pour une restauration).

#### Ce que le serveur ne peut pas voir

Les noms de collections restent chiffrés dans `VXCM`. Le serveur voit qu'une collection a été mise à la corbeille et quand, mais jamais quel dossier par son nom.

### 19.3 Suppression de compte

La suppression de compte se fait en deux temps : anonymisation immédiate, puis purge.

**Préconditions :** un abonnement payant actif bloque la suppression. L'utilisateur **DOIT** d'abord le résilier.

**Flux de suppression :**

1. L'utilisateur initie la suppression de compte depuis les paramètres : `POST /api/v1/account/deletion/request`.
2. Le serveur envoie un code à usage unique par email, valable 15 minutes.
3. L'utilisateur confirme avec `POST /api/v1/account/deletion/confirm { code, otp }` (`otp` seulement si la 2FA est activée).
4. **Anonymisation immédiate**, dans une seule transaction :

   - Supprime toutes les lignes `sessions` et `persistent_sessions`, le journal d'audit, l'index de recherche, les codes de vérification d'email et les notifications de cet utilisateur.
   - Efface de la ligne `users` `registration_record`, `VXWM`, `VXRM`, `VXSK` et les deux clés publiques de partage, le secret 2FA, les données de profil et de facturation, remplace l'email par une valeur factice et pose `deleted_at`.
   - Enregistre un hash de l'email dans une table de suppression pendant 30 jours, ce qui bloque la réinscription avec la même adresse pendant cette période.
   - Révoque tous les liens publics et tous les partages de l'utilisateur, dans les deux sens. Dès cette étape, plus rien du compte n'est servi, même quand une procédure de modération retient ses données (étape 6), et une décision annulée ne ramène jamais l'un de ses liens.

5. Tous les cookies de session actifs pour cet utilisateur deviennent invalides immédiatement.
6. **Purge des données :** une tâche planifiée supprime les fichiers, versions de fichier, collections, clés, partages, liens publics et objets de stockage de l'utilisateur, puis pose `purged_at`. Tant qu'une procédure de modération sur le compte ou l'un de ses liens n'est pas close, décision rendue ou appel en cours compris, la purge des données attend sa clôture. L'anonymisation de l'étape 4 a quand même lieu tout de suite.
7. **Purge de la ligne :** la ligne `users` anonymisée est conservée pour l'intégrité référentielle des factures et paiements, et supprimée à la fin de la durée légale de conservation des factures (10 ans).

Sans `VXWM`, `VXRM` ni `registration_record`, le compte ne peut plus être ouvert ni récupéré dès l'étape 4, avant même la purge des données.

> **La séquence de suppression est obligatoire et appliquée par la base de données.** Le schéma utilise `ON DELETE RESTRICT` partout. Tenter `DELETE FROM users WHERE id = X` directement échoue avec une violation de clé étrangère. L'application **DOIT** parcourir l'arbre de dépendances et planifier le nettoyage du stockage par fichier avant de supprimer les lignes. Cela empêche les textes chiffrés orphelins dans le **Stockage** résultant d'une cascade mal configurée.

### 19.4 Vider la corbeille (en masse)

**Supprime définitivement tous** les éléments mis à la corbeille pour l'utilisateur authentifié en **une seule opération**.

**Point d'accès :**

```sh
DELETE /api/v1/storage/trash
```

**Comportement du serveur :**

1. Le serveur collecte les collections mises à la corbeille de niveau racine
   (`trashed_at IS NOT NULL AND trash_root_id = son propre id`).
2. Le serveur collecte les fichiers mis à la corbeille individuellement
   (`trashed_at IS NOT NULL AND trash_root_id IS NULL`).
3. Pour **chaque collection mise à la corbeille**, effectue la suppression définitive en profondeur d'abord définie au [§19.2](#192-suppression-de-collection).
4. Pour **chaque fichier mis à la corbeille restant**, effectue la suppression définitive définie au [§19.1](#191-suppression-de-fichier).
5. Les éléments **PEUVENT** être traités en parallèle. La suppression de chaque élément **DOIT** être sa propre transaction atomique.
6. Si un élément n'est pas trouvé lors de la suppression, le serveur **DOIT** traiter cela comme un succès. L'élément a déjà été supprimé (ex. par le job de purge planifié concurrent au [§19.2](#192-suppression-de-collection)) et l'état final est correct.
7. Le serveur répond `204` en cas de succès. Si **l'intégralité de l'opération** échoue **de manière catastrophique**, le serveur répond `500`. Les échecs individuels d'éléments sont journalisés **côté serveur** et ne remontent pas au client.

**Éviction du cache :**

Le client **DOIT** évincer toutes les entrées `fileKey` et `collectionKey` de son cache **Worker** après une réponse `204` réussie.

Le serveur **NE DOIT PAS** permettre à ce point d'accès d'affecter des éléments appartenant à d'autres utilisateurs. Le périmètre `user_id` est appliqué au niveau de la requête.

### 19.5 Versions de fichiers

Quand une nouvelle génération d'un fichier est validée, la précédente est conservée comme version dans `file_versions` ([§10.2](#102-tables-des-fichiers-et-collections)), selon le réglage de rétention de l'utilisateur.

**Rétention** (`users.version_retention_days`, réglée par `POST /api/v1/account/version-retention`) :

- `NULL` : versionnage désactivé, les générations précédentes sont abandonnées.
- `7`, `30`, `180` ou `365` jours. Par défaut : **7**.
- `0` : sans limite de durée, seulement si l'offre le permet.

La valeur est plafonnée par le maximum de l'offre. Une tâche planifiée supprime les versions dont `expires_at` est dépassé.

**Routes :**

- `GET /api/v1/storage/files/{id}/versions` : liste les versions d'un fichier.
- `POST /api/v1/storage/files/{id}/versions/{versionId}/restore` : restaure une version.
- `POST /api/v1/storage/files/{id}/versions/{versionId}/delete` : supprime une version.
- `DELETE /api/v1/account/file-versions` : supprime toutes les versions du compte.

**Ce qu'une version conserve côté chiffrement :** son propre texte chiffré (`storage_path`), sa `generation` et le `VXFM` de cette génération. Elle n'a pas de clé propre : elle se déchiffre avec la `fileKey` du fichier à sa propre `content_key_generation`, qui peut être plus ancienne que la courante après une rotation de clé, et ses nonces de segment viennent de sa propre `generation` ([§6.2](#62-dérivation-de-nonce-par-segment)). Le contrôle du `VXFM` de l'étape 16a du [§8.2](#82-connexion) s'applique avec la génération de la version.

**Restauration :** non destructive. Le serveur bascule la ligne du fichier sur le texte chiffré, le `VXFM`, la `generation` et la `content_key_generation` de la version, et conserve le contenu courant comme version, selon le réglage de rétention : une restauration peut donc elle-même être annulée. Aucune version n'est abandonnée. `pending_key_rotation` vaut `TRUE` quand le contenu restauré est sous une clé plus ancienne que la dernière, ou quand le fichier était marqué : une révocation a aussi atteint ses anciennes clés ([§11.1.1](#1111-rechiffrement-du-contenu-après-révocation)), `FALSE` sinon. Le contenu restauré ramène son `content_id` et son `content_id_collection_id`, gardés avec la version. `files.max_generation` garde la plus haute génération jamais validée et ne recule jamais. Tout envoi **DOIT** utiliser une génération supérieure à `max_generation` : une génération n'est donc jamais réutilisée sous la même `fileContentKey`, même après une restauration ([§6.3](#63-compteur-de-génération-de-fichier-mutabilité)).

## Historique des modifications

- **39 :** `tus_uploads.file_id` n'est jamais `NULL`, et l'index de l'envoi actif d'un fichier ne filtre plus sur lui (§6.5.10). La recherche d'un envoi incomplet donne toujours son `fileId`, sous lequel une reprise chiffre ses segments suivants, nouveau fichier compris (§6.5.6).
- **38 :** chaque envoi nomme son fichier à la création, `file_id`, refusé sans lui, copie en conflit comprise (§6.5.5, §11.5.2). Un commit ne prend son envoi que tant qu'il est encore incomplet, et qui supprime un envoi incomplet ne supprime ses objets que s'il a lui-même supprimé l'envoi (§6.5.6.1, §6.5.11). Mettre un fichier à la corbeille annule les envois de ses nouvelles versions, et une restauration et une suppression définitive du même élément ne se chevauchent jamais (§19.1, §19.2). La collection racine du compte n'est jamais mise à la corbeille, déplacée ou supprimée (§19.2). Les partages d'un expéditeur suspendu sont hors d'atteinte jusqu'à la levée de la suspension, sans être révoqués (§11).

- **37 :** un lien de collection atteint chaque collection sous sa collection, hors corbeille, par les `VXCC` encapsulés sous une génération qu'il ouvre sur le parent, avec les routes pour les lister, lister leurs fichiers et les télécharger (§5.11). Une limite de téléchargements est pour un lien de fichier : un lien de collection n'en prend pas (§5.11). Un partage liste les collections juste sous une collection qu'il atteint, avec leurs `VXCC` (§11).
- **36 :** `VXSI` redéfini avant sa première utilisation (§5.13) : compressé en deflate-raw, rembourré avec Padmé et découpé en blocs de 4 Mio, chacun avec son propre nonce. La péremption est indiquée par une version des données au lieu d'un horodatage : `GET` renvoie `dataVersion`, le `builtFrom` du prochain index. Une écriture de partage serializable qui perd contre une transaction concurrente est rejouée deux fois au plus (§11, §11.1).
- **35 :** un téléchargement d'un lien public compte une fois (§5.11) : un téléchargement refusé avant de commencer est décompté, une coupure ou une annulation garde son décompte, et ses reprises n'en prennent aucun.
- **34 :** un rembobinage refusé donne le décalage valide le plus ancien dans `params.earliestValidOffset`, et un décalage de rembobinage est aligné sur une part de stockage (§6.5.7, §6.5.7.1).
- **33 :** la recherche d'envoi prend la longueur chiffrée, répond toujours avec l'envoi trouvé ou `null`, et donne la taille de part de stockage de l'envoi (§6.5.6). La taille de part grandit avec la longueur de l'envoi : le client utilise celle que donne la recherche, jamais une constante (§6.5.7). Une version est refusée quand le fichier n'est pas dans la collection que nomme l'envoi, déplacé avant la requête ou pendant l'attente du verrou, et la génération de la clé de collection est lue une fois le verrou tenu (§6.5.6.1).
- **32 :** la suppression de compte révoque d'un coup les liens publics et les partages du compte : plus rien n'en est servi pendant qu'une procédure de modération retient ses données, et une décision annulée ne restaure jamais l'un de ses liens (§19.3). Le cookie de session expire 24 heures après la dernière activité (§9.1).
- **31 :** une réauthentification récente de la session est aussi exigée pour activer la 2FA et pour désactiver ou effacer le journal d'audit (§9.9). Une session persistante ne se crée que dans les 10 minutes qui suivent l'ouverture de la session (§9.2). Un journal de requêtes garde la méthode, le chemin et le statut, tokens masqués (§16.8). Une procédure de modération non close retient la purge des données d'un compte supprimé (§19.3).
- **30 :** la récupération et les actions sensibles demandent plus qu'une session ou un code reçu par email. Les codes de récupération servent une fois, pour leur flux seulement, avec 5 essais, au plus 3 par heure et par adresse, et seule une empreinte à clé est stockée (§12.1). Une récupération demande le second facteur d'un compte qui a la 2FA (`recovery/2fa`). Sans lui, une réinitialisation destructive attend 72 heures avec un lien d'annulation, un nouveau mot de passe l'annule, et un compte suspendu n'est pas réinitialisé (§12.2). Le changement de mot de passe, la rotation de la phrase et la rotation des paires de clés de partage suivent une réauthentification de la session, `reauth/start` et `reauth/finish`, qui met fin à la session, puis à toutes les sessions de l'utilisateur, après des échecs répétés (§9.9, §11.3, §12.3). L'élévation 2FA est liée à la session. Les connexions d'une adresse ralentissent après des échecs répétés, et `2fa/verify` revérifie le compte (§8.2). La déconnexion met fin à la session persistante de l'appareil (§9.2).
- **29 :** une réinitialisation destructive se fait en une transaction et crée une nouvelle collection racine : la route prend `rootCollectionId`, `rootVxck` et `rootVxcm` (§12.2). La purge des données supprime aussi les versions de fichier (§12.2, §19.3). Un conflit de génération répond avec `generation` et `maxGeneration` (§11.5.4). Un partage porte `view`, et `edit` en plus, `reshare` est refusé (§11.6). Une tentative sur un lien protégé par mot de passe est une lecture du lien (§5.11). Une réponse d'erreur ne porte aucun message interne (§16.8).
- **28 :** une invitation porte les copies de chaque génération de la clé partagée (`collectionKeys` ou `fileKeys`), vérifiées sous le verrou de la cible et stockées avec le partage en une transaction (§11). Les routes de grant `POST /api/v1/shares/{shareId}/collections` et `POST /api/v1/shares/{shareId}/files` disparaissent. Une écriture qui ajoute une génération de clé la nomme avec `keyGeneration`, la dernière plus un, et est refusée sinon (§5.8) : les rotations d'une clé de collection ou d'une clé de fichier, une révocation, un déplacement de fichier, une version avec une clé neuve et un rechiffrement (§6.5.6.1, §11.1, §11.1.1, §11.4). Une révocation ne s'applique qu'à un partage encore actif (§11.1). Les créations de partage et les rotations de collection serializables sont rejouées une fois après avoir perdu contre une transaction concurrente (§11, §11.1).
- **27 :** une rotation de la paire de clés de partage garde tous les partages (§11.3) : elle lit un plan de rotation, signe de nouveau les invitations sortantes sans copie destinataire, après avoir vérifié qu'elle les avait déjà signées, et donne aux entrantes leur copie destinataire, sous le verrou de la ligne de l'utilisateur avec une couverture exacte. Rien n'est révoqué et aucune copie de partage ne change. `POST /api/v1/shares` porte le SHA-256 des clés avec lesquelles l'invitation a été faite, refusées une fois qu'une rotation les a remplacées (§11). Une invitation copiée par une rotation s'accepte sans `vxsw`. Le flux de renouvellement (rekey), `pending_rekey` et `PUT /api/v1/shares/{id}/recipient-copy` disparaissent (§5.15, §11).
- **26 :** le rechiffrement sur place remplace le flux optionnel prévu (§11.1.1) : le propriétaire renvoie le contenu courant, rien n'est téléchargé. `pending_key_rotation` marque le contenu à rechiffrer, posé par une révocation de partage, la fin d'un lien de fichier, une rotation de collection, une rotation de clé de fichier et certaines restaurations, effacé par une version ou un rechiffrement. Un rechiffrement est une version sous une clé neuve qui ne garde aucune version : même contenu prouvé par `content_id`, une nouvelle génération, l'objet remplacé supprimé (§6.5.6.1). `files.content_id_collection_id`, gardé par un déplacement et rafraîchi par un rechiffrement (§6.5.2, §11.4.1), et `content_id` gardé avec les versions et ramené par une restauration (§19.5). `GET /api/v1/storage/files/reencryptable` liste les fichiers à renvoyer avec leur total.
- **25 :** la fin d'un lien public marque sa cible pour une clé neuve (§5.11), comme une révocation de partage : la révocation par le propriétaire, le dernier téléchargement qu'il permet et son expiration, marquée par une tâche serveur toutes les minutes. Un lien de fichier rend le fichier périmé, un lien de collection marque la collection et tout ce qui est en dessous, corbeille comprise (§6.5.6.1, §10.2, §11.1). `public_links.owner_revoked_at` et `marked_at`. Le propriétaire peut révoquer un lien expiré, épuisé ou suspendu. Un téléchargement rendu lève la marque du lien, sauf si la clé de la cible a pris une nouvelle génération entre-temps. Un lien suspendu continue de recevoir des copies, et une suspension levée ne ramène jamais un lien révoqué par son propriétaire ou terminé.
- **24 :** les liens publics survivent aux nouvelles clés (§5.11) : un `VXPL` par génération de la clé de la cible, dans `public_link_keys`, avec l'AAD `link_id ‖ key_generation`, et une copie pour chaque lien actif à chaque écriture qui ajoute une génération (`linkKeys` : une version d'un fichier périmé, une rotation de clé de fichier ou de collection, un déplacement). Le propriétaire garde `VXLW`, une copie de `publicLinkWrapKey` sous `publicLinkWrapCopyKey` (§4, §5.16). Une collection en attente de rotation ne prend aucun lien, un éditeur ne fait pas tourner une collection qui a un lien, et le client du propriétaire les fait tourner juste après une révocation (§11.1). Les plans de rotation listent les liens. §16.8 : les journaux et les rapports d'erreur ne contiennent que des identifiants.
- **23 :** le §18 impose une analyse isolée pour tout futur aperçu ou toute future miniature : une iframe d'origine opaque, sans cookies, sans stockage et sans réseau.
- **22 :** les partages de fichier reçoivent des copies de partage de la clé du fichier, comme les partages de collection (§4, §5.9, §11) : `shareFileKeyWrapKey`, la copie de partage de `VXFK` avec l'AAD `share_id ‖ file_id ‖ key_generation`, `share_file_keys`, accordées par génération avec `POST /api/v1/shares/{shareId}/files`. Le `VXSH` d'un partage de fichier n'a pas de `"k"` : 80 octets au lieu de 116 (§5.10, §14). Une révocation de partage de fichier ne fait rien tourner tout de suite : elle marque le fichier (`files.key_rotation_pending`, §10.2), ce qui le rend périmé, et les partages de fichier restants gardent leur `shareWrapKey`. Une rotation de clé de fichier lit un plan et donne une copie à chaque partage de fichier actif, plus de nouvelles invitations (§11.1). Une nouvelle version d'un fichier périmé et un déplacement portent `shareKeys`, une copie pour chaque partage de fichier actif, donc les partages de fichier y survivent (§6.5.6.1, §11.4). Une version ou une rotation verrouille la collection où se trouve le fichier avant de le lire, et un déplacement verrouille les deux collections (§6.5.6.1, §11.1, §11.4).
- **21 :** le `VXSH` d'un partage de collection n'a pas de `"k"` : 86 octets au lieu de 122, vérifié par sa taille contre le type du partage côté serveur, champ par champ par le destinataire (§5.10, §11, §14). L'ancienne disposition de collection, avec un `"k"` de 32 octets nuls, n'est plus acceptée. Aucun changement de la disposition des partages de fichier, d'AAD ni de dérivations.
- **20 :** rotation de clé paresseuse (§11.1). La révocation porte les rotations que seul le propriétaire peut faire, lues dans un plan de révocation : la collection partagée, les racines de partage en dessous et le chemin entre elles, de haut en bas, en une transaction avec une couverture exacte. Le reste de l'arbre révoqué attend sa rotation (`collections.key_rotation_pending`, §10.2) : aucun nouveau fichier, version, sous-collection, renommage, déplacement dedans ou partage sur elle avant la rotation de sa clé, par le propriétaire ou un éditeur. Une rotation ne donne plus de nouvelles clés de fichier et ne réencapsule plus les `VXCC` en dessous (§5.14, §11, §11.1, §11.1.1). Chaque `vxfk` vient avec sa `collectionKeyGeneration`, vérifiée comme la dernière, et une nouvelle version d'un fichier périmé prend une `fileKey` neuve (§6.5, §6.5.6.1, §11.4, §11.5.2). Le `VXSH` d'un partage de collection ne porte aucune clé, un refus supprime les copies du partage (§5.10, §11). `file_keys.vxfm` supprimé (§10.3). Aucun changement de disposition des blobs, d'AAD ni de dérivations.
- **19 :** chaque sous-collection a un `VXCC` sous sa parente, un partage n'a de copies que pour sa collection partagée (§5.8, §5.14, §10.3, §11). L'accès d'un partage suit l'arbre, route de chaîne de clés, grants pour la collection partagée seulement (§11). `VXCC` exigé à la création, réencapsulé sous la nouvelle parente au déplacement, `VXCK` du propriétaire envoyé avec un déplacement à la racine, rien à la restauration (§11). Plan de rotation avec la `parent`, nouveau `VXCC` sous elle (§11.1 étapes 1, 7b, 8, 10). Aucun changement des formats de blob, des AAD ni des dérivations.
- **18 :** rotation de collection sans nouveau KEM : les partages restants reçoivent une génération de plus sous leur `shareWrapKey` inchangée, plan de rotation, couverture exacte des partages et des `VXCC`, rotation de chaque collection que le partage révoqué atteignait (§11.1). `VXCC` dans leur propre table `child_collection_keys`, réencapsulés sur place, jamais dans une colonne `vxck` (§5.14, §10.3). Accès d'un partage aux collections, grants avec chaque génération (§11). Correction de la copie destinataire d'une clé de collection partagée (§11) et des lignes supprimées à la révocation (§11.1.1). Aucun changement des formats de blob, des AAD ni des dérivations.
- **17 :** changements des clés de fichier et de partage. Une nouvelle version garde la clé du fichier : `vxfk` seulement pour un nouveau fichier, `content_key_generation` posée à la dernière clé, `vxfk` et `latestVxfk` renvoyés par les routes de fichier, invariant sur `files.vxfm` (§6.5, §6.5.6.1, §10.2, §11.5.2). `file_versions.content_key_generation`, restauration non destructive (§10.2, §19.5). Liens publics servis depuis `files.vxfm`, HTTP 410 quand le contenu a changé de clé (§5.11). `file_keys.vxfm` obsolète (§10.3). Les rotations laissent `files.vxfm` sous la clé du contenu (§11.1, §11.1.1, §17). Nouveau blob `VXSW` (§5.15). Id de partage généré par le client, `sender_vxsw` et `recipient_vxsw`, `vxsw` à l'acceptation, `PUT /api/v1/shares/{id}/recipient-copy` (§11). Vérification côté serveur du format de chaque blob (§5, §5.15, §6.5.6.1). Génération de clé dans l'AAD de `VXCK`, `VXFK` et `VXCC`, AAD et clé d'encapsulation distinctes pour les copies de `VXCK` des partages, AAD et clé d'encapsulation de `VXSW`, plus haute génération gardée par les clients (§4, §5.8, §5.9, §5.14, §5.15). Ces changements d'AAD cassent les blobs existants : le protocole reste en version 1 car aucun compte n'a été créé sous les anciennes AAD.
- **16 :** chemins d'API sous `/api/v1` (same-origin), UUID v7 presque partout, routes et schémas décrits en entier. `session_id` de `VXPS` généré par le client (§5.6, §9.2). `vxwm` et `vxsk` renvoyés seulement après `signin/finish`, `signin/start` uniforme (§8.2). `ts` informatif, sans contrôle obligatoire (§11.2). Nouveaux `VXMC` (§5.12) et `VXSI` (§5.13), dérivations `localCacheKey`, `sessionToken` et `childCollectionKeyWrap` (§4). Envoi direct pour les petits fichiers (§6.5). Flux de récupération (§12.1), CSP (§16.1) et suppression de compte (§19.3) réécrits. Nouvelle section sur les versions de fichiers (§19.5). Rechiffrement après révocation (§11.1.1) et sessions persistantes web (§9.2) marqués comme prévus. Nouveau blob `VXCC` pour les sous-collections créées par un éditeur, transitoire côté propriétaire (§5.14). Email vérifié par code avant la création du compte, `signup/start` uniforme (§8.1).

[//]: # "LINKS"
[opaque_rfc]: https://www.rfc-editor.org/info/rfc9807
[xwing_draft]: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
[pqpake_draft]: https://datatracker.ietf.org/doc/draft-vos-cfrg-pqpake/
[cbor_rfc]: https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1
[deflate_rfc]: https://www.rfc-editor.org/rfc/rfc1951
[tus_protocol]: https://tus.io/protocols/resumable-upload/1-0-x
[//]: # "CONSTANTS | not substitutable, documentation only"
[//]: # "SEGMENT_SIZE = 1048576"
[//]: # "PROTOCOL_VERSION = 1"
