# Architecture & Plan d'implémentation — Base de données temps réel local-first (Zig)

> [!NOTE]
> **Document de conception historique / Original Architectural Design Blueprint**  
> Ce document est le **plan d'architecture originel** de ZDB : les extraits SDK en ligne (`db.ref(...)`, `snap.data`, etc.) sont du **pseudocode de conception historique**. Pour l'API TypeScript SDK réellement livrée (`ZdbClient`, `client.doc(...)`, `client.collection(...)`), consultez la [Documentation](docs.html) ou le [README](../README.md).  
> *(English: `ARCHITECTURE_PLAN.md` is the original architectural design blueprint; inline `db.ref(...)` / `snap.data` snippets are historical design pseudocode — for the current shipped TypeScript SDK API, refer to [Documentation](docs.html) / [README](../README.md).)*

> **Vision** : Une alternative à Firebase **blazing fast en lecture et écriture**, orientée **Web + Natif (offline-first)**, déployable partout (d'un mode embarqué sans dépendance jusqu'au cluster Multi-Raft et GCP), combinant la simplicité d'une **API en arbre**, des **requêtes expressives indexées**, une **sécurité RLS intégrée au moteur** et la rigueur d'un cœur **Zig testé par simulation déterministe (DST)**.

---

## 1. Principes fondateurs & Positionnement

### Ce qui rend le projet unique
1. **API en arbre logique, stockage structuré** : le développeur manipule des chemins hiérarchiques intuitifs (`db.ref("/orgs/acme/posts/p1/likes").set(43)`), mais le moteur impose des **frontières physiques d'enregistrements (`RECORD`) et de partitions**.
2. **Blazing fast R/W mesuré et prévisible** : un vrai moteur **LSM-Tree + WAL en Zig**, sans auto-indexation aveugle (zéro explosion d'écriture surprise), avec budgets de scan et backpressure natifs.
3. **Sécurité de première classe (fin du *« rules are not filters »*)** : les règles RLS sont compilées directement dans le Query Planner et le moteur d'abonnements, avec gestion de la **révocation temps réel**.
4. **Local-first honnête & multi-plateforme** : cœur canonique compilé en **Zig** (serveur natif, `wasm32` Web, `N-API` Node/Bun, `C-ABI` Swift/Kotlin) pour une sémantique 100 % identique partout.
5. **Déterminisme dès le jour 1 (style TigerBeetle)** : horloge, RNG, disque, réseau et scheduler abstraits pour torturer chaque couche en **Deterministic Simulation Testing (DST)**.

### Limites assumées des premières versions (anti-dérive de scope)
- Pas d'auto-indexation universelle par défaut (index explicites + suggestions automatiques).
- Pas de transactions distribuées 2PC avant la stabilisation complète du mono-partition + Raft.
- Pas de `get()` arbitraires dans les règles RLS V1 (prédicats indexables + contextes bornés).
- Pas de jointures réactives multi-sauts côté serveur en V1 (`ref` résolues par batch + cache client normalisé).
- Pas de stockage primaire sur GCS/S3 en V1 (GCS/S3 sert aux backups/snapshots/archives ; un profil SlateDB-like reste une extension ultérieure propre).

---

## 2. Vue d'ensemble de l'architecture

```mermaid
flowchart TB
    subgraph Clients["Clients Offline-First (SDKs + Cœur Zig)"]
        Web["Web TS (Cache normalisé + IndexedDB/OPFS + WASM core)"]
        Node["Node / Bun TS (WS binaire ou N-API embedded)"]
        Mobile["Swift iOS/macOS & Kotlin Android (C-ABI Zig + disque local)"]
    end

    subgraph Edge["Gateway Stateless (Docker / Cloud Run / Embedded)"]
        GW["WebSocket Binaire · Auth JWT/OIDC · Routage · Quotas · Backpressure"]
    end

    subgraph Core["Database Core (Binaire Zig — Embedded / Single-Node / Cluster)"]
        Planner["Query Planner + RLS Compiler (CEL strict) + Cost Budgets"]
        Mut["Mutation Engine (Validation · Idempotence · OCC/CAS · ACID)"]
        Part["Partition Engine (Records · Index locaux · Revision · Change Journal)"]
        RT["Subscription Engine (Snapshot R + Replay · Vues actives · Diff · Révocation)"]
        LSM["Storage Engine Zig (WAL · Memtable · SSTables · Compaction · MVCC)"]
        IO["Couche I/O Déterministe (io_uring / kqueue / POSIX / Sim-DST)"]
    end

    subgraph Ops["Persistance & Distribution"]
        Local["Mode Embedded (Répertoire local, 0 dépendance)"]
        Raft["Cluster HA → Multi-Raft (GKE StatefulSet / VMs + Persistent Disk)"]
        Archive["GCS / S3 (Backups · Snapshots · Archive WAL/Journal)"]
    end

    Clients <--> GW
    GW <--> Planner
    GW <--> Mut
    GW <--> RT
    Planner --> Part
    Mut --> Part
    Part --> RT
    Part --> LSM
    LSM --> IO
    IO --> Local
    IO --> Raft
    LSM -.-> Archive
```

---

## 3. Contrat sémantique & Modèle de données (Jalon 0)

> **Règle d'or** : *Le modèle reste schemaless en surface, mais le stockage et les comparaisons sont strictement spécifiés.*

### 3.1. Arbre logique vs Enregistrements (`RECORD`) & Partitions
Plutôt qu'un JSON géant monolithique ou une explosion d'entrées par feuille, l'arbre est structuré par **frontières d'enregistrements** (convention par défaut configurable par pattern) et **clés de partition logiques** :

```text
/orgs/{orgId}                             → RECORD (partition: orgId)
/orgs/{orgId}/users/{userId}              → RECORD (partition: orgId)
/orgs/{orgId}/posts/{postId}              → RECORD (partition: orgId)
/orgs/{orgId}/messages/{messageId}        → RECORD (partition: [orgId, bucket(messageId, N)])
```

Chaque `RECORD` porte :
- `partition_id` : unité d'atomicité, de réplication et d'isolation (évite les hotspots d'un seul gros tenant grâce au bucketing optionnel).
- `path` : chemin canonique normalisé.
- `revision` (`u64`) : numéro de révision monotone dans la partition.
- `generation` (`u64`) : incrémenté à chaque création/recréation sur ce chemin (empêche une vieille mutation offline de modifier un record supprimé puis recréé).
- `payload` : objet structuré de taille bornée (ex: plafond configurable, 256 Ko–1 Mo).

L'API reste hiérarchique : `db.ref("/orgs/acme/posts/p1/likes").set(43)` est traduit par le moteur en patch ciblé sur le `RECORD` `p1`. Les lectures récursives (`depth`, `shallow`) et suppressions massives (`/orgs/acme.remove()`) sont explicitement bornées (ou exécutées par suppression logique de génération + nettoyage asynchrone).

### 3.2. Modèle de valeurs canonique (Zig)
Indépendant de JSON, identique sur serveur, WASM, Swift et Kotlin :

```zig
pub const Value = union(enum(u8)) {
    absent = 0,     // distinct de null (critique pour filtres, patches, deltas)
    null = 1,
    boolean: bool,  // 2
    int64: i64,     // 3 (exact, jamais tronqué en double JS)
    float64: f64,   // 4 (NaN/±Inf normalisés dans l'ordre total)
    timestamp: i64, // 5 (nanosecondes ou microsecondes UTC)
    string: []const u8, // 6 (UTF-8, collation binaire par défaut)
    bytes: []const u8,  // 7
    reference: Path,    // 8 (chemin typé interne)
    array: []const Value, // 9
    object: []const Field, // 10 (clés triées canoniquement)
};
```

Le Jalon 0 verrouille dans une suite de tests de conformité :
- L'**ordre total strict** entre types pour les clés d'index (`null < bool < number < timestamp < string < bytes < ref < array < object`).
- La comparaison exacte `int64` ↔ `float64` (pas de perte de précision).
- Le comportement exact de `absent` vs `null` sur `==`, `!=`, `>`, `<`, `ORDER BY` et `patch`.
- La représentation sûre des `int64`/`bytes`/`timestamp` dans JS/TS (`BigInt` / wrappers typés).

### 3.3. Schémas optionnels & Indexation progressive
- **Schemaless par défaut** : écrire n'importe quel champ fonctionne immédiatement.
- **Schémas optionnels** par pattern de chemin (`/orgs/$orgId/posts/$postId`) : validation à l'écriture, types stricts, génération de types SDK, et déclaration d'index.
- **Politique d'indexation** :
  - *Automatiques* : clé primaire `(partition_id, path)` + index d'enfants directs si requis.
  - *Explicites* : champs scalaires, index composites `(fieldA ASC, fieldB DESC, path ASC)`, tableaux (opt-in borné), full-text (asynchrone).
  - *DX sans friction* : toute requête non couverte par un index retourne `INDEX_REQUIRED` avec la définition prête à appliquer (et en **mode dev**, auto-création optionnelle en arrière-plan).

### 3.4. Sémantique d'écriture & Concurrence
Le **serveur est l'autorité transactionnelle** (pas de LWW basé sur une horloge client non fiable) :

| Primitive | Comportement |
| :--- | :--- |
| `set(path, value)` | Remplacement selon l'ordre de commit serveur |
| `patch(path, fields)` | Mise à jour atomique de champs ciblés (support `deleteField`) |
| `increment(path, delta)` | Opération numérique atomique (sans conflit offline de lecture-écriture) |
| `compareAndSet(path, expectedRev, val)` | Écriture conditionnelle sur `revision` et `generation` |
| `transaction(partition, fn)` | Transaction ACID sérialisable mono-partition (OCC avec contrôle de plages / verrous de lecture) |
| `delete(path, expectedGen?)` | Suppression avec contrôle de génération (zéro résurrection silencieuse) |

Chaque mutation transporte `(client_id, mutation_id, base_revision, record_generation, op, payload)` pour garantir une **idempotence absolue** en cas de perte d'ACK ou de rejeu réseau.

---

## 4. Encodage & Architecture des 3 Codecs

Un seul **Modèle de Valeurs Canonique**, mais **trois codecs découplés et versionnés** :

```text
               Canonical Data Model (Zig)
                /          |          \
       Storage Codec   Wire Codec    FFI ABI
```

1. **Storage Codec (Disque / LSM)** :
   - Encodage **préservant l'ordre lexicographique** (entiers signés avec bit de signe inversé, floats IEEE-754 order-preserving, strings échappées pour séparation de tuples).
   - Familles de clés dans chaque partition :
     - `0x01 | partition_id | path` → `RecordEnvelope(rev, gen, payload)`
     - `0x02 | partition_id | index_id | encoded_tuple | path` → `∅` (index co-localisé)
     - `0x03 | partition_id | revision | ordinal` → `ChangeEvent`
     - `0x04 | partition_id | client_id | mutation_id` → `MutationReceipt(rev, result)`
     - `0x05 | partition_id | meta_key` → métadonnées (`epoch`, `security_version`, `index_state`)
2. **Wire Codec (Réseau — WebSocket Binaire V1 → WebTransport/QUIC)** :
   - Frames binaires compactes avec header minimal (`version`, `msg_type`, `request_id`, `flags`, `length`).
   - Encode le **Query AST**, les **batches de mutations**, les **deltas incrémentaux** et les **curseurs** :
     ```text
     Cursor { database_epoch, partition_id, revision, query_hash, security_version }
     ```
3. **FFI ABI (WASM / N-API / C-ABI Swift & Kotlin)** :
   - Frontière **coarse-grained** uniquement (jamais d'aller-retour par nœud ou par champ).
   - Buffers binaires plats alloués par arenas + transfert `ArrayBuffer`/`Buffer` zero-copy.

---

## 5. Moteur de stockage Zig — LSM-Tree + WAL & DST

### 5.1. Abstraction I/O Déterministe (Jour 1)
Tout le moteur (logique, stockage, consensus, réseau) s'exécute sur une machine à états déterministe (`State + Event → State + Effects`) avec dépendances injectées :
- `Clock` (temps simulé ou monotone réel)
- `Rng` (PRNG seedé — un seul `seed: u64` rejoue 100 % d'un bug)
- `StorageIO` (`io_uring` Linux, `kqueue`/POSIX macOS, OPFS/mem, ou disque simulé avec corruption, réordonnancement de secteurs et coupures de courant)
- `NetworkIO` (sockets réels ou réseau simulé avec latence, perte, duplication, partitions)

### 5.2. Architecture du LSM-Tree Zig
Construit en Zig pur avec gestion mémoire explicite (arenas fixes / pools, zéro allocation incontrôlée sur le chemin critique) :
- **WAL séquentiel** : group commit (batching de commits concurrents sur un même `fsync`), checksums **CRC32C** par frame, détection et troncature propre des queues incomplètes au crash recovery.
- **Memtable** : structure ordonnée en mémoire (SkipList ou B-Tree sur arena) + bascule vers Immutable Memtable sans bloquer les écritures.
- **SSTables immuables** : blocs de 4–16 Ko compressés (LZ4/Zstd), index de blocs, **Bloom Filters** par SSTable (et prefix blooms pour les parcours de chemins), checksums par bloc.
- **Compaction Leveled** : bornée en I/O (throttling), nettoyage des tombstones et **range deletes** (pour les suppressions de sous-arbres), gestion propre des *write stalls* et du backpressure.
- **MVCC Snapshots** : chaque lecture ou ouverture d'abonnement capture une `revision` cohérente sans bloquer le writer.
- **Séparation `Manifest` / `SegmentStore`** : prépare naturellement les snapshots vers GCS/S3 et un éventuel futur profil désagrégé (type SlateDB).

---

## 6. Query Engine & Sécurité RLS compilée

### 6.1. Capacités & Planning prévisible
Un **Rule-Based Planner** déterministe (pas d'optimiseur statistique boîte noire) :
1. Normalisation de l'AST (avec plafonds contre l'explosion combinatoire `OR`/`IN`).
2. **Injection obligatoire des prédicats RLS** (avant `LIMIT`, pagination et agrégations).
3. Sélection de l'index compatible + calcul des plages de clés `(start_key, end_key)`.
4. Vérification du **budget de coût** (refus explicite : `INDEX_REQUIRED`, `QUERY_TOO_EXPENSIVE`, `TOO_MANY_PARTITIONS`).
5. Scan borné + évaluation des prédicats résiduels + tie-breaker déterministe (`ORDER BY ..., path ASC`).

| Fonctionnalité | Jalon 1–2 | Jalon 3+ |
| :--- | :---: | :---: |
| Lecture chemin, `shallow`/`depth` borné, projection | ✅ | |
| Filtres `==`, `!=`, `<`, `<=`, `>`, `>=`, `AND`, `IN`/`OR` bornés | ✅ | |
| Tri multi-champs indexé + pagination curseur stable | ✅ | |
| Index composites explicites + `EXPLAIN ANALYZE` | ✅ | |
| `ref` natif + résolution batch (profondeur 1, autorisée par cible) | ✅ | |
| Wildcards mono-partition + `count` borné | ✅ | |
| Construction d'index en ligne (`BUILDING → READY`) | | ✅ |
| Full-text (index inversé asynchrone) | | ✅ |
| Wildcards cross-partitions (scatter-gather borné + merge-sort) | | ✅ |
| Agrégations incrémentales / index globaux asynchrones | | ✅ |

### 6.2. Modèle RLS intégré (Jalon 1)
- **Auth** : BYO Auth via JWT/OIDC standard (validation stricte émetteur, audience, algorithme, JWKS — RFC 8725).
- **Politiques séparées par opération** : `canGet`, `canList`, `canCreate`, `canUpdate`, `canDelete` attachées à un pattern de chemin.
- **Sous-ensemble CEL strict et compilable (V1)** :
  - *Autorisé* : claims JWT, variables de chemin (`$orgId`), champs du record (`record.*`, `newRecord.*`), comparaisons, booléens bornés, et appartenances d'organisation contrôlées (table de memberships versionnée).
  - *Interdit en V1* : `get()` arbitraires en cascade, récursions, traversées de `ref` non bornées.
- **Révocation temps réel** : chaque changement d'appartenance ou de règle incrémente `security_version`. Les abonnements en cours sont réévalués/invalidés immédiatement et les messages en attente dans les files sont filtrés avant envoi.

---

## 7. Journal de changements & Moteur Temps Réel

### 7.1. Le journal logique transactionnel (`ChangeEvent`)
Écrit **dans le même commit atomique** que le record, les entrées d'index et le `MutationReceipt`. Il alimente tout : temps réel, reconnexion offline, construction d'index en ligne, et réplication logique.

```text
ChangeEvent {
    partition_id, revision, ordinal,
    tx_id, mutation_id,
    record_path, operation,
    changed_fields, before_indexed_fields, after_or_delta
}
```

### 7.2. Protocole « Snapshot sans trou »
Pour garantir zéro événement perdu ni dupliqué à l'ouverture d'un abonnement :
1. Ouvrir un snapshot MVCC à la révision `R`.
2. Vérifier que le journal retient `> R` (sinon rejeter/resync).
3. Évaluer la requête (avec RLS) au snapshot `R` et envoyer l'état initial + `Cursor(R)`.
4. Rejouer tous les `ChangeEvent` de `R+1` jusqu'au flux live.
5. Basculer sur le flux temps réel avec déduplication et coalescing (regroupement de rafales).

### 7.3. Classes de réactivité & Backpressure
- **Classe A (coût O(1))** : abonnements par chemin exact ou collection directe → routage direct par table de hachage/préfixe.
- **Classe B (coût borné)** : requêtes filtrées / triées avec `LIMIT` → index inversé d'abonnements candidats + maintenance de vue bornée (remplissage du K-ième élément lors d'une sortie + mutualisation des vues identiques par contexte RLS).
- **Classe C (rafraîchissement contrôlé)** : wildcards larges, agrégations, full-text → signal d'invalidation throttlé + ré-évaluation bornée.
- **Protection serveur** : files d'attente bornées par connexion, limites de mémoire/abonnements par tenant, bascule automatique en *resync forcée* pour les clients trop lents.

---

## 8. Clients Web & Natif (Offline-First & DX)

### 8.1. Architecture client
```text
État confirmé serveur (Cache normalisé persistant)
                  +
    Outbox persistante (Mutations idempotentes)
                  │
                  ▼
     Overlay optimiste local (0ms UI)
                  │
                  ▼
      Miroir réactif SDK (JS / Swift / Kotlin)
```

- **Métadonnées honnêtes** sur chaque résultat : `{ data, source: "cache" | "server", complete: boolean, pendingWrites: boolean, revision }`.
- **Reconnexion résumable** : (1) rafraîchir JWT → (2) envoyer l'outbox idempotente → (3) appliquer ACKs/rejets → (4) tirer les deltas depuis `Cursor` (si `database_epoch` a changé ou rétention dépassée → snapshot propre) → (5) rejouer les mutations encore en attente → (6) notifier l'UI.
- **Résilience Web** : gestion explicite de l'éviction navigateur (OPFS/IndexedDB) comme simple perte de cache récupérable sans perte d'intégrité.

### 8.2. Partage du cœur Zig & Bridges sans friction
- **Cœur client Zig (`libcore`)** : modèle de valeurs canonique, codecs, moteur de filtres/tris, réconciliation d'overlay, gestion de protocole.
- **TypeScript Web** : SDK TS ergonomique (miroir réactif en RAM JS pour **0 appel FFI sur les lectures UI chaudes**, persistance IndexedDB/OPFS) + module **WASM Zig** (dans un Web Worker avec `Transferable ArrayBuffer`) pour encodage, comparaisons canoniques et évaluation locale exacte.
- **TypeScript Node / Bun** : client WebSocket binaire pur en mode distant, et **N-API (`Buffer` zero-copy)** pour le mode embarqué local.
- **Swift (iOS/macOS) & Kotlin (Android)** : bindings générés sur la **C-ABI Zig** avec échanges par buffers binaires plats.

### 8.3. DX Fluent Builder
```ts
const sub = db
  .at("/orgs/acme/posts")
  .where("published", "==", true)
  .where("score", ">", 50)
  .orderBy("score", "desc")
  .limit(20)
  .include("author") // résolu par batch + dédupliqué côté SDK
  .watch((snap) => {
    render(snap.data, { pending: snap.pendingWrites, complete: snap.complete });
  });
```

---

## 9. Déploiement, GCP & Trajectoire Multi-Nœud

| Mode | Topologie | Cas d'usage |
| :--- | :--- | :--- |
| **1. Embedded (SQLite-like)** | Librairie Zig/C/N-API dans le process app, répertoire local, 0 dépendance | Dev local, apps desktop/mobile, CLI, tests, petits services |
| **2. Single-Node Server** | Binaire Zig unique (Gateway + Core + LSM) sur VM/Docker/GKE + backup continu GCS/S3 | 90 % des apps prod (déjà dizaines de milliers d'ops/s) |
| **3. HA Cluster (Single-Raft)** | 3–5 nœuds Core en Raft sur GKE StatefulSet / VMs (Persistent Disk / Local NVMe) + **Cloud Run Gateways** stateless devant | Haute disponibilité, tolérance aux pannes de zone, fan-out WS massif |
| **4. Scale-Out (Multi-Raft)** | Partitions multiples (1 groupe Raft par partition), routage dynamique, rééquilibrage, scatter-gather borné | Très haut débit d'écriture soutenu, multi-To |
| **5. Extension future (Optionnel)** | Profil Object-Storage primaire (GCS/S3 type SlateDB sur le `SegmentStore`) et/ou 2PC cross-partition | Déploiement 100 % stateless/serverless ou transactions inter-partitions |

> **Architecture GCP propre** : **Cloud Run** porte les **Gateways** (terminaison TLS, WebSockets avec reconnexion transparente sur le timeout 60 min, auth JWT, fan-out) ; le **Core** tourne sur **GKE StatefulSet / VMs** avec disques persistants ; **GCS** reçoit les backups, snapshots et archives WAL/Journal.

---

## 10. Stratégie de Tests (DST) & Benchmarks « Blazing Fast »

### 10.1. Matrice d'invariants DST (exécutée sur des milliers de seeds)
- **Crash pendant commit** → zéro état partiel entre record, index, journal et receipt.
- **ACK perdu / message dupliqué** → application exactement une fois via `mutation_id`.
- **Suppression `/users/alice` + patch offline `/users/alice/name`** → rejeté via `generation`, zéro résurrection.
- **Révocation ACL en cours d'abonnement** → zéro nouvelle donnée interdite livrée (y compris dans les buffers en attente).
- **Restore backup (recul de révision)** → détection par changement de `database_epoch` → resync propre.
- **Client lent / disque plein / write stall** → mémoire bornée, erreur propre, zéro crash serveur.
- **Index en construction (`BUILDING`)** → aucun résultat incomplet servi par le planner.
- **Partition réseau & élection leader (Raft)** → zéro commit confirmé perdu.

### 10.2. Suite de Benchmarks applicatifs (p50, p95, p99, p99.9)
Mesurer à garanties de durabilité et de sécurité équivalentes (sans confondre UI optimiste locale et commit durable) :
1. Lecture par clé exacte (`< 0.1 ms` miroir JS, `< 1–2 ms` local LSM).
2. Insertion / patch avec 0, 5 et 20 index explicites (mesurer `write_amplification` et `index_entries_per_write`).
3. Patch d'un champ dans un record de 32 Ko.
4. Top-20 trié avec et sans RLS sélective (mesurer `records_scanned_per_result`).
5. 100 000 WebSockets inactifs (mémoire par connexion).
6. 10 000 abonnements actifs Classe A & B + fan-out 1 écriture → 50 000 abonnés.
7. Reconnexion après 24 h + rejeu de 1 000 mutations offline.
8. Charge continue 24 h (stabilité p99 sous compaction + garbage collection).

**Observabilité obligatoire intégrée** : `commit_latency_p*`, `write_amplification`, `index_entries_per_write`, `records_scanned_per_result`, `subscription_candidates_per_write`, `changefeed_lag`, `pending_socket_bytes`, `transaction_conflict_rate`, `cache_hit_ratio`.

---

## 11. Roadmap d'implémentation (6 Jalons) & Structure du dépôt

### Jalon 0 — Contrat sémantique, Modèle canonique & Socle DST
- Spécification complète & implémentation Zig du `Value` canonique, encodage des chemins, frontières `RECORD`/`Partition`, règles de comparaison/tri, sémantique `set`/`patch`/`increment`/`CAS`/`delete`, `ChangeEvent` et modèle RLS.
- Couche d'abstraction I/O déterministe (`Clock`, `Rng`, `StorageIO`, `NetworkIO`).
- Moteur de référence **en mémoire** + harnais **DST** (property-based testing sur les invariants de base).
- *Critère de sortie* : 100 % des cas limites (types, `absent` vs `null`, générations, conflits offline, RLS) sont spécifiés et passent des milliers de seeds DST.

### Jalon 1 — Moteur LSM/WAL Zig + Query Engine + RLS + Temps réel Classe A
- Implémentation du **LSM-Tree + WAL Zig** (group commit, CRC32C, SSTables, Bloom filters, leveled compaction, MVCC snapshots, range deletes) testé contre le moteur de référence sous DST avec injection de crashs.
- Index explicites co-localisés + suggestions `INDEX_REQUIRED` + Rule-Based Query Planner + **Compilateur RLS V1** + auth JWT/OIDC.
- Journal de changements transactionnel + serveur binaire HTTP/WebSocket + abonnements Classe A (snapshot `R` + replay sans trou).
- Mode Embedded (C-ABI / N-API) + premier **SDK TypeScript** (Fluent Builder).
- *Critère de sortie* : une vraie app multi-utilisateur sécurisée tourne en mono-nœud avec benchmarks R/W reproductibles et crash-recovery prouvé par DST.

### Jalon 2 — Temps réel avancé, Offline-First & Cœur WASM
- Abonnements **Classe B** (filtres, tri, `LIMIT` maintenu, mutualisation) + révocation temps réel (`security_version`) + backpressure/quotas.
- Client **offline-first complet** : cache normalisé persistant (IndexedDB/OPFS), outbox idempotente, overlay optimiste, reconnexion par curseur (`database_epoch`), résolution `ref` par batch.
- Compilation du cœur logique Zig en **WASM** (Web Worker + `Transferable`) + tests de conformité croisés Serveur ↔ WASM.
- *Critère de sortie* : expérience local-first fluide (0 ms UI, mode avion + reconnexion sans perte/doublon), premier jalon « utilisable en prod mono-nœud ».

### Jalon 3 — Production, SDK Natifs & Déploiement GCP
- Construction d'index en ligne (`BUILDING → READY`), Garbage Collection (journal, tombstones, receipts), sauvegardes/snapshots/restauration vers **GCS/S3** (avec incrément `database_epoch`).
- SDK **Swift (iOS/macOS)** et **Kotlin (Android)** sur C-ABI Zig.
- Séparation **Gateway stateless (Cloud Run)** ↔ **Database Core (Docker / GKE StatefulSet)**.
- Index **Full-Text** asynchrone + `EXPLAIN ANALYZE` + benchmarks 24 h.
- *Critère de sortie* : déploiement production-ready sur GCP (Cloud Run + GKE + GCS) avec apps Web, iOS et Android connectées.

### Jalon 4 — Haute Disponibilité (Single-Group Raft)
- Consensus **Raft** en Zig intégré au WAL/LSM (3–5 nœuds, élection, réplication, snapshots Raft, rattrapage de répliques, lectures linéarisables et follower reads).
- Extension de la **DST** aux partitions réseau, retards, drops et pannes de nœuds (tests type Jepsen en simulation).
- *Critère de sortie* : failover automatique d'un nœud Core sans perte de commit confirmé ni trou dans les abonnements temps réel.

### Jalon 5 — Scalabilité Horizontale (Multi-Raft) & Extensions
- **Multi-Raft** par partition, routage dynamique dans les Gateways, splits/migrations de partitions, gestion des hotspots par bucketing.
- Wildcards cross-partitions (scatter-gather borné + merge-sort) et agrégations/index globaux asynchrones.
- *Extensions optionnelles* : profil **Object-Storage primaire (GCS/S3)** sur le `SegmentStore` ; **2PC cross-partition** ; **WebTransport/QUIC**.

---

### Arborescence proposée du monorepo

```text
/
├── build.zig
├── core/                      # Cœur 100% Zig (zéro dépendance externe)
│   ├── model/                 # Value canonique, Path, Record, Schema
│   ├── codec/                 # storage_codec.zig, wire_codec.zig, ffi_codec.zig
│   ├── io/                    # Interfaces Clock/Rng/Disk/Net + impls OS & Sim
│   ├── storage/               # WAL, Memtable, SSTable, Bloom, Compaction, LSM, MVCC
│   ├── partition/             # PartitionEngine, IndexManager, ChangeJournal, Receipts
│   ├── query/                 # AST, Planner, Executor, Cursor, Budgets
│   ├── security/              # JWT/OIDC, RLS Parser/Compiler, Revocation
│   ├── realtime/              # SubscriptionIndex, ViewMaintainer, Coalescer
│   ├── consensus/             # Raft (Jalon 4), Multi-Raft (Jalon 5)
│   └── sim/                   # Harnais DST, référence en mémoire, fuzzers
├── server/                    # Binaire serveur + mode Gateway (WS/HTTP/metrics)
├── ffi/                       # Exports C-ABI, WASM32, N-API
├── sdks/
│   ├── typescript/            # Web (WASM Worker + IndexedDB/OPFS) & Node/Bun
│   ├── swift/                 # iOS / macOS Package
│   └── kotlin/                # Android / JVM Library
├── bench/                     # Suite des 12 workloads applicatifs
└── docs/                      # RFCs & spécifications du contrat sémantique
```
