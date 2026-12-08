# Security Specification — Keystone Lua Firestore Rules

## 1. Data Invariants
1. A document under `/users/{userId}` can only be read, created, or updated by `request.auth.uid == userId` (`isOwner(userId)`).
2. `uid` inside `/users/{userId}`, `/users/{userId}/private/info`, `/users/{userId}/scripts/{scriptId}`, and `/users/{userId}/keys/{keyId}` must strictly equal `request.auth.uid` and remain immutable after creation.
3. `createdAt` must equal `request.time` on creation and remain immutable on update. `updatedAt` must equal `request.time` on every create and update.
4. `list` queries on `/users` and `/users/{userId}/private` are denied (`allow list: if false`) so no user can enumerate other accounts.
5. `list` queries on `/users/{userId}/scripts` and `/users/{userId}/keys` explicitly enforce `isOwner(userId) && resource.data.uid == request.auth.uid`.
6. `users/{userId}/private/{infoId}` strictly isolates PII (`email`, `emailVerified`, `hasProfilePassword`) and restricts `infoId` to `'info'`, requiring parent `/users/{userId}` existence on creation.
7. `/users/{userId}/scripts/{scriptId}` enforces `scriptId` format `^[A-Za-z0-9]{12,32}$`, `sizeBytes` `1..41943040`, `sourceCode` max 750,000 chars, optional `obfuscatorEngine` in `['azt', 'catph']`, immutable `id`/`sha256`/`createdAt`/`createdAtIso`, and allows updates only to `requireAuth`, `obfuscatorEngine`, `updatedAtIso`, and `updatedAt`.
8. `/users/{userId}/keys/{keyId}` enforces strict key fields, `uses >= 0`, immutable `id`/`uid`/`key`/`createdAt`/`createdAtIso`, and allows updates only to `active`, `hwid`, `lastUsedAtIso`, `uses`, and `updatedAt`.

## 2. Dirty Dozen Adversarial Test Payloads
1. Unauthenticated read of `/users/userA`.
2. Unauthenticated write to `/users/userA`.
3. Cross-user read of `/users/userA/private/info` by `userB`.
4. Collection-level list query on `/users` by `userB`.
5. Identity spoofing: `userB` creating `/users/userB/scripts/Abcd1234Efgh5678` with `uid: "userA"`.
6. Ghost field injection: `userA` creating `/users/userA/scripts/Abcd1234Efgh5678` with extra `isAdmin: true` field.
7. Oversized `name` (> 100 chars) or `sourceCode` (> 750,000 chars) on `/users/userA/scripts/...`.
8. Invalid `sourceType` value (`"binary"`) on `/users/userA/scripts/...`.
9. Client-spoofed `createdAt` timestamp not equal to `request.time`.
10. Modifying immutable `sha256` or `id` on update of `/users/userA/scripts/...`.
11. Cross-user `list` query on `/users/userA/scripts` or `/users/userA/keys` by `userB`.
12. Creating `/users/userA/keys/key1` with negative `uses: -1` or modifying immutable `key` value on update.
