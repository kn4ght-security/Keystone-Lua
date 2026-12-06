# Security Specification — Keystone Lua Firestore Rules

## 1. Data Invariants
1. A document under `/users/{userId}` can only be read, created, or updated by `request.auth.uid == userId` (`isOwner(userId)`).
2. `uid` inside `/users/{userId}` and `/users/{userId}/private/info` must strictly equal `request.auth.uid` and remain immutable after creation.
3. `createdAt` must equal `request.time` on creation and remain immutable on update. `updatedAt` must equal `request.time` on every create and update.
4. `list` queries on `/users` and `/users/{userId}/private` are denied (`allow list: if false`) so no user can enumerate other accounts.
5. `users/{userId}/private/{infoId}` strictly isolates PII (`email`, `emailVerified`, `hasProfilePassword`) and restricts `infoId` to `'info'`, requiring parent `/users/{userId}` existence on creation.

## 2. Dirty Dozen Adversarial Test Payloads
1. Unauthenticated read of `/users/userA`.
2. Unauthenticated write to `/users/userA`.
3. Cross-user read of `/users/userA/private/info` by `userB`.
4. Collection-level list query on `/users` by `userB`.
5. Identity spoofing: `userB` creating `/users/userB` with `uid: "userA"`.
6. Ghost field injection: `userA` creating `/users/userA` with extra `isAdmin: true` field.
7. Oversized `displayName` (> 80 chars) on `/users/userA`.
8. Invalid `provider` value (`"github"`) on `/users/userA`.
9. Client-spoofed `createdAt` timestamp not equal to `request.time`.
10. Modifying immutable `uid` or `createdAt` on update of `/users/userA`.
11. Creating `/users/userA/private/randomDoc` (`infoId != 'info'`).
12. Deleting `/users/userA` or `/users/userA/private/info` (blocked by default deny).
