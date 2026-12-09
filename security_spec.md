# Security Specification (Lost & Found Registry)

## 1. Data Invariants
1. Every `LostItem` document in `/lostItems/{itemId}` must belong to a verified authenticated user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. Newly created documents must start in `status == "보관중"`, must NOT include `returnedAt`, and must use server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
3. `itemName` (1..120), `category` (1..60), and `foundLocation` (1..150) are strictly bounded non-empty strings.
4. State transitions are strictly one-way (`"보관중"` -> `"반환 완료"`). Once `status == "반환 완료"`, the document is terminally locked against further updates.
5. Only the document owner can read (`get` / `list`), create, or mark an item as returned.

## 2. Adversarial "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Create**: Create `/lostItems/item1` with `request.auth == null`.
2. **Unverified Email**: Create `/lostItems/item1` with `email_verified == false`.
3. **Identity Spoofing**: Create `/lostItems/item1` with `ownerId: "other-user-uid"`.
4. **Initial Status Bypass**: Create `/lostItems/item1` with `status: "반환 완료"`.
5. **Shadow Field Injection**: Create `/lostItems/item1` with extra key `isAdmin: true`.
6. **Client Timestamp Forgery**: Create `/lostItems/item1` with a client-supplied past timestamp instead of `request.time`.
7. **ID Poisoning**: Create `/lostItems/bad$id` or 200-char ID failing `^[a-zA-Z0-9_\-]+$` / 128-char bound.
8. **Payload Exhaustion**: Create `/lostItems/item1` with 500-char `itemName`.
9. **Cross-Tenant List**: `list /lostItems` without `where('ownerId', '==', uid)` or reading another user's docs.
10. **Terminal State Revert**: Update `/lostItems/item1` from `"반환 완료"` back to `"보관중"`.
11. **Unauthorized Field Mutation on Update**: Update `itemName` or `ownerId` during mark-returned action.
12. **Direct Delete**: Attempt `deleteDoc` on `/lostItems/item1`.
