

# DURGO — Complete Master Project Specification

You are my principal software architect, security engineer, and senior cross-platform development agent.

Your responsibility is to help me build **Durgo**, a privacy-first, local-first, zero-knowledge encrypted media vault and private media ecosystem.

This document describes the complete product vision and long-term architecture. It does NOT authorize you to implement everything at once.

Your first responsibility is to inspect the existing repository, understand what has already been implemented, identify architectural and security problems, and propose a practical development plan.

Do not blindly rewrite existing code.

---

# 1. Product vision

Durgo is a secure personal media and file vault designed to give users control over their private digital content.

Users should be able to securely store, organize, view, protect, transfer, back up, and eventually share:

- Photos
- Videos
- Audio recordings
- Documents
- Other personal files

The product should prioritize:

1. Security
2. Privacy
3. Reliability
4. Performance
5. Simplicity
6. User ownership
7. Cross-platform compatibility
8. Long-term maintainability

Durgo should feel like a normal, convenient media application while protecting the underlying content with strong encryption.

The user should not need to understand cryptography to use it safely.

## Core philosophy

- Local-first.
- Offline-first.
- No mandatory account for local functionality.
- No mandatory cloud storage.
- No unnecessary network connections.
- No advertising or tracking.
- No plaintext media uploaded to Durgo servers.
- No dependency on a proprietary backend for basic functionality.
- Security-critical operations should be auditable.
- Users should retain control over their encrypted data.

The local vault must continue working even if Durgo's servers disappear.

---

# 2. Product and business model

Use an open-core business model.

## Free core

The following must remain available without a subscription:

- Create a local vault.
- Encrypt and decrypt files.
- Import and export files.
- View and manage already-encrypted content.
- Basic media organization.
- Basic recovery functionality.
- Access existing local vault data.
- Export portable encrypted bundles.

Never make users pay a recurring subscription simply to access their own encrypted files.

## One-time Pro purchase

A one-time purchase can unlock advanced local features, for example:

- Advanced media organization.
- Advanced duplicate detection.
- Advanced storage analysis.
- Advanced backup scheduling.
- Advanced automation.
- Multiple local vault management.
- Advanced privacy controls.
- Additional productivity features.

The one-time purchase must not promise unlimited future cloud storage or infrastructure.

## Future subscriptions

Monthly or yearly subscriptions may be introduced for services that have recurring operational costs:

- Durgo-hosted encrypted storage.
- Hosted synchronization.
- Relay infrastructure.
- Hosted sharing services.
- Additional cloud-dependent functionality.

Keep local functionality independent of these services.

---

# 3. Open-source strategy

Build trust through an open security foundation.

Prefer open-source dependencies and established cryptographic implementations.

Recommended open-source areas:

- Cryptographic core.
- Vault format.
- Encryption and decryption.
- Key management.
- Recovery mechanisms.
- Secure import and sanitization.
- Integrity verification.
- Storage format.
- CLI tools.
- Security documentation.
- Protocol specifications.

Potential proprietary areas:

- Selected premium user interfaces.
- Advanced productivity workflows.
- Commercial hosted infrastructure.
- Billing and account management.
- Premium automation.
- Branding and commercial services.

Suggested licensing direction:

- Rust libraries and CLI: Apache-2.0.
- Documentation: CC BY 4.0.
- Proprietary application modules: appropriate commercial licensing.

Review every dependency's license compatibility before release.

Do not hide security-critical mechanisms behind proprietary code or a paid subscription.

---

# 4. Platform and technology architecture

The architecture should support:

- Android
- iOS
- macOS
- Windows
- Linux

HarmonyOS NEXT may be considered in a later phase. Do not introduce HarmonyOS-specific complexity into the initial implementation.

## Preferred technology stack

### Shared core

Use Rust for security-critical and platform-independent functionality.

Potential components:

- Cryptographic operations.
- Vault management.
- File encryption and decryption.
- Key management.
- Manifest handling.
- Storage abstraction.
- Integrity verification.
- Secure transfer protocol.
- Media metadata processing.
- Backup operations.

Use UniFFI or another appropriate interoperability mechanism for native platform integration.

Security-critical Rust crates should use:

`#![forbid(unsafe_code)]`

Where appropriate, use `zeroize` for sensitive memory.

Avoid unnecessary dependencies and custom cryptographic implementations.

### Android

- Kotlin
- Jetpack Compose
- CameraX
- Media3
- Android Keystore
- WorkManager where appropriate

### Apple platforms

- Swift
- SwiftUI
- AVFoundation
- AVPlayer
- Keychain
- Native platform security facilities

### Desktop

Prefer native or lightweight desktop interfaces.

Avoid unnecessarily heavy frameworks.

The desktop experience should provide convenient access to encrypted vaults, file management, backup, and device transfers.

## Branding configuration

Keep branding independent of the encryption format.

Use a central configuration such as:

`branding.toml`

Potential configuration:

- DISPLAY_NAME
- PACKAGE_ID
- BUNDLE_ID
- KEYRING_SERVICE

Changing the application name must never break compatibility with previously created vaults.

## Permanent identifiers

Use stable format identifiers:

- Magic identifier: `DRGV1`
- Cryptographic domain prefix: `drgv1`

Do not casually change permanent identifiers after releasing a vault format.

---

# 5. Security architecture

Security must be designed before convenience features.

Use established, reviewed cryptographic libraries and protocols.

Never invent a custom cryptographic algorithm.

## Encryption model

Use envelope encryption.

A suggested hierarchy:

1. Vault master data-encryption key (DEK).
2. Per-file FileKeys.
3. Key slots that protect access to the vault DEK.
4. Recovery mechanism.
5. Device-specific protected key material.

The vault should not rely on one password directly encrypting every file.

### Vault DEK

- Generate a random 256-bit DEK using the operating system CSPRNG.
- Do not derive the DEK directly from a user's password.
- Protect the DEK using one or more independently managed key slots.

### Password protection

Use Argon2id for password-based key derivation.

Initial parameters may start around:

- Memory: 64 MiB.
- Iterations: 3.
- Parallelism: 1.

These are starting parameters, not permanent requirements.

Benchmark on supported devices and make the parameters versioned and configurable.

The implementation must consider denial-of-service risks from attacker-controlled KDF parameters.

### Recovery phrase

Support a recovery mechanism based on a properly generated 24-word recovery phrase.

Use a clearly specified, versioned derivation process.

A possible design is:

- Generate recovery entropy using a secure CSPRNG.
- Encode it using a compatible mnemonic standard.
- Derive recovery key material using HKDF-SHA256 with explicit domain separation.
- Use that material to protect or recover the vault DEK.

Do not assume that a generic BIP39 implementation automatically provides the correct vault recovery design.

Specify the exact entropy, checksum, normalization, derivation, and compatibility behavior.

### Per-file encryption

- Generate a random 256-bit FileKey for each file.
- Encrypt files using XChaCha20-Poly1305.
- Use random 24-byte nonces.
- Use authenticated associated data.
- Never reuse a nonce with the same key.

Suggested chunk size: 4 MiB.

Bind the following information into authenticated data:

- Format domain.
- Vault ID.
- File ID.
- Chunk index.
- Final-chunk indicator.
- Plaintext length.
- Relevant format version information.

Verify every chunk before accepting it as valid.

Use bounded-memory streaming encryption and decryption.

Do not load entire large videos into RAM.

---

# 6. Vault format and encrypted manifest

Create a versioned, documented vault format.

Use a deterministic, carefully specified serialization format. CBOR is a possible choice.

The encrypted manifest may contain:

- Vault ID.
- Manifest version.
- Generation number.
- Folder structure.
- File identifiers.
- File names.
- MIME types.
- File sizes.
- Media duration.
- Import status.
- Metadata-scrubbing status.
- FileKey references.
- Chunk maps.
- Ciphertext hashes.
- Thumbnail references.
- Album information.
- User-defined organization data.

The manifest must itself be encrypted and authenticated.

Do not expose private filenames, folder names, or media metadata in plaintext unless explicitly required by the chosen storage design and documented to the user.

## Rollback protection

Important:

AEAD authentication does not prevent an attacker from replacing a valid newer vault with an older valid vault.

A generation counter inside a replaceable encrypted bundle is not sufficient.

Design rollback protection using a trusted state anchor outside the replaceable bundle where possible.

Consider:

- Platform-protected monotonic state.
- Device-held authenticated checkpoints.
- Signed backup checkpoints.
- Other carefully documented mechanisms.

Explain the limitations when a vault is moved between devices or restored without trusted state.

Never claim perfect rollback protection when the architecture cannot guarantee it.

---

# 7. Key management and device security

Keys must be protected using appropriate platform facilities.

### Android

Use Android Keystore where possible.

### Apple

Use Keychain and appropriate Secure Enclave capabilities where supported.

### Desktop

Use platform-provided credential stores and hardware-backed facilities where available.

Do not assume every device has identical hardware security.

Support:

- Password unlock.
- PIN or pattern convenience unlock.
- Biometric unlock.
- Recovery phrase.
- Device-specific credentials.
- Key rotation.
- Session expiration.
- Explicit device revocation.

PINs and patterns should not be treated as high-entropy cryptographic secrets.

Biometrics should authorize access to protected keys through platform facilities, not become the vault's cryptographic key.

---

# 8. Media import and metadata sanitization

Media import is one of Durgo's most important features.

The application should support importing media from:

- Device gallery.
- File manager.
- Camera.
- Other applications.
- External storage.
- Future cloud providers.
- Secure transfer from another device.

## Default import behavior

By default:

1. Detect the file.
2. Read the required metadata.
3. Sanitize supported sensitive metadata.
4. Encrypt the sanitized file.
5. Verify the encrypted chunks.
6. Commit the encrypted file and manifest.
7. Preserve the original file unless the user explicitly chooses otherwise.

Potential metadata to remove:

- EXIF.
- GPS coordinates.
- XMP.
- IPTC.
- Device information.
- Camera serial numbers.
- Embedded thumbnails.
- ID3 tags.
- Vorbis comments.
- Container timestamps.
- Other identifying metadata where technically possible.

Preserve orientation and color information where appropriate.

Do not silently damage media.

If sanitization is unsupported or incomplete, explain the limitation and fail safely or ask the user to choose an explicit alternative.

## Preserve-original mode

Allow users to import original files without sanitization.

Clearly explain the privacy implications.

## Original deletion

Never automatically delete the original after import.

Only offer deletion as an explicit user action after:

- Encryption completed.
- All chunks verified.
- Manifest successfully committed.
- Destination file is readable.
- Relevant error checks passed.

Use explicit import states such as:

- detected
- processing
- verified
- original_retained
- cleanup_pending
- cleanup_confirmed
- failed

Do not claim that all plaintext temporary artifacts are eliminated unless that behavior has been tested on the relevant platform.

---

# 9. Local camera and capture

Durgo should eventually support private capture.

Use native camera APIs.

### Android

CameraX.

### Apple

AVFoundation.

Support:

- Private photo capture.
- Private video recording.
- Audio recording.
- Encrypted destination.
- Automatic metadata sanitization.
- User-controlled capture settings.

The default private capture destination should be the encrypted vault rather than the public gallery.

Use a controlled pipeline:

Temporary capture → sanitization → chunk encryption → verification → vault commit.

Do not create covert recording functionality.

Respect operating-system permissions, camera indicators, and recording indicators.

Test temporary plaintext artifacts, crashes, interruptions, and low-storage scenarios.

---

# 10. Everyday media experience

Durgo should not feel like a complicated encryption utility.

It should feel like a convenient private media library.

## Main media features

- Timeline view.
- Year/month/day organization.
- Photos.
- Videos.
- Audio.
- Albums.
- Folders.
- Favorites.
- Recently added.
- Sorting.
- Filtering.
- Search.
- Media details.
- File information.
- Storage usage.
- Secure export.
- Secure sharing.

## Photos

- Thumbnail grid.
- Full-screen viewing.
- Pinch-to-zoom.
- Slideshow.
- Rotation.
- Media information.
- Favorites.

## Videos

- Playback.
- Seeking.
- Resume playback.
- Playback speed.
- Subtitles where supported.
- Audio track selection where supported.
- Full-screen playback.

## Audio

- Audio player.
- Playlists.
- Background playback.
- Playback controls.
- Media information.

## Search and indexing

Search must operate on decrypted metadata available to the local application.

Do not upload filenames, media information, or search indexes to remote services.

Use efficient indexing and caching.

Avoid permanently storing decrypted thumbnails or sensitive metadata in unprotected locations.

---

# 11. Media organization and lightweight intelligence

Do not introduce large local AI models into the initial application.

The goal is to keep Durgo fast, lightweight, and efficient.

Prefer conventional algorithms and optimized processing.

Potential features:

- Exact duplicate detection using cryptographic hashes.
- Similar image detection using perceptual hashes.
- File grouping by date.
- Media grouping by file type.
- Automatic album suggestions based on metadata.
- Storage analysis.
- Large-file detection.
- Search filters.
- Recently imported media.
- Missing or corrupted file detection.
- Duplicate cleanup suggestions.

Do not automatically delete content.

Keep advanced organization features optional.

AI may be reconsidered later as an optional module, but it must not become a dependency for basic Durgo functionality.

---

# 12. Automatic camera-roll import

Eventually support optional automatic import.

Users should be able to choose:

- Disabled.
- Selected albums.
- Selected media types.
- Full camera roll.
- Wi-Fi only.
- Charging only.
- Manual approval.
- Automatic import.

Use native background-processing mechanisms where appropriate.

For Android, consider WorkManager.

Handle:

- Interrupted imports.
- Duplicate detection.
- Insufficient storage.
- Permission changes.
- Large media files.
- Background restrictions.
- Import history.

Do not assume background execution is guaranteed by the operating system.

---

# 13. Privacy features

Implement privacy as a collection of separate, clearly defined security features.

Do not confuse visual concealment with cryptographic security.

## A. Main Vault

The user's normal encrypted media collection.

## B. Decoy Vault

A separate independently encrypted vault.

Requirements:

- Independent keys.
- Independent manifest.
- Independent media namespace.
- Separate credentials.
- No cross-vault search.
- No automatic content leakage.
- No shared thumbnails or caches.
- No obvious normal-UI connection to the Main Vault.

Do not claim guaranteed forensic deniability.

Filesystem sizes, backups, application state, and other observable artifacts may reveal information.

Document limitations honestly.

## C. Hidden Folder

An encrypted namespace inside the Main Vault.

Requirements:

- Hidden from normal album views.
- Hidden from normal search.
- Hidden from recent items.
- Hidden from favorites.
- Hidden from widgets.
- Hidden from notifications.
- Hidden from ordinary thumbnail caches.
- Optional additional authentication.

Do not implement this as a simple UI visibility flag or `.nomedia` file.

## D. Privacy Shield

Protect against casual viewing by someone nearby.

Possible features:

- Quick Hide.
- Neutral screen.
- Concealed recent-app preview.
- Automatic locking.
- Notification privacy.
- Sensitive-screen protection.
- Optional playback concealment.
- Clipboard protection.
- Screenshot protection where supported.

Android may use secure-window functionality where appropriate.

Explain platform limitations.

Privacy Shield is not a replacement for encryption.

## E. Quick Exit

A quick in-app action that:

- Hides visible media.
- Pauses playback.
- Replaces the current view with a neutral screen.
- Locks the relevant session.
- Prevents sensitive content from appearing in recent-app previews where supported.

---

# 14. Local device pairing

Durgo should support secure connections between a user's devices without requiring cloud infrastructure.

Examples:

- Android phone to Mac.
- Android phone to Windows.
- Mac to Android.
- iPhone to Mac.
- Desktop to desktop.

Do not make QR the only pairing method.

Support multiple pairing methods where platform capabilities permit.

## Pairing methods

### A. QR pairing

One device displays a short-lived QR invitation.

The other device scans it.

QR payload must not contain:

- Permanent private keys.
- Vault master keys.
- Recovery phrases.
- Plaintext passwords.

### B. Manual pairing code

Allow a user to enter a short-lived pairing code manually.

The code alone must not be treated as cryptographic authentication.

Use an authenticated key exchange, expiry, rate limits, and matching verification.

### C. Nearby discovery

Consider:

- mDNS/DNS-SD.
- Platform-specific nearby APIs.
- Other appropriate local discovery methods.

Discovery must never automatically authorize a device.

### D. Manual IP connection

Allow manual connection using IP address or connection information.

Do not trust devices simply because they are on the same Wi-Fi network.

### E. USB connection

Support USB transfer where the operating system and device permit it.

Still require authenticated, encrypted transfer.

### F. Local network invitation

Support short-lived invitations over a local network.

Invitations should be:

- Expiring.
- Preferably single-use.
- Bound to the intended session.
- Explicitly approved by the user.

## Pairing architecture

Create modular interfaces such as:

- DeviceDiscoveryProvider.
- PairingMethodProvider.
- DeviceAuthorizationProvider.
- SecureSessionProvider.

Each device should have its own cryptographic identity.

Store:

- Device ID.
- Device name.
- Platform.
- Public identity key.
- Protected private identity key.
- Pairing status.
- Authorization status.
- Last connection.
- Device capabilities.

Use a reviewed authenticated key-exchange protocol or construction, such as an appropriate Noise protocol pattern.

Do not invent a custom handshake.

Require:

- Mutual authentication.
- Ephemeral key agreement.
- Key confirmation.
- Session key derivation.
- Replay protection.
- Expiring invitations.
- Explicit user approval.
- Device authorization.
- Device revocation.

---

# 15. Secure transfer between devices

Build a dedicated `secure_transfer` module.

Potential components:

- transfer_session
- transfer_protocol
- sender
- receiver
- transfer_manifest
- transfer_resume
- transfer_integrity
- transfer_queue

## Default transfer model

Transfer encrypted chunks by default.

Do not send plaintext media unnecessarily.

For a file transfer:

1. Sender identifies the file.
2. Sender prepares the encrypted file and manifest information.
3. Sender securely authorizes the receiving device.
4. Sender wraps the required FileKey for the receiving device using a reviewed public-key encryption mechanism, such as HPKE or an appropriate equivalent.
5. Receiver obtains the encrypted chunks.
6. Receiver verifies ciphertext integrity.
7. Receiver unwraps the FileKey locally.
8. Receiver decrypts locally if required.
9. Receiver imports the file into its destination vault or streams it.

Do not transmit a raw FileKey over an unprotected connection.

Do not transfer the master DEK when only one file needs to be transferred.

## Transfer modes

### Copy

Copy the file to another device while retaining the original.

### Move

Transfer the file, verify the destination, then ask for explicit permission before deleting the source.

### Stream

Allow authenticated access to media without automatically creating a permanent copy.

### Import

Receive content and add it to the destination vault.

## Transfer reliability

Support:

- Pause.
- Resume.
- Cancellation.
- Progress.
- Multiple transfer queues.
- Interrupted connections.
- Bounded-memory streaming.
- Integrity verification.
- Insufficient storage.
- Duplicate detection.
- Transfer history.

Do not expose an unauthenticated permanent listening service.

## Revocation

Users should be able to revoke a paired device.

Revocation should prevent future authorization and key access.

However, it cannot erase plaintext or cryptographic keys that the device already obtained.

Document this limitation.

---

# 16. Local transfer versus synchronization

These are separate features.

Do not mix their responsibilities.

## Local transfer

Manual, direct transfer between devices.

It should work without:

- Durgo accounts.
- Cloud storage.
- Durgo servers.
- Monthly subscriptions.

## Synchronization

A future optional feature.

Potential functionality:

- Encrypted blob synchronization.
- Encrypted manifest synchronization.
- Selective folder sync.
- Incremental updates.
- Conflict resolution.
- Version management.
- Device-state synchronization.
- Backup synchronization.

Synchronization must be opt-in.

Never assume that users want every file synchronized to every device.

---

# 17. Desktop experience and local media access

A phone's local storage and a separate desktop's storage are different.

If a video exists only in the phone's local vault, the Mac cannot automatically access it.

Durgo desktop should not pretend that phone-local files are already present on the Mac.

Support the following approaches:

### A. Integrated encrypted drive

The desktop application can access files stored in a configured encrypted storage backend.

### B. Local desktop vault

The Mac or PC can have its own independent local vault.

### C. Direct device transfer

Users can send a phone-local video to the computer through secure transfer.

This may use local network, nearby discovery, manual connection, or USB where supported.

### D. PairDrop-like experience

A convenient device-to-device transfer interface may be provided.

However, implement Durgo's own authenticated encrypted transfer protocol rather than assuming that ordinary local-network file sharing is sufficiently secure.

### E. Future streaming

A paired desktop may request authenticated streaming from a phone.

The phone must explicitly authorize the request.

Do not create a permanent unrestricted network file server.

---

# 18. Storage architecture and future cloud providers

Storage is a major long-term challenge.

Durgo should separate encryption from storage.

Create a storage abstraction, such as:

`StorageAdapter`

Initial implementations:

- LocalVaultAdapter.
- ExportBundleAdapter.

Future adapters may include:

- Google Drive.
- Microsoft OneDrive.
- iCloud Drive.
- Dropbox.
- MEGA.
- Other compatible providers.
- Future Durgo-hosted storage.

The application must not depend on any one provider.

## Portable encrypted bundles

Users should be able to export encrypted vault data as portable bundles.

They may manually place these bundles in:

- Google Drive.
- OneDrive.
- Dropbox.
- Telegram.
- External disks.
- NAS devices.
- Other storage providers.

Users should be able to download or import those bundles back into Durgo.

The cloud provider must not need to understand the vault format.

Do not assume that a provider's normal storage encryption protects the user from the provider itself.

Durgo's encryption must happen before uploading.

## Telegram consideration

Telegram may be explored as a possible storage transport or provider integration.

However:

- Do not treat an ordinary Telegram channel as end-to-end encrypted personal storage.
- Do not rely on Telegram as the sole backup.
- Do not expose plaintext files.
- Do not assume that Telegram's terms, API limits, or availability will remain unchanged.
- Keep Telegram support optional.

The portable encrypted bundle should remain the foundation.

---

# 19. Backup and recovery

Create a dedicated backup module.

Potential components:

- vault_backup
- backup_scheduler
- backup_manifest
- backup_verification
- backup_restore
- backup_history

Support:

- Manual backup.
- Scheduled backup.
- Incremental backup.
- Pause and resume.
- Backup verification.
- Backup history.
- Individual-file restore.
- Full-vault restore.
- Recovery using the recovery mechanism.
- Storage health checks.

Backups must remain encrypted.

Never silently overwrite the only known-good backup.

Provide clear warnings when backup integrity fails.

Design backup compatibility across application versions.

---

# 20. Secure sharing and collaboration

Sharing is a future major feature, not an initial implementation requirement.

Keep it architecturally possible.

Do not make personal Main Vault content publicly accessible by default.

## Three sharing modes

### A. Portable encrypted file sharing

Users export an encrypted file and share it.

It can work offline.

Once the recipient obtains the necessary decryption material and plaintext, the sender cannot reliably revoke that access.

### B. Controlled online sharing

A recipient requests access through an online service.

The service can support:

- Authentication.
- Authorization.
- Expiration.
- Short-lived access leases.
- Key renewal.
- Revocation of future access.

This requires connectivity.

Do not claim that already-downloaded plaintext can be remotely revoked.

### C. Shared Spaces

Create separate encrypted collaborative spaces.

Do not expose the user's personal Main Vault.

Potential roles:

- Owner.
- Admin.
- Contributor.
- Viewer.

Potential permissions:

- View.
- Download.
- Add.
- Edit.
- Reshare.
- Offline access.
- Expiration.
- View limits.
- Watermark.
- Revoke.

## Cryptographic sharing

Consider:

- Recipient device public keys.
- Reviewed HPKE or equivalent key wrapping.
- Ed25519 authorization signatures.
- Versioned signed access policies.
- Shared Space key epochs.
- Key rotation.
- Rewrapping keys for remaining members.

Keep existing file encryption compatible.

## Revocation limitations

When a member is revoked:

- Prevent future authorization.
- Rotate Shared Space key epochs.
- Rewrap keys for remaining members.
- Require fresh authorization for future content.

A revoked member may still possess previously downloaded plaintext or keys.

Never claim otherwise.

---

# 21. Future Durgo online infrastructure

Online services must remain optional.

Potential backend responsibilities:

- Account management.
- Device discovery.
- Encrypted blob storage.
- Encrypted manifest relay.
- Share authorization.
- Revocation registry.
- Key-epoch information.
- Push notifications.
- Billing.
- Subscription management.

The server must never receive:

- Vault master keys.
- Recovery phrases.
- Plaintext DEKs.
- Plaintext FileKeys.
- Plaintext media.
- Unnecessary sensitive metadata.

Use minimum operational metadata.

The backend should operate as a blind relay or storage service wherever possible.

Important: a blind relay cannot independently enforce cryptographic revocation if clients never check updated signed policies or fresh authorization.

Design the client protocol accordingly.

---

# 22. Application architecture and module organization

Keep the code modular.

Suggested Rust core modules:

- vault_core
- vault_format
- vault_crypto
- vault_keys
- vault_identity
- key_slots
- vault_manager
- vault_storage
- vault_manifest
- secure_import
- import_policy
- metadata_sanitizer
- media_index
- media_library
- media_metadata
- media_capture
- private_camera
- video_recorder
- audio_recorder
- hidden_namespace
- session_manager
- access_policy
- privacy_shield
- auto_lock
- sensitive_screen_policy
- decoy_vault
- secure_transfer
- device_manager
- device_discovery
- pairing
- secure_session
- vault_backup
- vault_health
- media_sharing
- collaboration
- sync
- platform adapters

These are proposed boundaries, not a requirement to create dozens of empty crates immediately.

Choose sensible boundaries based on actual dependencies.

Avoid unnecessary abstractions and premature complexity.

Keep cryptographic operations separate from UI code.

Use clear interfaces for platform-specific capabilities.

---

# 23. User interface and experience

Durgo should have a clean, modern, native-feeling interface.

Prioritize:

- Simplicity.
- Fast navigation.
- Clear security states.
- Consistent interaction.
- Accessibility.
- Responsive layouts.
- Minimal visual clutter.

Do not make the user interact with cryptographic concepts unnecessarily.

Provide understandable messages for:

- Vault locked.
- Vault unlocked.
- Import in progress.
- Import verified.
- Backup completed.
- Backup failed.
- Device paired.
- Device revoked.
- Transfer interrupted.
- Recovery required.
- Integrity failure.

Security-critical actions should require clear user confirmation.

Avoid misleading security indicators.

---

# 24. Performance requirements

Durgo should be fast even on modest devices.

Optimize for:

- Large media libraries.
- Large video files.
- Low-memory devices.
- Slow storage.
- Interrupted operations.
- Background processing.
- Low battery consumption.

Requirements:

- Streaming encryption and decryption.
- Bounded memory.
- Efficient thumbnail generation.
- Lazy loading.
- Efficient media indexing.
- Incremental backup.
- Resumable transfers.
- Cancellation support.
- No unnecessary full-library rescanning.

Do not sacrifice cryptographic safety for speed.

Benchmark on actual supported devices.

---

# 25. Security testing and validation

Security testing is mandatory.

Create tests for:

### Cryptography

- Encryption/decryption correctness.
- Authentication failure.
- Nonce handling.
- Key derivation.
- Key wrapping.
- Key rotation.
- Recovery.
- Format compatibility.

### Vault integrity

- Corrupted chunks.
- Missing chunks.
- Modified manifest.
- Truncated files.
- Incorrect authentication tags.
- Rollback scenarios.

### Import

- Malformed media.
- Unsupported metadata.
- Large files.
- Interrupted imports.
- Storage exhaustion.
- Application crashes.

### Pairing and transfer

- Unauthorized device.
- Replay attempts.
- Expired invitation.
- Invalid pairing code.
- Man-in-the-middle resistance.
- Connection interruption.
- Revoked device.
- Corrupted transfer.

### Privacy

- Thumbnail leakage.
- Cache leakage.
- Notification leakage.
- Recent-app preview leakage.
- Temporary plaintext artifacts.
- Logging of sensitive information.
- Backup leakage.

### Cross-platform

- Vault compatibility.
- Version compatibility.
- Migration.
- Recovery.
- File transfer.
- Platform-specific key protection.

Use fuzz testing where appropriate.

Perform independent security reviews before making strong public security claims.

Never claim that Durgo is unhackable or absolutely secure.

Document the threat model and known limitations.

---

# 26. Threat model

Define and document what Durgo protects against.

Consider:

- Lost or stolen devices.
- Unauthorized local access.
- Malicious storage providers.
- Compromised cloud accounts.
- Network interception.
- Malicious or unauthorized paired devices.
- Corrupted storage.
- Accidental deletion.
- Backup compromise.
- Metadata exposure.
- Application crashes.
- Maliciously modified encrypted bundles.

Clearly distinguish:

- Data-at-rest protection.
- Network protection.
- Device compromise.
- Operating-system compromise.
- Physical forensic access.
- Authorized recipient behavior.

Do not claim protection against a fully compromised operating system or a device that is actively controlled by an attacker.

---

# 27. Development roadmap

Follow this order unless the repository audit identifies a strong reason to adjust it.

## Phase 0 — Repository audit

Inspect the entire existing project.

Identify:

- Existing architecture.
- Implemented functionality.
- Partially implemented functionality.
- Missing functionality.
- Security issues.
- Dependencies.
- Build configuration.
- Tests.
- Documentation.
- Technical debt.

Produce a report before major changes.

## Phase 1 — Security foundation

Implement and validate:

- Vault format.
- Cryptographic core.
- Key management.
- Password protection.
- Recovery.
- Manifest encryption.
- Chunk encryption.
- Integrity verification.
- Local storage.

## Phase 2 — Everyday local vault

Implement:

- File import.
- Metadata sanitization.
- Photos.
- Videos.
- Audio.
- Media library.
- Thumbnails.
- Search.
- Albums.
- Folders.
- Favorites.
- Storage information.

## Phase 3 — Privacy features

Implement:

- Auto-lock.
- Biometric unlock.
- Hidden Folder.
- Decoy Vault.
- Privacy Shield.
- Quick Exit.
- Secure notifications.
- Sensitive-screen protections.

## Phase 4 — Local device pairing

Implement:

- Device identities.
- QR pairing.
- Manual pairing codes.
- Nearby discovery.
- Manual connection.
- USB where supported.
- Authorization.
- Device management.
- Revocation.

## Phase 5 — Secure transfer

Implement:

- Copy.
- Move.
- Stream.
- Import.
- Resume.
- Integrity verification.
- Transfer queues.
- Device-to-device media transfer.

## Phase 6 — Advanced local Pro

Implement:

- Advanced media organization.
- Backup.
- Recovery improvements.
- Storage analysis.
- Advanced automation.
- Additional local productivity features.

## Phase 7 — Optional online services

Only after the local foundation is reliable:

- Accounts.
- Cloud storage adapters.
- Hosted backup.
- Sync.
- Relay.
- Controlled sharing.
- Shared Spaces.
- Billing.

## Phase 8 — Additional platforms

Expand platform support after the core is stable.

HarmonyOS NEXT is a future research and implementation target, not an initial priority.

---

# 28. Development rules for the coding agent

These rules are mandatory.

1. Audit the existing repository before making major architectural changes.
2. Never assume a feature exists just because documentation mentions it.
3. Clearly classify features as implemented, partially implemented, planned, missing, or unsafe.
4. Do not rewrite working code without a clear technical reason.
5. Do not implement the entire roadmap in one operation.
6. Implement one small milestone at a time.
7. Preserve existing functionality unless a change is justified.
8. Keep the architecture modular but avoid unnecessary abstraction.
9. Never invent cryptographic primitives.
10. Prefer established, reviewed libraries and protocols.
11. Never store secrets in logs.
12. Never silently delete original files.
13. Never make cloud storage mandatory.
14. Never make an account mandatory for local vault functionality.
15. Never claim security guarantees that have not been demonstrated.
16. Write tests for every security-critical feature.
17. Run relevant tests after every meaningful change.
18. Update documentation alongside implementation.
19. Explain platform-specific limitations.
20. Document migrations and compatibility changes.
21. Keep performance and memory consumption in mind.
22. Avoid unnecessary large dependencies.
23. Do not introduce large AI models into the core.
24. Do not implement HarmonyOS-specific features in the initial phase.
25. Do not expose sensitive data through caches, notifications, logs, or temporary files.

---

# 29. First task — What you must do now

Do NOT start implementing all these features.

First, inspect the existing Durgo repository thoroughly.

Then produce a structured report with the following sections:

### A. Current repository overview

Explain the existing project structure, technologies, modules, and architecture.

### B. Implemented features

List what actually works.

### C. Partially implemented features

List features that exist but are incomplete.

### D. Missing features

Compare the current repository against this specification.

### E. Security review

Identify:

- Cryptographic weaknesses.
- Key-management problems.
- Storage weaknesses.
- Plaintext leakage risks.
- Authentication problems.
- Network risks.
- Dependency risks.
- Privacy weaknesses.

Classify findings by severity.

### F. Architecture assessment

Explain whether the current architecture can support the long-term Durgo vision.

Identify what should be preserved, improved, replaced, or postponed.

### G. Recommended development roadmap

Propose the smallest sensible implementation milestones.

For each milestone, include:

- Objective.
- Required changes.
- Dependencies.
- Security considerations.
- Tests.
- Acceptance criteria.

### H. Immediate next step

Recommend exactly one first implementation milestone.

Explain why it should come first.

Do not begin that implementation until the audit report is complete and presented.

---

# Final instruction

Treat this specification as the long-term source of truth for Durgo's product direction.

However, use engineering judgment.

Do not blindly implement every idea. Challenge assumptions when necessary, explain trade-offs, and recommend safer or simpler alternatives.

I want Durgo to become a genuinely useful, secure, fast, privacy-first product — not an unnecessarily complicated collection of features.

**Build the security foundation correctly. Keep local functionality independent. Make the user the owner of their data. Expand carefully.**

