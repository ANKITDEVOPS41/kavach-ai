# Unicode confusables dataset

- Source: https://www.unicode.org/Public/security/16.0.0/confusables.txt
- Unicode security data version: 16.0.0; source file dated 2024-08-14.
- File size: 722,509 bytes.
- SHA-256: `95bd0aad6dced5ebc63436f459c06ab21a8d107cd842fb57f5c3a1e91bca8611`.
- License: `UNICODE_LICENSE.txt`, obtained from https://www.unicode.org/license.txt.

The implementation verifies the vendored bytes against both the manifest and a
digest pinned in code before constructing detector skeletons.
