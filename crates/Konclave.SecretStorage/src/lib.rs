#![forbid(unsafe_code)]
#![allow(non_snake_case)]

mod authenticated_cipher;
mod error;
mod key;
mod mls_storage;
#[cfg(feature = "native-keyring")]
mod native;
mod owner_file;
mod sealed_blob;
mod shared_mls_storage;
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(windows)]
mod windows_key;

pub use authenticated_cipher::{
    AUTHENTICATED_CIPHER_KEY_BYTES, AUTHENTICATED_CIPHER_NONCE_BYTES,
    AUTHENTICATED_CIPHER_TAG_BYTES, AuthenticatedCipher, AuthenticatedCipherKey,
    AuthenticatedCiphertext,
};
pub use error::SecretStorageError;
pub use key::{ExternalWrappingKeyProvider, WrappingKeyProvider};
pub use mls_storage::SealedMlsStorage;
#[cfg(feature = "native-keyring")]
pub use native::{
    NativeEnrollmentCredentialStore, NativeLocalServiceIdentityStore, NativeWrappingKeyProvider,
};
pub use owner_file::{
    create_or_verify_owner_protected_file, ensure_owner_protected_directory,
    open_or_create_owner_protected_file, open_owner_protected_file, replace_owner_protected_file,
};
#[cfg(windows)]
pub use owner_file::{
    open_owner_protected_directory_excluding_rename, open_owner_protected_file_excluding_writers,
};
pub use sealed_blob::{
    MAX_SECRET_PLAINTEXT_BYTES, SealedBlob, SecretRecordContext, SecretRecordKind, SecretSealer,
};
pub use shared_mls_storage::SealedMlsStorageHandle;
#[cfg(feature = "sqlite")]
pub use sqlite::SealedSqliteMlsStorage;
#[cfg(windows)]
pub use windows_key::WindowsWrappingKeyProvider;
