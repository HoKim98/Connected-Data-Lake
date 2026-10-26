use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::{Journal, channel::File, request::digest, storage};

/// A file named by an authenticated owner's conversation, never a caller path.
pub struct Attachment {
    fs: Filesystem,
    file: File,
    key: String,
    inline: Option<Vec<u8>>,
}

impl Attachment {
    pub async fn open(
        fs: Filesystem,
        subject: &str,
        message: &str,
        index: usize,
    ) -> Result<Self> {
        // Resolve through the same journal used to display the conversation.
        let journal = Journal::find(fs, subject)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        let record =
            journal.record(message).await?.ok_or(ErrorKind::NotFound)?;
        if record.request.id() != message
            || !record.started
            || record.request.result_schema.is_some()
        {
            return Err(ErrorKind::NotFound.into());
        }
        let file = record
            .content
            .and_then(|content| content.files.into_iter().nth(index))
            .ok_or(ErrorKind::NotFound)?;
        let root = format!("{}/objects/", storage::owner_root(subject)?);
        let channel_root = format!(
            "{}/discord/{}/objects/",
            storage::owner_root(subject)?,
            digest(record.request.account.as_bytes()),
        );
        let key = file
            .object
            .strip_prefix(&root)
            .or_else(|| {
                (record.request.transport == "discord")
                    .then(|| file.object.strip_prefix(&channel_root))
                    .flatten()
            })
            .ok_or(ErrorKind::PermissionDenied)?;
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!(PermissionDenied, "attachment is outside this account");
        }
        if file.name.is_empty()
            || file.name.len() > 1024
            || matches!(file.name.as_str(), "." | "..")
            || file.name.contains(['/', '\\'])
            || file.name.chars().any(char::is_control)
        {
            bail!(InvalidData, "attachment filename is invalid");
        }

        // FS content keys pin the exact bytes even if the table row changes.
        let stat = fs.stat(&file.object).await?;
        if stat.object != key || stat.size != file.bytes {
            bail!(InvalidData, "attachment content differs from its record");
        }
        let inline = if stat.size <= 4096 {
            let (bytes, read_key) = fs.read_keyed(&file.object).await?;
            if read_key != stat.object || bytes.len() as u64 != stat.size {
                bail!(InvalidData, "attachment changed while opening");
            }
            Some(bytes)
        } else {
            None
        };
        Ok(Self {
            fs,
            file,
            key: stat.object,
            inline,
        })
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub async fn read(&self, offset: u64, length: u64) -> Result<Vec<u8>> {
        if length > 1024 * 1024 || offset > self.file.bytes {
            bail!(InvalidInput, "attachment read is outside its range");
        }
        let length = length.min(self.file.bytes - offset);
        if let Some(bytes) = &self.inline {
            return Ok(
                bytes[offset as usize..(offset + length) as usize].to_vec()
            );
        }
        let mut bytes = Vec::new();
        let count = self
            .fs
            .read_object_into(&self.key, offset, length, &mut bytes)
            .await?;
        if count != length || bytes.len() as u64 != length {
            bail!(UnexpectedEof, "attachment read was incomplete");
        }
        Ok(bytes)
    }
}
