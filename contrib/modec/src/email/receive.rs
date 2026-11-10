//! Receive pages kept until their requests enter the durable inbox.

use alloc::collections::VecDeque;

use wasm_direct_core::error::Error;

use super::*;

#[derive(Default)]
pub(super) struct Receiving {
    restored: bool,
    saved: VecDeque<String>,
    ids: VecDeque<String>,
    position: usize,
    state: Option<String>,
    rejected: Option<Error>,
}

impl Email {
    pub(super) async fn scan(
        &self,
        receiving: &mut Receiving,
    ) -> Result<Option<Incoming>> {
        let directory = format!("{}/inbox", self.root);
        if !receiving.restored {
            // A durable request survives a move made by another mail client.
            let names = match self.fs.names(&directory).await {
                Ok(names) => names,
                Err(cause) if *cause.kind() == ErrorKind::NotFound => {
                    Vec::new()
                }
                Err(cause) => return Err(cause),
            };
            let mut saved = VecDeque::new();
            for name in names {
                let row = storage::read::<Inbox>(
                    self.fs,
                    &format!("{directory}/{name}"),
                )
                .await?
                .0
                .ok_or(ErrorKind::NotFound)?;
                if !row.acknowledged {
                    self.validate(&row.incoming.request)?;
                    saved.push_back(name);
                }
            }
            receiving.saved = saved;
            receiving.restored = true;
        }
        while let Some(name) = receiving.saved.front() {
            let row =
                storage::read::<Inbox>(self.fs, &format!("{directory}/{name}"))
                    .await?
                    .0
                    .ok_or(ErrorKind::NotFound)?;
            if !row.acknowledged {
                self.validate(&row.incoming.request)?;
                self.publish(&row).await?;
                return Ok(Some(row.incoming));
            }
            receiving.saved.pop_front();
        }
        loop {
            if self.stopped.get() {
                return Ok(None);
            }
            let Some(id) = receiving.ids.front() else {
                let page = self
                    .client
                    .query_page(
                        Kind::Email,
                        json!({
                            "inMailbox":self.client.inbox,
                            "after":self.binding.received_after,
                            "notKeyword":"$draft",
                        }),
                        receiving.position,
                        64,
                    )
                    .await?;
                // A changed ordering invalidates the old page position.
                // The durable inbox still prevents duplicate processing.
                if receiving
                    .state
                    .as_ref()
                    .is_some_and(|state| *state != page.state)
                {
                    receiving.position = 0;
                    receiving.state = None;
                    continue;
                }
                if page.ids.is_empty() {
                    receiving.position = 0;
                    receiving.state = None;
                    return receiving.rejected.take().map_or(Ok(None), Err);
                }
                receiving.position = receiving
                    .position
                    .checked_add(page.ids.len())
                    .ok_or(ErrorKind::InvalidData)?;
                receiving.state = Some(page.state);
                receiving.ids = page.ids.into();
                continue;
            };
            let name = format!("{}.json", digest(id.as_bytes()));
            let path = format!("{directory}/{name}");
            let (row, key) = storage::read::<Inbox>(self.fs, &path).await?;
            if let Some(row) = row {
                if !row.acknowledged {
                    receiving.saved.push_back(name);
                    receiving.ids.pop_front();
                    self.validate(&row.incoming.request)?;
                    self.publish(&row).await?;
                    return Ok(Some(row.incoming));
                }
                receiving.ids.pop_front();
                continue;
            }
            let email = match self.client.get(Kind::Email, id).await {
                Ok(email) => email,
                // A message can be removed after the query completes.
                Err(cause) if *cause.kind() == ErrorKind::NotFound => {
                    receiving.ids.pop_front();
                    continue;
                }
                Err(cause) => return Err(cause),
            };
            let row = match self.store(&email).await {
                Ok(row) => row,
                // Malformed messages leave the other page entries available.
                // They remain unacknowledged for the next receive pass.
                Err(cause)
                    if matches!(
                        cause.kind(),
                        ErrorKind::InvalidData | ErrorKind::InvalidInput
                    ) =>
                {
                    receiving.rejected.get_or_insert(cause);
                    receiving.ids.pop_front();
                    continue;
                }
                Err(cause) => return Err(cause),
            };
            storage::write(self.fs, &path, &row, key.as_deref()).await?;
            receiving.saved.push_back(name);
            receiving.ids.pop_front();
            self.publish(&row).await?;
            return Ok(Some(row.incoming));
        }
    }
}
