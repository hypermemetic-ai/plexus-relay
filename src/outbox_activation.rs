/// Bytes received from one destination, available while the destination is offline.
#[plexus::activation]
pub mod outbox {
    use crate::store::{Direction, RelayStore, StoreError, StoredEntry};
    use futures::{Stream, StreamExt, stream};
    use plexus::{Bytes, User};

    pub struct Entry {
        pub offset: u64,
        pub at: u64,
        pub sealed: Bytes,
    }

    pub struct EntryPage {
        pub items: Vec<Entry>,
        pub next: Option<u64>,
    }

    pub enum ReadError {
        NoSuchDestination,
        Gap { first: u64 },
        Storage,
    }

    pub struct Outbox {
        store: RelayStore,
        owner: String,
        id: i64,
    }

    impl Outbox {
        pub(crate) fn new(store: RelayStore, owner: String, id: i64) -> Self {
            Self { store, owner, id }
        }

        /// A page strictly after the last offset the caller kept. Start at zero.
        pub fn read(&self, who: User, after: u64, limit: u16) -> Result<EntryPage, ReadError> {
            if who.principal() != self.owner {
                return Err(ReadError::NoSuchDestination);
            }
            self.page(after, limit)
        }

        /// Replay existing entries and wait for later commits to this outbox.
        pub fn watch(&self, who: User, after: u64) -> Result<impl Stream<Item = Entry>, ReadError> {
            // Subscribe before the first read so a commit between a read and a wait is observed.
            let changes = self.store.subscribe();
            let first = self.read(who, after, 1)?.items;
            let cursor = first.last().map_or(after, |e| e.offset);
            let later = stream::unfold(
                (cursor, changes),
                move |(mut after, mut changes)| async move {
                    loop {
                        match self.page(after, 1) {
                            Ok(mut page) => {
                                if let Some(entry) = page.items.pop() {
                                    let offset = entry.offset;
                                    return Some((entry, (offset, changes)));
                                }
                            }
                            // A paced reader overtaken by retention sees the jump to the first survivor.
                            Err(ReadError::Gap { first }) => {
                                after = first - 1;
                                continue;
                            }
                            Err(_) => return None,
                        }
                        // Another process can also commit to relay.db. Its transaction
                        // becomes visible on the next poll without an in-process wakeup.
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(1),
                            changes.changed(),
                        )
                        .await;
                    }
                },
            );
            Ok(stream::iter(first).chain(later))
        }

        fn page(&self, after: u64, limit: u16) -> Result<EntryPage, ReadError> {
            let (items, next) =
                self.store
                    .read(self.id, Direction::Outbox, after, u32::from(limit))?;
            Ok(EntryPage {
                items: items.into_iter().map(Entry::from).collect(),
                next,
            })
        }
    }

    impl From<StoredEntry> for Entry {
        fn from(entry: StoredEntry) -> Self {
            Self {
                offset: entry.offset,
                at: entry.at,
                sealed: entry.sealed,
            }
        }
    }

    impl From<StoreError> for ReadError {
        fn from(error: StoreError) -> Self {
            match error {
                StoreError::NoSuchDestination => Self::NoSuchDestination,
                StoreError::Gap { first } => Self::Gap { first },
                _ => Self::Storage,
            }
        }
    }
}
