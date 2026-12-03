/// The destinations accepted by each signed-in person and their opaque message logs.
#[plexus::activation(roles(person = ["accept", "forget", "send", "destinations", "find"]))]
pub mod simple_relay {
    use crate::outbox::Outbox;
    use crate::store::{Direction, RelayStore, StoreError};
    use plexus::{Bytes, User};

    pub type UserId = String;

    pub struct Destination {
        pub user: UserId,
        pub destination: String,
    }

    pub struct DestinationPage {
        pub items: Vec<Destination>,
        pub next: Option<String>,
    }

    pub enum RelayError {
        NoSuchDestination,
        NameTaken,
        InvalidAdmission,
        TooLarge,
        Storage,
    }

    pub struct SimpleRelay {
        store: RelayStore,
    }

    impl SimpleRelay {
        pub fn new(store: RelayStore) -> Self {
            Self { store }
        }

        /// Reserve this destination name and its public TLS identity.
        pub fn accept(
            &self,
            who: User,
            name: String,
            key: String,
        ) -> Result<Destination, RelayError> {
            if !plexus::ContextKeys::valid_value(&name) || !valid_pin(&key) {
                return Err(RelayError::InvalidAdmission);
            }
            self.store.accept(who.principal(), &name, &key)?;
            Ok(Destination {
                user: who.principal().into(),
                destination: name,
            })
        }

        /// Remove this admission and its two logs.
        pub fn forget(&self, who: User, name: String) -> Result<(), RelayError> {
            Ok(self.store.forget(who.principal(), &name)?)
        }

        /// Keep one message for the destination and return its committed inbox offset.
        pub async fn send(
            &self,
            who: User,
            destination: String,
            sealed: Bytes,
        ) -> Result<u64, RelayError> {
            let id = self.store.resolve(who.principal(), &destination)?;
            Ok(self.store.append(id, Direction::Inbox, &sealed)?)
        }

        #[child(list = "destinations", search = "find")]
        pub fn outbox(
            &self,
            who: User,
            user: UserId,
            destination: String,
        ) -> Result<Outbox, RelayError> {
            if who.principal() != user {
                return Err(RelayError::NoSuchDestination);
            }
            let id = self.store.resolve(&user, &destination)?;
            Ok(Outbox::new(self.store.clone(), user, id))
        }

        /// List the caller's destinations in name order.
        pub fn destinations(
            &self,
            who: User,
            after: Option<String>,
            limit: u32,
        ) -> Result<DestinationPage, RelayError> {
            self.find(who, None, None, after, limit)
        }

        /// Apply each supplied child key before taking the page.
        pub fn find(
            &self,
            who: User,
            user: Option<UserId>,
            destination: Option<String>,
            after: Option<String>,
            limit: u32,
        ) -> Result<DestinationPage, RelayError> {
            let (names, next) = self.store.list(
                who.principal(),
                user.as_deref(),
                destination.as_deref(),
                after.as_deref(),
                limit,
            )?;
            let items = names
                .into_iter()
                .map(|destination| Destination {
                    user: who.principal().into(),
                    destination,
                })
                .collect();
            Ok(DestinationPage { items, next })
        }
    }

    fn valid_pin(key: &str) -> bool {
        key.strip_prefix("key:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
    }

    impl From<StoreError> for RelayError {
        fn from(error: StoreError) -> Self {
            match error {
                StoreError::NoSuchDestination => Self::NoSuchDestination,
                StoreError::TooLarge => Self::TooLarge,
                StoreError::NameTaken => Self::NameTaken,
                StoreError::Gap { .. } | StoreError::Storage(_) => Self::Storage,
            }
        }
    }
}
