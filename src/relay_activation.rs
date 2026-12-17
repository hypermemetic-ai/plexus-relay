/// The destinations accepted by each signed-in person and their opaque message logs.
#[plexus::activation]
pub mod simple_relay {
    use crate::Backing;
    use crate::outbox::Outbox;
    #[cfg(feature = "server")]
    use crate::store::{Direction, StoreError};
    use plexus::{Bytes, User};

    pub type UserId = String;

    pub struct InboxGap {
        pub after: u64,
        pub first: u64,
    }

    pub struct Destination {
        pub user: UserId,
        pub destination: String,
        pub connected: bool,
        pub last_gap: Option<InboxGap>,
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

    roles! { groups relay; person = relay; }
    pub struct SimpleRelay {
        store: Backing,
    }

    // Without the server a body is not compiled, so its arguments go unread.
    #[cfg_attr(not(feature = "server"), allow(unused_variables))]
    impl SimpleRelay {
        #[cfg(feature = "server")]
        pub fn new(store: Backing) -> Self {
            Self { store }
        }

        /// Reserve this destination name and its public TLS identity.
        #[group(relay)]
        pub fn accept(
            &self,
            who: User,
            name: String,
            key: String,
        ) -> Result<Destination, RelayError> {
            served!(self.store, {
                if !plexus::ContextKeys::valid_value(&name) || !valid_pin(&key) {
                    return Err(RelayError::InvalidAdmission);
                }
                self.store.accept(who.principal(), &name, &key)?;
                Ok(Destination {
                    user: who.principal().into(),
                    destination: name,
                    connected: false,
                    last_gap: None,
                })
            })
        }

        /// Remove this admission and its two logs.
        #[group(relay)]
        pub fn forget(&self, who: User, name: String) -> Result<(), RelayError> {
            served!(self.store, {
                Ok(self.store.forget(who.principal(), &name)?)
            })
        }

        /// Keep one message for the destination and return its committed inbox offset.
        #[group(relay)]
        pub async fn send(
            &self,
            who: User,
            destination: String,
            sealed: Bytes,
        ) -> Result<u64, RelayError> {
            served!(self.store, {
                let id = self.store.resolve(who.principal(), &destination)?;
                Ok(self.store.append(id, Direction::Inbox, &sealed)?)
            })
        }

        #[child(list = "destinations", search = "find")]
        pub fn outbox(
            &self,
            who: User,
            user: UserId,
            destination: String,
        ) -> Result<Outbox, RelayError> {
            served!(self.store, {
                if who.principal() != user {
                    return Err(RelayError::NoSuchDestination);
                }
                let id = self.store.resolve(&user, &destination)?;
                Ok(Outbox::new(self.store.clone(), user, id))
            })
        }

        /// List the caller's destinations in name order.
        #[group(relay)]
        pub fn destinations(
            &self,
            who: User,
            after: Option<String>,
            limit: u32,
        ) -> Result<DestinationPage, RelayError> {
            self.find(who, None, None, after, limit)
        }

        /// Apply each supplied child key before taking the page.
        #[group(relay)]
        pub fn find(
            &self,
            who: User,
            user: Option<UserId>,
            destination: Option<String>,
            after: Option<String>,
            limit: u32,
        ) -> Result<DestinationPage, RelayError> {
            served!(self.store, {
                let (items, next) = self.store.destinations(
                    who.principal(),
                    user.as_deref(),
                    destination.as_deref(),
                    after.as_deref(),
                    limit,
                )?;
                Ok(DestinationPage { items, next })
            })
        }
    }

    #[cfg(feature = "server")]
    fn valid_pin(key: &str) -> bool {
        key.strip_prefix("key:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
    }

    #[cfg(feature = "server")]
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
