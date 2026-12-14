pub use simple_inbox::*;

/// The local program owns its receive position and the state it advances with it.
pub trait LocalInbox: Send + 'static {
    fn invitation(&self) -> Result<String, InboxError> {
        Err(InboxError::Forbidden)
    }

    /// Last offset durably kept, or zero for an empty inbox.
    fn position(&self, admission: u64) -> Result<u64, InboxError>;

    /// Record the missing range through first - 1 together with the cursor.
    fn gap(&self, first: u64) -> Result<u64, InboxError>;

    /// Keep the entry and its position atomically before acknowledging the offset.
    fn keep(
        &self,
        offset: u64,
        sealed: plexus::Bytes,
    ) -> futures::future::LocalBoxFuture<'_, Result<u64, InboxError>>;
}

#[plexus::activation(context = RelayCaller)]
mod simple_inbox {
    use super::LocalInbox;
    use plexus::{Bytes, Caller};

    #[derive(plexus::Context)]
    pub struct RelayCaller {
        #[from(caller)]
        caller: Caller,
    }

    pub enum InboxError {
        Forbidden,
        UnexpectedOffset,
        CouldNotKeep,
    }

    pub struct SimpleInbox {
        relay: String,
        local: Box<dyn LocalInbox>,
    }

    impl SimpleInbox {
        pub fn new(relay: String, local: impl LocalInbox) -> Self {
            Self {
                relay,
                local: Box::new(local),
            }
        }

        #[open]
        fn open(&self, cx: &RelayCaller) -> Result<(), InboxError> {
            if cx.caller.peer() == self.relay && cx.caller.principal() == self.relay {
                Ok(())
            } else {
                Err(InboxError::Forbidden)
            }
        }

        /// Only the pinned service can ask, and only an opted-in host issues.
        pub fn invitation(&self) -> Result<String, InboxError> {
            self.local.invitation()
        }

        pub fn position(&self, admission: u64) -> Result<u64, InboxError> {
            self.local.position(admission)
        }

        pub fn gap(&self, first: u64) -> Result<u64, InboxError> {
            self.local.gap(first)
        }

        pub async fn deliver(&self, offset: u64, sealed: Bytes) -> Result<u64, InboxError> {
            self.local.keep(offset, sealed).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::LocalBoxFuture;
    use plexus::{Bytes, Caller, Connection, PeerInterface, Server};
    use std::sync::{Arc, Mutex};

    #[derive(Default, Clone)]
    struct Receiver(Arc<Mutex<Vec<Bytes>>>);

    impl LocalInbox for Receiver {
        fn position(&self, _: u64) -> Result<u64, InboxError> {
            Ok(self.0.lock().unwrap().len() as u64)
        }

        fn gap(&self, _: u64) -> Result<u64, InboxError> {
            Err(InboxError::UnexpectedOffset)
        }

        fn keep(&self, offset: u64, sealed: Bytes) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
            Box::pin(async move {
                let mut entries = self.0.lock().unwrap();
                if offset != entries.len() as u64 + 1 {
                    return Err(InboxError::UnexpectedOffset);
                }
                entries.push(sealed);
                Ok(offset)
            })
        }
    }

    fn connect(server: Arc<Server>, principal: &str) -> Connection {
        let (near, far) = plexus::pair();
        tokio::spawn(server.serve_as(far, Caller::new(principal)));
        let (conn, driver) = Connection::new(near, None);
        tokio::spawn(driver);
        conn
    }

    #[tokio::test]
    async fn only_the_relay_can_read_position_and_deliver_bytes() {
        let local = Receiver::default();
        let mut server = Server::new();
        serve(
            SimpleInbox::new("relay".into(), local.clone()),
            &mut server,
            SimpleInbox::NAMESPACE,
        );
        let server = Arc::new(server);
        let relay = SimpleInbox::client(connect(server.clone(), "relay"));
        let other = SimpleInbox::client(connect(server, "another-service"));
        assert_eq!(
            other.position(1).await.unwrap_err().code(),
            Some("forbidden")
        );
        assert_eq!(
            other.deliver(1, vec![42]).await.unwrap_err().code(),
            Some("forbidden")
        );
        assert_eq!(
            other.invitation().await.unwrap_err().code(),
            Some("forbidden")
        );
        // A receiver which did not opt in refuses even the pinned relay.
        assert_eq!(
            relay.invitation().await.unwrap_err().code(),
            Some("forbidden")
        );
        assert_eq!(relay.position(1).await.unwrap(), 0);
        assert_eq!(other.gap(3).await.unwrap_err().code(), Some("forbidden"));
        let sealed = vec![0, 255, 128];
        assert_eq!(relay.deliver(1, sealed.clone()).await.unwrap(), 1);
        assert_eq!(
            relay.deliver(3, vec![]).await.unwrap_err().code(),
            Some("unexpected-offset")
        );
        assert_eq!(relay.position(1).await.unwrap(), 1);
        assert_eq!(local.0.lock().unwrap().as_slice(), &[sealed]);
    }
}
