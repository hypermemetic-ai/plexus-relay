//! Echo is served only on the authenticated channel inside the two logs.
use plexus::PeerInterface;
use plexus_dispatch::Dispatch;
use std::{io::Write, sync::Arc};

fn with_echo() -> plexus::Server {
    let mut server = plexus::Server::new();
    echo::serve(echo::Echo, &mut server, echo::Echo::NAMESPACE);
    server
}

pub fn echo_server() -> Arc<plexus::Server> {
    Arc::new(with_echo())
}

pub fn paired_server(terminal: Dispatch) -> Arc<plexus::Server> {
    session_server(terminal, Default::default(), None, |_| {})
}

pub(crate) fn session_server(
    terminal: Dispatch,
    providers: crate::providers::provisioning::Provisioning,
    context: Option<plexus_desktop::Context>,
    register: impl FnOnce(&mut plexus::Server),
) -> Arc<plexus::Server> {
    let mut server = with_echo();
    // Exercise an independent service over the actual paired MLS connection.
    #[cfg(debug_assertions)]
    if std::env::var_os("RELAY_CHECK_LIVE_ECHO").is_some()
        && let Some(ctx) = context.as_ref()
    {
        use plexus::Transport;
        use plexus_transport_webrtc::{listen, rtc};
        let config = ctx.configuration().unwrap();
        let (listener, activation) = listen(ctx.principal(), config).unwrap();
        rtc::serve(activation, &mut server, "rtc");
        let mut closed = ctx.closed();
        tokio::spawn(async move {
            let mut live = with_echo();
            live.hello(echo::Echo::HASH);
            let live = Arc::new(live);
            tokio::select! {
                _=closed.changed()=>{},
                _=async {
                    while let Ok(link)=listener.link().await {
                        let _ = live.serve_as(link.channel,plexus::Caller::new(link.principal)).await;
                    }
                }=>{}
            }
        });
    }
    plexus_desktop::mount(&mut server, context);
    crate::mount_dispatch(&mut server, providers.bind(&terminal));
    crate::providers::provisioning::serve(providers, &mut server, "provisioning");
    register(&mut server);
    // Existing pages pin Echo at hello. The terminal client binds at dispatch._hash.
    server.hello(echo::Echo::HASH);
    Arc::new(server)
}

// The process check observes actual method entry, stream polling and drop,
// including when SIGKILL would otherwise erase all evidence of an invocation.
struct Events(Option<std::fs::File>);

impl Events {
    fn open(method: &str) -> Self {
        let mut events = Self(None);
        #[cfg(debug_assertions)]
        if let Some(path) = std::env::var_os("RELAY_CHECK_ECHO_EVENTS") {
            events.0 = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok();
        }
        events.record(method);
        events
    }

    fn record(&mut self, event: &str) {
        if let Some(file) = &mut self.0 {
            let _ = writeln!(file, "{event}");
        }
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.record("drop");
    }
}

#[plexus::activation]
pub mod echo {
    use futures::{Stream, stream};
    use plexus::User;

    pub struct Reply {
        pub text: String,
        pub caller: String,
    }

    pub struct CountItem {
        pub index: u32,
        pub text: String,
    }

    pub struct Echo;

    impl Echo {
        /// Return the text and the authenticated device that called.
        pub fn say(&self, who: User, text: String) -> Reply {
            let _events = super::Events::open("say");
            Reply {
                text,
                caller: who.principal().to_owned(),
            }
        }

        /// Count from one through total, repeating the supplied text with each item.
        pub fn count(&self, total: u32, text: String) -> impl Stream<Item = CountItem> {
            let mut events = super::Events::open("count");
            stream::iter((1..=total).map(move |index| {
                events.record("item");
                CountItem {
                    index,
                    text: text.clone(),
                }
            }))
        }
    }
}
