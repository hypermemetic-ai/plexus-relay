//! Old browsers check locus._hash and machine-key clients pin the same
//! interface at hello. Keep that published interface on the shared handlers.
use plexus::{PeerInterface, Server};
use plexus_dispatch::Dispatch;

pub(crate) const LEGACY_HASH: &str = "fcf27c9ab423279a";
const LEGACY_IR: &str = include_str!("../ir/locus.json");

pub(crate) fn register(server: &mut Server) {
    server
        .alias_interface(Dispatch::NAMESPACE, LEGACY_IR)
        .expect("the published terminal methods must still be served by Dispatch");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[tokio::test]
    async fn old_clients_see_the_published_contract_and_discovery_lists_dispatch_once() {
        let (wire, local) = plexus::pair();
        let server = crate::paired_server(Dispatch::default());
        tokio::spawn(server.serve(local));
        let (client, drive) = plexus::Connection::new(wire, Some(crate::echo::HASH));
        tokio::spawn(drive);

        let read = |method: &'static str| {
            let call = client.call(method, ());
            async move { serde_json::from_str::<Value>(call.await.unwrap().get()).unwrap() }
        };
        assert_eq!(read("locus._hash").await, LEGACY_HASH);
        assert_eq!(read("dispatch._hash").await, Dispatch::HASH);
        let old = read("locus._ir").await;
        assert_eq!(old, serde_json::from_str::<Value>(LEGACY_IR).unwrap());

        // The legacy binding must never silently reinterpret a changed wire shape.
        let mut new = read("dispatch._ir").await;
        assert_eq!(new["activation"], "dispatch");
        assert_eq!(new["hash"], Dispatch::HASH);
        new["activation"] = json!("locus");
        new["hash"] = json!(LEGACY_HASH);
        for ty in new["types"].as_array_mut().unwrap() {
            if ty["name"] == "dispatch-error" {
                ty["name"] = json!("locus-error");
            }
        }
        for method in new["methods"].as_array_mut().unwrap() {
            if method["fails"] == "dispatch-error" {
                method["fails"] = json!("locus-error");
            }
        }
        assert_eq!(old, new);

        let tree = read("_tree").await;
        let roots = tree.as_array().unwrap();
        assert!(!roots.iter().any(|p| p["place"] == "locus"));
        assert_eq!(roots.iter().filter(|p| p["place"] == "dispatch").count(), 1);
    }
}
